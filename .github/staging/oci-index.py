#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate native BuildKit OCI layouts and assemble portable two-platform OCI archives."""

import argparse
from contextlib import ExitStack
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile


INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
PROVENANCE = "https://slsa.dev/provenance/v1"
COMPONENT_ENTRYPOINT = {
    "server": "/usr/local/bin/usg-radius",
    "ui": "/usr/local/bin/radius-ui-bff",
}
ARCHITECTURES = ("amd64", "arm64")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def sha256_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class NativeLayout:
    def __init__(self, archive, component, arch):
        self.archive = archive
        self.members = {}
        self.blobs = {}
        for member in archive:
            if member.isdir() and member.name in {"blobs", "blobs/sha256"}:
                continue
            require(member.isfile() and member.name not in self.members,
                    f"duplicate or non-regular OCI member: {member.name}")
            require(member.name in {"index.json", "oci-layout"} or
                    re.fullmatch(r"blobs/sha256/[a-f0-9]{64}", member.name),
                    f"unexpected OCI member: {member.name}")
            self.members[member.name] = member

        layout = self.read_json(self.members["oci-layout"])
        require(layout == {"imageLayoutVersion": "1.0.0"}, "unsupported OCI layout")
        root = self.read_json(self.members["index.json"])
        require(root["schemaVersion"] == 2, "invalid OCI root index")
        descriptors = root["manifests"]
        self.wrapper_blobs = set()
        if len(descriptors) == 1 and descriptors[0]["mediaType"] == INDEX:
            wrapper = self.blob(descriptors[0])
            self.wrapper_blobs.add(wrapper.name)
            index = self.read_json(wrapper)
            require(index["schemaVersion"] == 2, "invalid native OCI index")
            descriptors = index["manifests"]

        require(len(descriptors) == 2, "expected one image and one BuildKit attestation")
        self.image, = [
            d for d in descriptors if d.get("platform", {}).get("os") == "linux"
        ]
        self.attestation, = [d for d in descriptors if d is not self.image]
        require(self.image["platform"]["architecture"] == arch, f"expected linux/{arch}")
        config, _ = self.read_manifest(self.image)
        require((config["os"], config["architecture"]) == ("linux", arch),
                f"image config differs from linux/{arch} descriptor")
        require(config["config"]["Entrypoint"] == [COMPONENT_ENTRYPOINT[component]],
                f"unexpected runtime entrypoint for {component}")
        require(config["config"]["User"] == "999:999", "unexpected runtime UID/GID")
        self.check_attestation()
        require(set(self.members) == {"index.json", "oci-layout"} | set(self.blobs),
                "OCI archive contains unreferenced blobs")

    def read_json(self, member):
        require(member.size <= 8 * 1024 * 1024, f"oversized OCI JSON: {member.name}")
        with self.archive.extractfile(member) as stream:
            return json.load(stream)

    def blob(self, descriptor):
        digest = descriptor["digest"]
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", digest), f"invalid OCI digest: {digest}")
        expected = digest.removeprefix("sha256:")
        name = f"blobs/sha256/{expected}"
        member = self.members[name]
        require(member.size == descriptor["size"], f"incorrect OCI blob size: {digest}")
        if name not in self.blobs:
            with self.archive.extractfile(member) as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            require(actual == expected, f"incorrect OCI blob digest: {digest}")
            self.blobs[name] = member
        return member

    def read_manifest(self, descriptor):
        require(descriptor["mediaType"] == MANIFEST, "expected OCI image manifest")
        manifest = self.read_json(self.blob(descriptor))
        require(manifest["schemaVersion"] == 2, "invalid OCI manifest")
        config = self.read_json(self.blob(manifest["config"]))
        for layer in manifest["layers"]:
            self.blob(layer)
        return config, manifest["layers"]

    def check_attestation(self):
        annotations = self.attestation["annotations"]
        image_digest = self.image["digest"]
        require(annotations["vnd.docker.reference.type"] == "attestation-manifest" and
                annotations["vnd.docker.reference.digest"] == image_digest,
                "BuildKit attestation references a different image")
        require(self.attestation["platform"] == {"os": "unknown", "architecture": "unknown"},
                "unexpected BuildKit attestation platform")
        _, layers = self.read_manifest(self.attestation)
        predicates = []
        for layer in layers:
            require(layer["mediaType"] == "application/vnd.in-toto+json",
                    "expected BuildKit in-toto statement")
            statement = self.read_json(self.blob(layer))
            require(any(s["digest"].get("sha256") == image_digest.removeprefix("sha256:")
                        for s in statement["subject"]), "incorrect in-toto subject")
            predicates.append(statement["predicateType"])
        require(PROVENANCE in predicates, "missing BuildKit SLSA v1 provenance")


def add_json(archive, name, record):
    data = encode(record)
    member = tarfile.TarInfo(name)
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def assemble(component, paths, output):
    evidence = {}
    with ExitStack() as stack:
        manifests = []
        blobs = {}
        for arch, path in zip(ARCHITECTURES, paths, strict=True):
            source = stack.enter_context(tarfile.open(path, mode="r:"))
            layout = NativeLayout(source, component, arch)
            manifests.extend((layout.image, layout.attestation))
            for name, member in layout.blobs.items():
                if name not in layout.wrapper_blobs:
                    blobs.setdefault(name, (source, member))
            evidence[f"linux/{arch}"] = {
                "image_manifest": layout.image["digest"],
                "native_archive_sha256": sha256_file(path),
            }

        index = {"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests}
        data = encode(index)
        digest = hashlib.sha256(data).hexdigest()
        root = {
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": [{
                "mediaType": INDEX,
                "digest": f"sha256:{digest}",
                "size": len(data),
                "annotations": {"org.opencontainers.image.ref.name": "staging"},
            }],
        }
        with tarfile.open(output, mode="x:") as archive:
            add_json(archive, "oci-layout", {"imageLayoutVersion": "1.0.0"})
            add_json(archive, "index.json", root)
            add_json(archive, f"blobs/sha256/{digest}", index)
            for name, (source, member) in sorted(blobs.items()):
                with source.extractfile(member) as stream:
                    archive.addfile(member, stream)

    print(json.dumps({
        "component": component,
        "index_digest": f"sha256:{digest}",
        "archive_sha256": sha256_file(output),
        "platforms": evidence,
    }, indent=2, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("component", choices=COMPONENT_ENTRYPOINT)
    verify.add_argument("arch", choices=ARCHITECTURES)
    verify.add_argument("archive", type=Path)
    merge = commands.add_parser("merge")
    merge.add_argument("component", choices=COMPONENT_ENTRYPOINT)
    merge.add_argument("amd64", type=Path)
    merge.add_argument("arm64", type=Path)
    merge.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.command == "verify":
        with tarfile.open(args.archive, mode="r:") as archive:
            NativeLayout(archive, args.component, args.arch)
    else:
        assemble(args.component, (args.amd64, args.arm64), args.output)


if __name__ == "__main__":
    main()
