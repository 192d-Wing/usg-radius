#!/usr/bin/env bash
set -euo pipefail
stage=$1
vm=$2
arch=$3

runner() {
    if [[ "$vm" == hosted ]]; then
        "$@"
    else
        limactl shell "$vm" -- "$@"
    fi
}
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
tmp="$(mktemp -d /tmp/usg-radius-ci-context.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
tar -xf "$stage/source.tar" -C "$tmp"
[[ "$(runner uname -s)" == Linux ]]
for component in server ui; do
    if [[ "$component" == server ]]; then
        context="$tmp"
        inputs=(Staging.Dockerfile Cargo.toml Cargo.lock crates third_party examples benches)
    else
        context="$tmp/ui"
        inputs=(Staging.Dockerfile bff web)
    fi
    cp "$stage/$component.Dockerfile" "$context/Staging.Dockerfile"
    COPYFILE_DISABLE=1 tar -C "$context" --no-xattrs -cf - "${inputs[@]}" |
        runner docker buildx build --platform "linux/$arch" --progress plain \
            --provenance=mode=max,version=v1 --file Staging.Dockerfile \
            --tag "usg-radius-$component:e01-$arch" --output type=oci,dest=- - \
            > "$stage/$component-linux-$arch.oci.tar" 2> "$stage/$component-$arch.build.log"
    python3 .github/staging/oci-index.py verify "$component" "$arch" "$stage/$component-linux-$arch.oci.tar"
done
