#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

case "$ARCH:$(uname -m)" in
    amd64:x86_64|arm64:aarch64) ;;
    *) echo "Expected a native Linux runner for $ARCH" >&2; exit 1 ;;
esac
[[ "$(uname -s)" == Linux && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]] || { echo "The runner OS or candidate checkout is incorrect." >&2; exit 1; }
[[ "$IRON_BANK_IMAGE" =~ ^registry1\.dso\.mil/ironbank/opensource/alpinelinux/alpine@sha256:[0-9a-f]{64}$ ]] || { echo "An approved Iron Bank Alpine index digest is required." >&2; exit 1; }
[[ "$RUST_IMAGE" =~ ^docker\.io/library/rust@sha256:[0-9a-f]{64}$ ]] || { echo "An approved Rust builder index digest is required." >&2; exit 1; }
[[ "$NODE_IMAGE" =~ ^docker\.io/library/node@sha256:[0-9a-f]{64}$ ]] || { echo "An approved Node builder index digest is required." >&2; exit 1; }
[[ -n "$REPO1_USER" && -n "$REPO1" ]] || { echo "Iron Bank pull credentials are required." >&2; exit 1; }

snapshot="$(mktemp -d)"
trap 'docker logout registry1.dso.mil >/dev/null 2>&1 || true; rm -rf "$snapshot"' EXIT
git archive "$GITHUB_SHA" | tar -xf - -C "$snapshot"
case "$COMPONENT" in
    server) context="$snapshot" ;;
    ui) context="$snapshot/ui" ;;
    *) exit 1 ;;
esac

printf '%s' "$REPO1" | docker login registry1.dso.mil --username "$REPO1_USER" --password-stdin
unset REPO1 REPO1_USER

# The runtime digest must identify one index containing both required platforms.
docker buildx imagetools inspect --raw "$IRON_BANK_IMAGE" |
    jq -e '([.manifests[].platform | select(.os == "linux") | .architecture]
      | (index("amd64") != null and index("arm64") != null))' >/dev/null

mkdir staging-out
output="staging-out/$COMPONENT-linux-$ARCH.oci.tar"
args=(--build-arg "IRON_BANK_IMAGE=$IRON_BANK_IMAGE" --build-arg "RUST_IMAGE=$RUST_IMAGE")
if [[ "$COMPONENT" == ui ]]; then
    args+=(--build-arg "NODE_IMAGE=$NODE_IMAGE")
fi
docker buildx build --platform "linux/$ARCH" --provenance=mode=max,version=v1 \
    --file "$snapshot/.github/staging/$COMPONENT.Dockerfile" "${args[@]}" \
    --tag "usg-radius-$COMPONENT:staging" --output "type=oci,dest=$output" "$context"
python3 .github/staging/oci-index.py verify "$COMPONENT" "$ARCH" "$output"
