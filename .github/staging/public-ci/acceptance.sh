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
case "$arch" in
    amd64) expected_machine=x86_64 ;;
    arm64) expected_machine=aarch64 ;;
    *) exit 1 ;;
esac
tmp="$(mktemp -d /tmp/usg-radius-ci-acceptance.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
tar -xf "$stage/source.tar" -C "$tmp" tests/interop
go version
runner uname -sm
runner docker buildx version
runner docker buildx inspect | grep -E 'BuildKit version|Platforms'
sh "$tmp/tests/interop/gen-certs.sh" "$tmp/fixture" > "$tmp/pki.log" 2>&1
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -buildvcs=false -trimpath -o "$tmp/fixture/peer" "$tmp/tests/interop/teap13/peer.go"
shasum -a 256 "$tmp/fixture/peer"
python3 - "$tmp/fixture" <<'PY'
import json
from pathlib import Path
import secrets
import sys

root = Path(sys.argv[1])
secret, password = secrets.token_hex(16), secrets.token_hex(16)
(root / "nas.secret").write_text(secret)
(root / "user.password").write_text(password)
config = {
    "listen_address": "127.0.0.1",
    "listen_port": 1812,
    "accounting_port": 1813,
    "transport": "udp-insecure",
    "strict_rfc_compliance": True,
    "clients": [{"address": "127.0.0.1/32", "secret": secret,
                 "require_message_authenticator": True}],
    "users": [{"username": "teapuser@usg.test", "password": password}],
    "eap": {"enable_teap": True, "tls": {
        "cert_path": "usg-home-server.crt", "key_path": "usg-home-server.key",
        "require_client_cert": False,
    }},
}
(root / "config.json").write_text(json.dumps(config))
PY

for component in server ui; do
    archive="$stage/$component-linux-$arch.oci.tar"
    shasum -a 256 "$archive"
    runner docker image load --platform "linux/$arch" < "$archive"
    image="usg-radius-$component:e01-$arch"
    [[ "$(runner docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image")" == "linux/$arch 999:999" ]]
    runner docker run --platform "linux/$arch" --rm --network none --read-only \
        --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh "$image" \
        -ec 'test "$(uname -m)" = "$1"; test "$(id -u):$(id -g)" = 999:999; uname -m' -- "$expected_machine"
    runner docker run --platform "linux/$arch" --rm --network none --read-only \
        --cap-drop ALL --security-opt no-new-privileges --entrypoint /sbin/apk "$image" info -vv
done

runner docker run --platform "linux/$arch" --rm --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges "usg-radius-server:e01-$arch" --version
runner sh -s -- "$arch" <<'SH'
set -eu
arch=$1
name="usg-radius-e01-ui-$arch-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run --detach --platform "linux/$arch" --name "$name" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --env UI_PROXY_SECRET=synthetic-ci-proxy-secret-only-for-this-fixture \
    "usg-radius-ui:e01-$arch" >/dev/null
n=0
until docker exec "$name" wget -qO- http://127.0.0.1:8088/healthz 2>/dev/null | grep -qx ok; do
    n=$((n+1))
    if [ "$n" -gt 60 ]; then docker logs "$name"; exit 1; fi
    sleep .2
done
docker exec "$name" wget -qO- http://127.0.0.1:8088/ | grep -q '<div id="root"'
if response="$(docker exec "$name" wget -SO- http://127.0.0.1:8088/api/me 2>&1)"; then
    echo 'Unauthenticated API unexpectedly returned success' >&2
    exit 1
fi
printf '%s\n' "$response" | grep -Eq 'HTTP/1\.[01] 401 '
echo 'UI health and SPA: PASS. Unauthenticated API returned HTTP 401.'
SH
COPYFILE_DISABLE=1 tar -C "$tmp/fixture" --no-xattrs -cf - \
    peer ca.crt usg-home-server.crt usg-home-server.key nas.secret user.password config.json |
    runner docker run --platform "linux/$arch" --rm -i --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,exec \
    --entrypoint /bin/sh "usg-radius-server:e01-$arch" -c "$(cat "$stage/teap-smoke.sh")"
echo "Acceptance passed for linux/$arch."
