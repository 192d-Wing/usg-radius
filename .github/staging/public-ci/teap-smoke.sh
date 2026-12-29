#!/bin/sh
set -eu
cd /tmp
mkdir radius-smoke
cd radius-smoke
tar xf -
RUST_LOG=info /usr/local/bin/usg-radius config.json >server.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
count=0
until grep -q 'RADIUS server listening on 127.0.0.1:1812' server.log; do
    if ! kill -0 "$pid" 2>/dev/null || [ "$count" -ge 40 ]; then
        echo 'Isolated RADIUS fixture failed to listen' >&2
        exit 1
    fi
    count=$((count+1))
    sleep .1
done
TEAP_TEST_RADIUS_SECRET=$(cat nas.secret) TEAP_TEST_PASSWORD=$(cat user.password) \
    ./peer -ca ca.crt -server 127.0.0.1:1812
