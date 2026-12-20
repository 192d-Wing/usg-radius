#!/bin/sh
# Starts PostgreSQL with the CNSA TLS profile radius-server requires
# (docs: PostgreSQL server requirements). Extra arguments (`command:` in
# compose.yaml) are appended, so a later `-c name=value` overrides one of
# these: postgres-classic uses that to offer classical groups and TLS 1.2.
set -eu
# PostgreSQL refuses a private key that is group- or world-readable, and the
# mounted test PKI is 0644, so the key is copied 0600. The image runs as the
# postgres user (Dockerfile USER), so the copy is owned by postgres.
install -d -m 0700 /var/lib/postgresql/tls
install -m 0600 /certs/pg-server.key /var/lib/postgresql/tls/server.key
exec docker-entrypoint.sh postgres \
    -c ssl=on \
    -c ssl_cert_file=/certs/pg-server.crt \
    -c ssl_key_file=/var/lib/postgresql/tls/server.key \
    -c ssl_groups=MLKEM1024 \
    -c ssl_min_protocol_version=TLSv1.3 \
    -c ssl_tls13_ciphers=TLS_AES_256_GCM_SHA384 \
    -c password_encryption=scram-sha-256 \
    -c hba_file=/etc/postgresql/pg_hba.conf \
    -c log_connections=on \
    "$@"
