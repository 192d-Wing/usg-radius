# syntax=docker/dockerfile:1.7
# usg-radius image for the interop test. Built from the repository root
# (`docker compose build` uses context ../../.. relative to this file), on plain
# Debian so it runs on amd64 and arm64 without any private registry. Not the
# shipping image (see /Dockerfile for that); same features: observability + tls + revocation.
# It also carries the PostgreSQL TLS probe (example pg_tls_probe) for the
# pg-probe service.
ARG RUST_VERSION=1.94
FROM rust:${RUST_VERSION}-slim-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake perl pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
# Cache mounts keep the registry and target dir across builds so dependencies
# compile once. The target cache is shared by every checkout built on the same
# docker host, and cargo decides whether a path crate is fresh by mtime: a
# worktree whose sources are older than another worktree's last build would get
# that build's radius-proto/radius-server. Touch the workspace sources so the
# binary is always built from the files copied above.
ARG CARGO_BUILD_JOBS=2
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    find crates -type f -exec touch {} + \
    && cargo build --release -p radius-server --no-default-features \
        --features observability,tls,revocation --bin usg-radius --example pg_tls_probe \
    && cp target/release/usg-radius /usr/local/bin/usg-radius \
    && cp target/release/examples/pg_tls_probe /usr/local/bin/pg_tls_probe

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/radius /var/log/radius
COPY --from=builder /usr/local/bin/usg-radius /usr/local/bin/usg-radius
# Scenario 18 (PostgreSQL TLS bridge): the probe the pg-probe service runs.
# Its check script is bind-mounted by compose.yaml (the root .dockerignore
# keeps tests/ out of this build context).
COPY --from=builder /usr/local/bin/pg_tls_probe /usr/local/bin/pg_tls_probe
EXPOSE 1812/udp 1813/udp
ENTRYPOINT ["/usr/local/bin/usg-radius"]
CMD ["/etc/radius/config.json"]
