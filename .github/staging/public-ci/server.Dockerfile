# syntax=docker/dockerfile:1.7
FROM docker.io/library/rust:1.94-alpine@sha256:77237dd363a0b127bb5ef532c2d64c0deb380b738e43a9c4bdac73398d6d0a08 AS builder
RUN apk add --no-cache build-base musl-dev pkgconfig openssl-dev openssl-libs-static cmake perl
WORKDIR /build
ENV OPENSSL_STATIC=1
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY third_party third_party
COPY examples examples
COPY benches benches
RUN rustc -Vv && cargo build --release --locked -p radius-server --no-default-features --features observability,tls,revocation --bin usg-radius && strip target/release/usg-radius
FROM docker.io/library/alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS runtime
# Upstream Alpine uses GID 999 for ping. Reserve that ID for this service.
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates libgcc \
       'busybox>=1.37.0-r24' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0' \
    && delgroup ping \
    && addgroup -g 999 radius \
    && adduser -D -H -u 999 -G radius -s /sbin/nologin radius \
    && mkdir -p /etc/radius /var/log/radius /usr/share/usg-radius/migrations/accounting \
    && chown -R radius:radius /etc/radius /var/log/radius
COPY --from=builder /build/target/release/usg-radius /usr/local/bin/usg-radius
COPY examples/configs/docker.json /etc/radius/config.example.json
# PostgreSQL accounting schema for a DBA to copy out and run with psql (the server
# runs no DDL, and there is no psql here). Root-owned and read-only for the
# service user. upgrade_single_role.sql includes the others by relative path, so
# they stay in one directory. The directory is made above, because --chmod would
# also apply to directories that COPY creates and leave them without x.
COPY --chown=0:0 --chmod=0644 crates/radius-server/migrations/accounting/*.sql \
     /usr/share/usg-radius/migrations/accounting/
USER 999:999
# RADIUS auth (1812/udp) + accounting (1813/udp, config accounting_port); health (2812/tcp); metrics (3812/tcp)
EXPOSE 1812/udp 1813/udp 2812/tcp 3812/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/usg-radius", "--version"]
ENTRYPOINT ["/usr/local/bin/usg-radius"]
CMD ["/etc/radius/config.json"]
