# SPDX-License-Identifier: Apache-2.0
ARG RUST_IMAGE
ARG IRON_BANK_IMAGE
FROM ${RUST_IMAGE} AS builder
RUN apk add --no-cache build-base musl-dev cmake perl linux-headers pkgconf openssl-dev openssl-libs-static
ENV OPENSSL_STATIC=1
WORKDIR /build
COPY . .
RUN cargo build --release --locked -p radius-server --no-default-features \
      --features observability,tls,revocation --bin usg-radius \
    && strip target/release/usg-radius

FROM ${IRON_BANK_IMAGE} AS runtime
RUN apk add --no-cache ca-certificates libgcc \
    && addgroup -g 999 radius \
    && adduser -D -H -u 999 -G radius -s /sbin/nologin radius \
    && mkdir -p /etc/radius /var/log/radius /usr/share/usg-radius/migrations/accounting \
    && chown radius:radius /etc/radius /var/log/radius
COPY --from=builder /build/target/release/usg-radius /usr/local/bin/usg-radius
COPY examples/configs/docker.json /etc/radius/config.example.json
COPY --chown=0:0 --chmod=0644 crates/radius-server/migrations/accounting/*.sql \
     /usr/share/usg-radius/migrations/accounting/
USER 999:999
EXPOSE 1812/udp 1813/udp 2812/tcp 3812/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/usg-radius", "--version"]
ENTRYPOINT ["/usr/local/bin/usg-radius"]
CMD ["/etc/radius/config.json"]
