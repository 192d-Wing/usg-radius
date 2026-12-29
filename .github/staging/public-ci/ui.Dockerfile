# syntax=docker/dockerfile:1.7
FROM docker.io/library/node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN node --version && npm --version && npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build
FROM docker.io/library/rust:1.94-alpine@sha256:77237dd363a0b127bb5ef532c2d64c0deb380b738e43a9c4bdac73398d6d0a08 AS bff
RUN apk add --no-cache build-base musl-dev cmake perl
WORKDIR /bff
COPY bff/ ./
RUN rustc -Vv && cargo build --release --locked --features mtls
FROM docker.io/library/alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS runtime
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates \
       'busybox>=1.37.0-r24' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0' \
    && delgroup ping \
    && addgroup -g 999 ui \
    && adduser -D -H -u 999 -G ui -s /sbin/nologin ui
COPY --from=bff /bff/target/release/radius-ui-bff /usr/local/bin/radius-ui-bff
COPY --from=web /web/dist /app/web
USER 999:999
EXPOSE 8088
ENV UI_STATIC_DIR=/app/web
ENTRYPOINT ["/usr/local/bin/radius-ui-bff"]
