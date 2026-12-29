# SPDX-License-Identifier: Apache-2.0
ARG NODE_IMAGE
ARG RUST_IMAGE
ARG IRON_BANK_IMAGE
FROM ${NODE_IMAGE} AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM ${RUST_IMAGE} AS bff
RUN apk add --no-cache build-base musl-dev cmake perl
WORKDIR /bff
COPY bff/ ./
RUN cargo build --release --locked --features mtls

FROM ${IRON_BANK_IMAGE} AS runtime
RUN apk add --no-cache ca-certificates \
    && addgroup -g 999 ui \
    && adduser -D -H -u 999 -G ui -s /sbin/nologin ui
COPY --from=bff /bff/target/release/radius-ui-bff /usr/local/bin/radius-ui-bff
COPY --from=web /web/dist /app/web
USER 999:999
EXPOSE 8088
ENV UI_STATIC_DIR=/app/web
ENTRYPOINT ["/usr/local/bin/radius-ui-bff"]
