# usg-radius-ui

Operator UI for the RADIUS server — a Cloudscape SPA served by a small Rust/axum
BFF, shipped as a single container (`usg-radius-ui`). Mirrors the `usg-tacacs/ui`
pattern. See [the design plan](../docs/docs/development/UI_AND_POLICY_PLAN.md).

```
ui/
  web/   React + TypeScript + Vite + Cloudscape SPA
  bff/   Rust + axum backend-for-frontend (serves the SPA, aggregates /metrics)
  Dockerfile   3-stage build (node SPA -> rust BFF -> Iron Bank Alpine runtime)
```

## Status (Phase 0)

Read-only **Dashboard** (live service health + metrics scraped from the RADIUS
server). Sessions / Clients / Users / Policy are placeholders pending the server
management API and policy engine (Phases 1–3 in the plan).

## Local dev

```bash
# Terminal 1 — BFF (point it at a reachable radius metrics/health endpoint)
cd ui/bff
RADIUS_METRICS_URL=http://localhost:3812 RADIUS_HEALTH_URL=http://localhost:2812 cargo run

# Terminal 2 — SPA dev server (proxies /api to the BFF on :8088)
cd ui/web
npm install
npm run dev
```

## Container

Built by the release pipeline (`build-image` matrix, `ui` component) for amd64 +
arm64 → `ghcr.io/192d-wing/usg-radius-ui:<tag>`.

```bash
docker build -t usg-radius-ui ./ui     # context is ui/
```

## Deploy

```bash
kubectl apply -k deploy/ui          # into the existing `radius` namespace
kubectl -n radius port-forward svc/usg-radius-ui 8088:80   # quick look
```

The quick look shows no data once `UI_PROXY_SECRET` is set (see [Auth](#auth)).

Front with oauth2-proxy (Keycloak OIDC) + an ingress for real access. The
NetworkPolicy in `deploy/ui` lets only oauth2-proxy connect to the BFF.

## Auth

- **UI**: oauth2-proxy as a reverse proxy (Keycloak). The BFF accepts its
  `X-Forwarded-User`, `-Email` and `-Groups` headers only with the secret in
  `UI_PROXY_SECRET`, which both share. `GET /api/me` shows the result. Without the
  secret the BFF ignores who is signed in. Setup:
  [Management API Authentication](../docs/docs/security/mgmt-api-auth.md#the-signed-in-user-of-the-ui).
- The BFF talks to the RADIUS server's in-cluster health/metrics over plain HTTP
  (`RADIUS_METRICS_URL`, `RADIUS_HEALTH_URL`).
