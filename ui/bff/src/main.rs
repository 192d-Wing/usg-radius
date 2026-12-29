// SPDX-License-Identifier: Apache-2.0
//! Backend-for-frontend for the usg-radius operator UI.
//!
//! Serves the Cloudscape SPA and aggregates the RADIUS server's health/metrics
//! into a small JSON API. Authentication is enforced upstream by oauth2-proxy
//! (Keycloak OIDC); see [`identity`] for how the signed-in user is established.

mod handlers;
mod identity;
#[cfg(test)]
mod tests;

use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use identity::ProxySecret;
use std::net::SocketAddr;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

#[derive(Clone)]
pub struct AppState {
    pub http: reqwest::Client,
    /// Base URL of the RADIUS server metrics port, e.g.
    /// `http://usg-radius-internal.radius.svc:3812`.
    pub radius_metrics_url: String,
    /// Base URL of the RADIUS server health port, e.g.
    /// `http://usg-radius-internal.radius.svc:2812`.
    pub radius_health_url: String,
    /// Base URL of the RADIUS server management API, e.g.
    /// `https://usg-radius-internal.radius.svc:4812`.
    pub radius_api_url: String,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Build the HTTP client used to call the RADIUS management API. With the `mtls`
/// feature (and `RADIUS_API_CLIENT_CERT`/`_KEY` set) the client presents a client
/// certificate so the mgmt API can require mTLS; otherwise it is plain HTTP — the
/// default, keeping the musl build free of a TLS backend (terminate mTLS at the
/// service mesh instead).
fn build_http_client() -> anyhow::Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        // The BFF only ever calls in-cluster services (health/metrics/mgmt on the
        // pod network). Never route those through an environment HTTP(S)_PROXY —
        // some clusters inject a node-level proxy (e.g. for registry pulls) that
        // would otherwise hijack and break these in-cluster requests.
        .no_proxy()
        // Resolve DNS with the pure-Rust hickory resolver instead of the system
        // getaddrinfo. The internal Service is dual-stack (its name returns both A
        // and AAAA records); musl's resolver mishandles that dual-stack answer and
        // every upstream call fails, even though both ClusterIPs are individually
        // reachable. hickory returns both families and reqwest connects correctly.
        .hickory_dns(true);
    Ok(configure_mtls(builder)?.build()?)
}

#[cfg(feature = "mtls")]
fn configure_mtls(builder: reqwest::ClientBuilder) -> anyhow::Result<reqwest::ClientBuilder> {
    let (Some(cert), Some(key)) = (
        std::env::var("RADIUS_API_CLIENT_CERT").ok(),
        std::env::var("RADIUS_API_CLIENT_KEY").ok(),
    ) else {
        tracing::warn!(
            "mtls feature built but RADIUS_API_CLIENT_CERT/_KEY are not set; calling the mgmt \
             API without a client certificate"
        );
        return Ok(builder);
    };
    // reqwest::Identity::from_pem wants the cert and key concatenated in one PEM.
    let mut pem = std::fs::read(&cert)?;
    pem.push(b'\n');
    pem.extend_from_slice(&std::fs::read(&key)?);
    let mut builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
    if let Ok(ca) = std::env::var("RADIUS_API_CA") {
        let ca_pem = std::fs::read(&ca)?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&ca_pem)?);
    }
    Ok(builder)
}

#[cfg(not(feature = "mtls"))]
fn configure_mtls(builder: reqwest::ClientBuilder) -> anyhow::Result<reqwest::ClientBuilder> {
    Ok(builder)
}

/// All routes. `/healthz` and the static files need no identity.
fn app(state: AppState, secret: ProxySecret, static_dir: &str) -> Router {
    // SPA: serve files, fall back to index.html for client-side routes.
    let index = format!("{static_dir}/index.html");
    let spa = ServeDir::new(static_dir).not_found_service(ServeFile::new(index));

    let api = Router::new()
        .route("/me", get(handlers::me))
        .route("/health", get(handlers::health))
        .route("/overview", get(handlers::overview))
        .route("/status", get(handlers::status))
        .route("/clients", get(handlers::clients))
        .route("/users", get(handlers::users))
        .route("/sessions", get(handlers::sessions))
        .route(
            "/policy",
            get(handlers::policy_get).put(handlers::policy_put),
        )
        .route("/dictionary", get(handlers::dictionary))
        .route("/policy/dry-run", post(handlers::policy_dry_run))
        // Every API route above goes through this check.
        .layer(middleware::from_fn_with_state(secret, identity::establish))
        .with_state(state);

    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .nest("/api", api)
        .fallback_service(spa)
        .layer(TraceLayer::new_for_http())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,radius_ui_bff=debug".into()),
        )
        .init();

    let state = AppState {
        http: build_http_client()?,
        radius_metrics_url: env_or(
            "RADIUS_METRICS_URL",
            "http://usg-radius-internal.radius.svc:3812",
        ),
        radius_health_url: env_or(
            "RADIUS_HEALTH_URL",
            "http://usg-radius-internal.radius.svc:2812",
        ),
        radius_api_url: env_or(
            "RADIUS_API_URL",
            "https://usg-radius-internal.radius.svc:4812",
        ),
    };
    let listen: SocketAddr = env_or("BFF_LISTEN", "0.0.0.0:8088").parse()?;
    let static_dir = env_or("UI_STATIC_DIR", "/app/web");

    let secret = ProxySecret::from_env()?;
    if !secret.is_configured() {
        tracing::warn!(
            "{} is not set or blank: the identity of the signed-in user is ignored and not sent \
             to the management API",
            identity::SECRET_VAR
        );
    }
    let metrics = state.radius_metrics_url.clone();
    let app = app(state, secret, &static_dir);

    tracing::info!(%listen, %metrics, "radius-ui-bff listening");
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}
