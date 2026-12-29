//! Management API.
//!
//! Exposes the running configuration (clients, users — secrets redacted), server
//! status, active sessions, and the live authorization policy (editable via PUT)
//! as JSON for the operator UI. Behind the `observability` feature (pulls in axum).
//!
//! The management listener requires explicit configuration, verified client
//! certificates, and an IAM-style access policy. Forwarded identities require
//! a verified proxy certificate with the configured leaf fingerprint.

#[cfg(feature = "observability")]
use crate::access::{AccessContext, AccessPolicy};
#[cfg(feature = "observability")]
use crate::access_rules::{ContextSources, ROUTES, SOURCE_IP};
#[cfg(feature = "observability")]
use crate::accounting::AccountingHandler;
#[cfg(feature = "observability")]
use crate::audit::{AuditEntry, AuditEventType, AuditLogger, IdentitySource, bounded_identity};
#[cfg(all(feature = "observability", feature = "tls"))]
use crate::audit::{EventSampler, Sample};
#[cfg(feature = "observability")]
use crate::config::Config;
#[cfg(feature = "observability")]
use crate::log_escape::LogEscaped;
#[cfg(feature = "observability")]
use crate::policy::{Decision, Dictionary, PolicyConfig, RequestContext, dictionary};
#[cfg(feature = "observability")]
use crate::state::SharedSessionManager;
#[cfg(all(feature = "observability", any(feature = "tls", test)))]
use axum::body::Body;
#[cfg(all(feature = "observability", test))]
use axum::extract::ConnectInfo;
#[cfg(feature = "observability")]
use axum::{
    Extension, Json, Router,
    extract::{Request, State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
#[cfg(feature = "observability")]
use serde::Deserialize;
#[cfg(feature = "observability")]
use serde::Serialize;
#[cfg(feature = "observability")]
use std::collections::HashMap;
#[cfg(feature = "observability")]
use std::net::IpAddr;
#[cfg(all(feature = "observability", any(feature = "tls", test)))]
use std::net::SocketAddr;
#[cfg(feature = "observability")]
use std::sync::{Arc, PoisonError, RwLock};
#[cfg(all(feature = "observability", feature = "tls"))]
use std::time::Duration;
#[cfg(feature = "observability")]
use std::time::Instant;
#[cfg(all(feature = "observability", feature = "tls"))]
use tokio::sync::Semaphore;
#[cfg(feature = "observability")]
use tower_http::trace::TraceLayer;

/// A live-swappable handle to the IAM access policy, so it can be reloaded from
/// disk (e.g. on SIGHUP) without restarting the server. The request path takes a
/// brief read lock and clones the inner `Arc` out before evaluating.
#[cfg(feature = "observability")]
pub type SharedAccessPolicy = Arc<RwLock<Arc<AccessPolicy>>>;

/// Optional security configuration for the management API. When `access_policy`
/// is `Some`, every request is authorized against it (IAM-style ABAC, default
/// deny). When `None`, the API is open (today's behavior) — the caller logs a
/// warning. Defaults to fully open.
#[cfg(feature = "observability")]
#[derive(Clone, Default)]
pub struct MgmtSecurity {
    /// The loaded IAM-style access policy. `Some` ⇒ authorization is enforced.
    /// Held behind a lock so it can be hot-reloaded from disk.
    pub access_policy: Option<SharedAccessPolicy>,
    /// Trust forwarded `X-Auth-Request-*` identity headers when building the
    /// principal even if no client certificate authenticated the peer. The
    /// default is false.
    pub trust_forwarded_identity: bool,
    /// Where authorization denials are recorded (if configured).
    pub audit: Option<Arc<AuditLogger>>,
}

/// Reload the IAM access policy from `path` into `cell`, validating it **before**
/// swapping. On any read/parse/validation error the currently-loaded policy is
/// kept and an error returned — a bad edit can never disable authorization or
/// fail open. Safe to call from a signal handler task (e.g. SIGHUP).
///
/// `sources` is what this listener can tell the policy about a caller (see
/// [`crate::config::MgmtConfig::context_sources`]).
#[cfg(feature = "observability")]
pub fn reload_access_policy(
    cell: &SharedAccessPolicy,
    path: &str,
    sources: ContextSources,
) -> Result<(), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let parsed =
        AccessPolicy::from_json(&raw, sources).map_err(|e| format!("refused {path}: {e}"))?;
    *cell.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(parsed);
    Ok(())
}

/// Identity parsed from a verified mTLS client certificate.
#[cfg(feature = "observability")]
#[derive(Clone, Debug, Default)]
pub struct CertIdentity {
    /// Every CN of the subject, in order. Empty if one of them cannot be read:
    /// a `Deny` on it would not apply, so the policy gets no CN at all.
    pub common_names: Vec<String>,
    /// Every OU of the subject, by the same rule.
    pub org_units: Vec<String>,
    /// DNS names, email addresses, URIs and IP addresses, by the same rule.
    /// Other types, such as a UPN, are left out.
    pub sans: Vec<String>,
    /// Lowercase hex SHA-256 of the DER certificate.
    pub fingerprint_sha256: String,
}

/// Per-connection context that both listeners attach to each request: the
/// verified client identity (never set over plain HTTP) and the address of the
/// TCP peer. Without `cert` the caller is unauthenticated, whatever its address.
#[cfg(feature = "observability")]
#[derive(Clone)]
struct ConnContext {
    cert: Option<Arc<CertIdentity>>,
    /// Canonical, see [`ConnContext::new`].
    peer_ip: IpAddr,
}

#[cfg(all(feature = "observability", any(feature = "tls", test)))]
impl ConnContext {
    /// The listeners bind `[::]`, so an IPv4 caller arrives as `::ffff:a.b.c.d`.
    /// It is converted to `a.b.c.d` here, for the access policy and the audit
    /// record alike.
    fn new(cert: Option<Arc<CertIdentity>>, peer: SocketAddr) -> Self {
        ConnContext {
            cert,
            peer_ip: peer.ip().to_canonical(),
        }
    }
}

/// Shared state for the management API.
#[cfg(feature = "observability")]
#[derive(Clone)]
pub struct MgmtState {
    config: Arc<Config>,
    session_manager: Arc<SharedSessionManager>,
    /// The live authorization policy (editable via PUT).
    policy: Arc<RwLock<PolicyConfig>>,
    /// Where PUT persists the policy (if configured).
    policy_file: Option<Arc<str>>,
    /// IAM-style authorization + audit (None ⇒ open API).
    security: MgmtSecurity,
    /// Live accounting sessions, shared with the request path. `None` ⇒ the
    /// `sessions` endpoint returns an empty list.
    accounting: Option<Arc<dyn AccountingHandler>>,
    /// Live RadSec connections, for originating CoA/Disconnect (RFC 5176).
    coa_registry: Arc<crate::coa::NasRegistry>,
    started: Instant,
}

#[cfg(feature = "observability")]
impl MgmtState {
    pub fn new(
        config: Arc<Config>,
        session_manager: Arc<SharedSessionManager>,
        policy: Arc<RwLock<PolicyConfig>>,
        policy_file: Option<Arc<str>>,
        security: MgmtSecurity,
        accounting: Option<Arc<dyn AccountingHandler>>,
        coa_registry: Arc<crate::coa::NasRegistry>,
    ) -> Self {
        Self {
            config,
            session_manager,
            policy,
            policy_file,
            security,
            accounting,
            coa_registry,
            started: Instant::now(),
        }
    }
}

#[cfg(feature = "observability")]
#[derive(Serialize)]
struct StatusDto {
    version: &'static str,
    uptime_seconds: u64,
    listen_address: String,
    listen_port: u16,
    clients: usize,
    users: usize,
    backend_up: bool,
}

/// Client without the shared secret.
#[cfg(feature = "observability")]
#[derive(Serialize)]
struct ClientDto {
    address: String,
    name: Option<String>,
    enabled: bool,
    nas_identifier: Option<String>,
}

/// User without the password.
#[cfg(feature = "observability")]
#[derive(Serialize)]
struct UserDto {
    username: String,
    attributes: HashMap<String, String>,
}

#[cfg(feature = "observability")]
async fn status(State(st): State<MgmtState>) -> Json<StatusDto> {
    let backend_up = st.session_manager.health_check().await.is_ok();
    Json(StatusDto {
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: st.started.elapsed().as_secs(),
        listen_address: st.config.listen_address.clone(),
        listen_port: st.config.listen_port,
        clients: st.config.clients.len(),
        users: st.config.users.len(),
        backend_up,
    })
}

#[cfg(feature = "observability")]
async fn clients(State(st): State<MgmtState>) -> Json<Vec<ClientDto>> {
    Json(
        st.config
            .clients
            .iter()
            .map(|c| ClientDto {
                address: c.address.clone(),
                name: c.name.clone(),
                enabled: c.enabled,
                nas_identifier: c.nas_identifier.clone(),
            })
            .collect(),
    )
}

#[cfg(feature = "observability")]
async fn users(State(st): State<MgmtState>) -> Json<Vec<UserDto>> {
    Json(
        st.config
            .users
            .iter()
            .map(|u| UserDto {
                username: u.username.clone(),
                attributes: u.attributes.clone(),
            })
            .collect(),
    )
}

/// One active accounting session for the operator UI.
#[cfg(feature = "observability")]
#[derive(Serialize)]
struct SessionDto {
    session_id: String,
    username: String,
    nas_ip: String,
    nas_id: Option<String>,
    framed_ip: Option<String>,
    start_time: u64,
    last_update: u64,
    session_time: u32,
    input_octets: u64,
    output_octets: u64,
    input_packets: u64,
    output_packets: u64,
}

#[cfg(feature = "observability")]
impl From<&crate::accounting::Session> for SessionDto {
    fn from(s: &crate::accounting::Session) -> Self {
        SessionDto {
            session_id: s.session_id.clone(),
            username: s.username.clone(),
            nas_ip: s.nas_ip.to_string(),
            nas_id: s.nas_id.clone(),
            framed_ip: s.framed_ip.map(|ip| ip.to_string()),
            start_time: s.start_time,
            last_update: s.last_update,
            session_time: s.session_time,
            input_octets: s.input_octets,
            output_octets: s.output_octets,
            input_packets: s.input_packets,
            output_packets: s.output_packets,
        }
    }
}

/// Active accounting sessions, read from the shared accounting handler. Returns an
/// empty list when accounting is not wired in. Sorted by most-recently-updated so
/// the UI shows the freshest sessions first.
#[cfg(feature = "observability")]
async fn sessions(State(st): State<MgmtState>) -> Json<Vec<SessionDto>> {
    let Some(handler) = &st.accounting else {
        return Json(Vec::new());
    };
    let mut active = handler.get_active_sessions().await;
    active.sort_by_key(|s| std::cmp::Reverse(s.last_update));
    Json(active.iter().map(SessionDto::from).collect())
}

/// The currently loaded authorization policy.
#[cfg(feature = "observability")]
async fn policy(State(st): State<MgmtState>) -> Json<PolicyConfig> {
    let p = st
        .policy
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    Json(p)
}

/// Replace the authorization policy: validate it, persist to
/// POLICY_FILE (if configured), then swap the in-memory policy.
#[cfg(feature = "observability")]
async fn policy_put(
    State(st): State<MgmtState>,
    Json(new_policy): Json<PolicyConfig>,
) -> Result<Json<PolicyConfig>, (StatusCode, String)> {
    new_policy
        .validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    if let Some(path) = &st.policy_file {
        let json = serde_json::to_string_pretty(&new_policy)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        // Atomic write: write a temp file then rename over the target, so a crash
        // mid-write can't leave a truncated/corrupt POLICY_FILE. Async I/O to avoid
        // blocking the runtime worker.
        let tmp = format!("{path}.tmp");
        let persist = async {
            tokio::fs::write(&tmp, &json).await?;
            tokio::fs::rename(&tmp, path.as_ref()).await
        };
        persist.await.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to persist policy to {path}: {e}"),
            )
        })?;
    }

    *st.policy.write().unwrap_or_else(PoisonError::into_inner) = new_policy.clone();
    tracing::info!("authorization policy updated");
    if let Some(warning) = new_policy.warning() {
        tracing::warn!("{warning}");
    }
    Ok(Json(new_policy))
}

/// The attribute + operator dictionary that drives the Condition Studio.
#[cfg(feature = "observability")]
async fn dictionary_handler() -> Json<Dictionary> {
    Json(dictionary())
}

/// Dry-run body: evaluate a candidate policy against a sample request.
#[cfg(feature = "observability")]
#[derive(Deserialize)]
struct DryRunRequest {
    policy: PolicyConfig,
    request: RequestContext,
}

/// Evaluate a candidate policy against a request without saving it ("what-if"):
/// the decision the server would take. A policy that PUT refuses is refused
/// here too.
#[cfg(feature = "observability")]
async fn policy_dry_run(
    Json(body): Json<DryRunRequest>,
) -> Result<Json<Decision>, (StatusCode, String)> {
    body.policy
        .validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(
        crate::policy_enforce::enforce(&body.policy, &body.request).decision,
    ))
}

/// Map an HTTP method + path to the granular IAM `(action, resource)` it requires.
/// Unknown routes return `None`, which the middleware treats as deny.
#[cfg(feature = "observability")]
fn route_action(method: &Method, path: &str) -> Option<(&'static str, &'static str)> {
    ROUTES
        .iter()
        .find(|r| r.method == method.as_str() && r.path == path)
        .map(|r| (r.action, r.resource))
}

/// The value of a header that occurs once and is visible ASCII. Several
/// values are ambiguous, so they are no value.
#[cfg(feature = "observability")]
fn single_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok().map(str::to_string)
}

/// Who sent a request. Policy evaluation and the denial records both read the
/// caller through this type, so they apply the same trust rule to the
/// forwarded identity headers.
#[cfg(feature = "observability")]
struct Caller<'a> {
    cert: Option<&'a CertIdentity>,
    headers: &'a HeaderMap,
    /// Whether the `X-Auth-Request-*` headers are honored. They are spoofable
    /// unless the channel itself is authenticated, so only over verified mTLS
    /// (cert present), or when `trust_forwarded_identity` is on.
    forwarded_trusted: bool,
}

#[cfg(feature = "observability")]
impl<'a> Caller<'a> {
    fn new(
        conn: Option<&'a ConnContext>,
        headers: &'a HeaderMap,
        trust_forwarded_identity: bool,
    ) -> Self {
        let cert = conn.and_then(|c| c.cert.as_deref());
        Caller {
            cert,
            headers,
            forwarded_trusted: cert.is_some() && trust_forwarded_identity,
        }
    }

    /// A forwarded identity header, if it is trusted and unambiguous.
    fn forwarded(&self, name: &str) -> Option<String> {
        self.forwarded_trusted
            .then(|| single_header(self.headers, name))
            .flatten()
    }

    /// The groups in all trusted groups headers. `None` if one of them is not
    /// visible ASCII: the list would be incomplete, and a `Deny` on a group
    /// that is missing from it would not apply.
    fn forwarded_groups(&self) -> Option<Vec<String>> {
        if !self.forwarded_trusted {
            return None;
        }
        let lists: Vec<&str> = self
            .headers
            .get_all(FORWARDED_GROUPS)
            .iter()
            .map(|v| v.to_str().ok())
            .collect::<Option<_>>()?;
        let groups = lists.iter().flat_map(|list| list.split(','));
        Some(groups.map(|group| group.trim().to_string()).collect())
    }

    /// Every readable name in the user headers, for the record of a caller
    /// whose user policy evaluation did not see.
    fn claimed_users(&self) -> Option<String> {
        let names: Vec<&str> = self
            .headers
            .get_all(FORWARDED_USER)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter(|v| !v.trim().is_empty())
            .collect();
        (!names.is_empty()).then(|| names.join(", "))
    }

    /// The identity to record for this caller.
    fn attribution(&self) -> Attribution {
        let named = |v: &String| !v.trim().is_empty();
        let trusted = self.forwarded(FORWARDED_USER).filter(named);
        let mut attribution = Attribution {
            principal: "unknown".to_string(),
            source: IdentitySource::None,
            forwarded_user: None,
            unverified_user: if trusted.is_none() {
                self.claimed_users()
            } else {
                None
            },
        };
        if let Some(cert) = self.cert {
            let names: Vec<String> = cert
                .common_names
                .iter()
                .filter(|v| named(v))
                .cloned()
                .collect();
            (attribution.principal, attribution.source) = if names.is_empty() {
                (
                    cert.fingerprint_sha256.clone(),
                    IdentitySource::ClientCertificateFingerprint,
                )
            } else {
                (names.join(", "), IdentitySource::ClientCertificateCn)
            };
            attribution.forwarded_user = trusted;
        } else if let Some(user) = trusted {
            attribution.principal = user;
            attribution.source = IdentitySource::ForwardedHeader;
        }
        attribution
    }
}

/// Who a denied request or a CoA/Disconnect is attributed to. `source` is set
/// by the server alone, so it says what `principal` is worth whatever its text
/// looks like.
#[cfg(feature = "observability")]
struct Attribution {
    principal: String,
    source: IdentitySource,
    /// User forwarded over a verified client certificate.
    forwarded_user: Option<String>,
    /// User claimed in a header that policy evaluation ignored: an untrusted
    /// one, or several, of which it cannot tell the right one.
    unverified_user: Option<String>,
}

#[cfg(feature = "observability")]
const FORWARDED_USER: &str = "x-auth-request-user";
#[cfg(feature = "observability")]
const FORWARDED_GROUPS: &str = "x-auth-request-groups";

/// Build the ABAC [`AccessContext`] for a request from the merged principal: the
/// verified mTLS client cert (if any) and the oauth2-proxy identity headers
/// (only when [`Caller`] trusts them).
#[cfg(feature = "observability")]
fn build_access_context(
    action: &str,
    resource: &str,
    method: &Method,
    conn: Option<&ConnContext>,
    headers: &HeaderMap,
    trust_forwarded_identity: bool,
) -> AccessContext {
    let mut ctx = AccessContext::new();
    ctx.set("request:Action", Some(action))
        .set("request:Resource", Some(resource))
        .set("request:Method", Some(method.as_str()));

    let caller = Caller::new(conn, headers, trust_forwarded_identity);
    if let Some(c) = caller.cert {
        ctx.set_multi("tls:ClientCN", c.common_names.iter().cloned())
            .set_multi("tls:ClientOU", c.org_units.iter().cloned())
            .set("tls:Fingerprint", Some(c.fingerprint_sha256.clone()))
            .set_multi("tls:ClientSAN", c.sans.iter().cloned());
    }
    if let Some(c) = conn {
        ctx.set(SOURCE_IP, Some(c.peer_ip.to_string()));
    }

    ctx.set("identity:User", caller.forwarded(FORWARDED_USER))
        .set("identity:Email", caller.forwarded("x-auth-request-email"))
        .set_multi(
            "identity:Group",
            caller.forwarded_groups().unwrap_or_default(),
        );
    ctx
}

/// Require verified connection identity and an allowing access policy.
/// Maps the route to its IAM action/resource, builds the ABAC context from the
/// connection + headers, evaluates the policy (default deny), and returns 403 on
/// denial while auditing it.
#[cfg(feature = "observability")]
async fn authorize(State(st): State<MgmtState>, req: Request, next: Next) -> Response {
    // Clone the current policy Arc out of the swappable cell, then drop the lock —
    // so a concurrent SIGHUP reload never blocks (or is blocked by) evaluation.
    let policy = match &st.security.access_policy {
        Some(cell) => Arc::clone(&cell.read().unwrap_or_else(PoisonError::into_inner)),
        None => {
            return (StatusCode::FORBIDDEN, "management access policy required").into_response();
        }
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let Some((action, resource)) = route_action(&method, &path) else {
        return (StatusCode::FORBIDDEN, "unknown management route").into_response();
    };

    let conn = req.extensions().get::<ConnContext>().cloned();
    let trusted_proxy = st.trusted_proxy(conn.as_ref());
    let ctx = build_access_context(
        action,
        resource,
        &method,
        conn.as_ref(),
        req.headers(),
        trusted_proxy,
    );
    let mut decision = policy.evaluate(action, resource, &ctx);
    if conn.as_ref().is_none_or(|context| context.cert.is_none()) {
        decision.allowed = false;
        decision.reason = "verified management client certificate required".into();
    }

    if decision.allowed {
        tracing::debug!(action, resource, reason = ?LogEscaped(&decision.reason), "mgmt access allowed");
        return next.run(req).await;
    }

    // Deny: audit + 403.
    let who = Caller::new(conn.as_ref(), req.headers(), trusted_proxy).attribution();
    tracing::warn!(
        action,
        resource,
        principal = ?LogEscaped(&who.principal),
        identity_source = who.source.as_str(),
        forwarded_user = LogEscaped::optional(who.forwarded_user.as_deref()),
        unverified_user = LogEscaped::optional(who.unverified_user.as_deref()),
        reason = ?LogEscaped(&decision.reason),
        "mgmt access DENIED"
    );
    if let Some(audit) = &st.security.audit {
        let mut entry = AuditEntry::new(AuditEventType::UnauthorizedClient)
            .with_username(bounded_identity(&who.principal))
            .with_details(format!("mgmt {action} on {resource}: {}", decision.reason));
        entry.identity_source = Some(who.source);
        entry.forwarded_user = who.forwarded_user.as_deref().map(bounded_identity);
        entry.unverified_user = who.unverified_user.as_deref().map(bounded_identity);
        if let Some(c) = &conn {
            entry = entry.with_client_ip(c.peer_ip);
        }
        audit.log(entry).await;
    }
    (StatusCode::FORBIDDEN, format!("{}\n", decision.reason)).into_response()
}

#[cfg(feature = "observability")]
impl MgmtState {
    fn trusted_proxy(&self, conn: Option<&ConnContext>) -> bool {
        let Some(cert) = conn.and_then(|context| context.cert.as_ref()) else {
            return false;
        };
        self.security.trust_forwarded_identity
            && self.config.mgmt.as_ref().is_some_and(|mgmt| {
                mgmt.trust_forwarded_identity
                    && mgmt
                        .forwarded_identity_proxy_fingerprint
                        .as_ref()
                        .is_some_and(|pin| pin.eq_ignore_ascii_case(&cert.fingerprint_sha256))
            })
    }
}

/// Build the management API router with mandatory authorization middleware.
///
/// [`start_mgmt_server`] supplies the verified client certificate and TCP peer.
/// Requests without that certificate or an access policy are denied.
#[cfg(feature = "observability")]
pub fn create_mgmt_server(
    config: Arc<Config>,
    session_manager: Arc<SharedSessionManager>,
    policy_cfg: Arc<RwLock<PolicyConfig>>,
    policy_file: Option<Arc<str>>,
    security: MgmtSecurity,
    accounting: Option<Arc<dyn AccountingHandler>>,
    coa_registry: Arc<crate::coa::NasRegistry>,
) -> Router {
    let state = MgmtState::new(
        config,
        session_manager,
        policy_cfg,
        policy_file,
        security,
        accounting,
        coa_registry,
    );
    Router::new()
        .route("/api/v1/status", get(status))
        .route("/api/v1/clients", get(clients))
        .route("/api/v1/users", get(users))
        .route("/api/v1/sessions", get(sessions))
        .route("/api/v1/policy", get(policy).put(policy_put))
        .route("/api/v1/dictionary", get(dictionary_handler))
        .route("/api/v1/policy/dry-run", post(policy_dry_run))
        .route("/api/v1/coa", post(coa))
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// What to do to the targeted session.
#[cfg(feature = "observability")]
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum CoaAction {
    /// Terminate the session (Disconnect-Request).
    Disconnect,
    /// Change authorization in place (CoA-Request).
    Coa,
}

#[cfg(feature = "observability")]
impl CoaAction {
    fn as_str(&self) -> &'static str {
        match self {
            CoaAction::Disconnect => "disconnect",
            CoaAction::Coa => "coa",
        }
    }
}

/// `POST /api/v1/coa` body: which NAS, which session, and what to do. Unknown
/// keys are refused: a misspelled identifier would otherwise be left out, and
/// the NAS would apply the request to more sessions (RFC 5176 §3).
#[cfg(feature = "observability")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoaBody {
    /// NAS identity — its RadSec client-cert Common Name.
    nas: String,
    action: CoaAction,
    /// Session-identifying attributes (RFC 5176 §3); at least one is needed,
    /// up to `user_name`. The NAS compares `user_name` with the name it holds
    /// for each session. An anonymous identity (such as `@example.com`) can
    /// match the sessions of many users; set `acct_session_id` too to mean one.
    #[serde(default, deserialize_with = "not_null")]
    acct_session_id: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    calling_station_id: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    nas_port_id: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    user_name: Option<String>,
    /// NAS-identifying attributes (RFC 5176 §3), for a RadSec peer that serves
    /// several NASes. They do not identify a session.
    #[serde(default, deserialize_with = "not_null")]
    nas_ip_address: Option<std::net::Ipv4Addr>,
    #[serde(default, deserialize_with = "not_null")]
    nas_ipv6_address: Option<std::net::Ipv6Addr>,
    #[serde(default, deserialize_with = "not_null")]
    nas_identifier: Option<String>,
    /// For `action = "coa"` only, which needs at least one: authorization
    /// changes to apply, named like policy reply attributes (e.g. `Filter-Id`,
    /// `Tunnel-Private-Group-ID`).
    #[serde(default)]
    changes: Vec<CoaChange>,
}

/// An identifier that is present must have a value. A `null`, from a caller whose
/// lookup found nothing, would otherwise count as left out and widen the match
/// to more sessions, like a misspelled key.
#[cfg(feature = "observability")]
fn not_null<'de, D, T>(value: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(value).map(Some)
}

/// One entry of [`CoaBody::changes`].
#[cfg(feature = "observability")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoaChange {
    name: String,
    value: String,
}

/// `POST /api/v1/coa` result.
#[cfg(feature = "observability")]
#[derive(Serialize)]
struct CoaResult {
    /// `"ack"` or `"nak"`.
    result: &'static str,
    /// The RADIUS response code (41/44 = ACK, 42/45 = NAK).
    code: u8,
    /// The first of `error_causes`, and its name if RFC 5176 §3.5 has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    error_cause: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_cause_name: Option<String>,
    /// Every Error-Cause of the reply: a NAK may have several (RFC 5176 §3.6).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    error_causes: Vec<u32>,
}

#[cfg(feature = "observability")]
impl CoaResult {
    fn new(reply: &radius_proto::Packet) -> Self {
        use radius_proto::{Code, ErrorCause};

        let error_causes = crate::coa::error_causes(reply);
        let error_cause = error_causes.first().copied();
        let is_ack = matches!(reply.code, Code::CoaAck | Code::DisconnectAck);
        CoaResult {
            result: if is_ack { "ack" } else { "nak" },
            code: reply.code.as_u8(),
            error_cause,
            error_cause_name: error_cause
                .and_then(ErrorCause::from_u32)
                .map(|c| format!("{c:?}")),
            error_causes,
        }
    }
}

/// The request that `body` asks for, or the text of a 400 answer that says why
/// there is none. A request is refused as a whole, never sent in part.
#[cfg(feature = "observability")]
fn coa_request_of(body: &CoaBody) -> Result<crate::coa::DynAuthRequest, String> {
    let session = crate::coa::SessionKey {
        acct_session_id: body.acct_session_id.clone(),
        calling_station_id: body.calling_station_id.clone(),
        nas_port_id: body.nas_port_id.clone(),
        user_name: body.user_name.clone(),
        nas_ip_address: body.nas_ip_address,
        nas_ipv6_address: body.nas_ipv6_address,
        nas_identifier: body.nas_identifier.clone(),
    };
    let request = match body.action {
        CoaAction::Disconnect if !body.changes.is_empty() => {
            return Err("changes are for the action 'coa', not for 'disconnect'".to_string());
        }
        CoaAction::Disconnect => crate::coa::disconnect_request(&session),
        // Legal, but it asks for nothing (RFC 5176 §3.6 Note 3: an attribute
        // that is left out stays as it is), and the ACK of a NAS would look
        // like a change.
        CoaAction::Coa if body.changes.is_empty() => {
            return Err("the action 'coa' needs at least one change".to_string());
        }
        CoaAction::Coa => crate::coa::coa_request(&session, coa_changes(&body.changes)?),
    };
    request.map_err(|e| e.to_string())
}

/// Encode every requested change, or name those that cannot be encoded.
#[cfg(feature = "observability")]
fn coa_changes(changes: &[CoaChange]) -> Result<Vec<radius_proto::Attribute>, String> {
    let mut attributes = Vec::with_capacity(changes.len());
    let mut refused = Vec::new();
    for c in changes {
        let change = crate::policy::ReplyAttribute {
            name: c.name.clone(),
            value: c.value.clone(),
        };
        match crate::policy_enforce::reply_attribute(&change) {
            Ok(attr) => attributes.push(attr),
            Err(expected) => refused.push(format!("{} (expected {expected})", c.name)),
        }
    }
    if refused.is_empty() {
        Ok(attributes)
    } else {
        Err(format!(
            "unsupported or invalid CoA change attribute(s): {}",
            refused.join(", ")
        ))
    }
}

/// Originate an RFC 5176 CoA/Disconnect to a connected NAS over its RadSec link
/// and report the NAS's ACK (200) or NAK (409). 400 if the body is refused, 404
/// if the NAS isn't connected, 503 if the connection has no free Identifier,
/// 504 if no valid answer came in time, 502 if the connection closed before.
///
/// If the HTTP client closes its connection, this handler is dropped at the
/// `.await`. The request is therefore logged before it, and the answer of the
/// NAS by the connection task ([`crate::coa`]).
#[cfg(feature = "observability")]
async fn coa(
    State(st): State<MgmtState>,
    conn: Option<Extension<ConnContext>>,
    headers: HeaderMap,
    body: Result<Json<CoaBody>, JsonRejection>,
) -> Response {
    let body = match body {
        Ok(Json(body)) => body,
        Err(e) => {
            // axum answers 422 to JSON that does not fit the type; every other
            // refused body of this route gets 400.
            let status = match e {
                JsonRejection::JsonDataError(_) => StatusCode::BAD_REQUEST,
                _ => e.status(),
            };
            return (status, format!("{}\n", e.body_text())).into_response();
        }
    };
    let request = match coa_request_of(&body) {
        Ok(request) => request,
        Err(reason) => return (StatusCode::BAD_REQUEST, format!("{reason}\n")).into_response(),
    };
    let who =
        Caller::new(conn.as_deref(), &headers, st.trusted_proxy(conn.as_deref())).attribution();
    let request = request.requested_by(&who.principal, who.source, who.forwarded_user.as_deref());
    let origin = request.origin().clone();
    tracing::info!(
        request_id = origin.request_id,
        nas = ?LogEscaped(&body.nas),
        action = body.action.as_str(),
        principal = ?LogEscaped(&who.principal),
        identity_source = who.source.as_str(),
        forwarded_user = LogEscaped::optional(who.forwarded_user.as_deref()),
        unverified_user = LogEscaped::optional(who.unverified_user.as_deref()),
        session = ?origin.session,
        "CoA/Disconnect requested"
    );
    let outcome = st
        .coa_registry
        .send(&body.nas, request, std::time::Duration::from_secs(5))
        .await;
    coa_answer(&body, &origin, outcome)
}

/// The HTTP answer for the outcome of a CoA/Disconnect. An answer of the NAS
/// is in the log already, from the connection task; anything else is logged
/// here.
#[cfg(feature = "observability")]
fn coa_answer(
    body: &CoaBody,
    origin: &crate::coa::Origin,
    outcome: Result<radius_proto::Packet, crate::coa::CoaError>,
) -> Response {
    use crate::coa::CoaError;

    match outcome {
        Ok(reply) => {
            let dto = CoaResult::new(&reply);
            let status = if dto.result == "ack" {
                StatusCode::OK
            } else {
                StatusCode::CONFLICT
            };
            (status, Json(dto)).into_response()
        }
        Err(e) => {
            let text = e.to_string();
            tracing::warn!(
                request_id = origin.request_id,
                nas = ?LogEscaped(&body.nas),
                action = body.action.as_str(),
                principal = LogEscaped::optional(origin.principal.as_deref()),
                identity_source = origin.identity_source.map(IdentitySource::as_str),
                forwarded_user = LogEscaped::optional(origin.forwarded_user.as_deref()),
                session = ?origin.session,
                error = ?LogEscaped(&text),
                "CoA/Disconnect without an answer"
            );
            let status = match e {
                CoaError::NasNotConnected(_) => StatusCode::NOT_FOUND,
                CoaError::NoFreeIdentifier => StatusCode::SERVICE_UNAVAILABLE,
                CoaError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                CoaError::ConnectionClosed => StatusCode::BAD_GATEWAY,
                CoaError::NoSessionIdentifier
                | CoaError::InvalidIdentifier(_)
                | CoaError::InvalidNasAddress(_)
                | CoaError::RepeatedChange(_)
                | CoaError::IdentifierAsChange(_)
                | CoaError::AuthorizeOnly
                | CoaError::Encode(_) => StatusCode::BAD_REQUEST,
            };
            (status, format!("{text}\n")).into_response()
        }
    }
}

/// Check that the configured management certificate, key, and CA can be loaded.
#[cfg(all(feature = "observability", feature = "tls"))]
pub fn validate_mgmt_tls(tls: &crate::config::MgmtTlsConfig) -> Result<(), String> {
    build_mgmt_server_config(tls)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Start the management API server on `addr`.
///
/// Requires a configured management access policy and mutually authenticated HTTPS.
#[cfg(all(feature = "observability", feature = "tls"))]
#[allow(
    clippy::too_many_arguments,
    reason = "server wiring: each is a distinct dependency"
)]
pub async fn start_mgmt_server(
    config: Arc<Config>,
    session_manager: Arc<SharedSessionManager>,
    policy_cfg: Arc<RwLock<PolicyConfig>>,
    policy_file: Option<Arc<str>>,
    security: MgmtSecurity,
    accounting: Option<Arc<dyn AccountingHandler>>,
    coa_registry: Arc<crate::coa::NasRegistry>,
    addr: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let management = config
        .mgmt
        .as_ref()
        .ok_or("management listener is disabled")?;
    management.validate_listener()?;
    // The binary refuses this before it gets here; an embedder may not have.
    if let Some(policy) = &security.access_policy {
        let sources = management.context_sources();
        policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .validate(sources)
            .map_err(|e| {
                let e = crate::strict_json::policy_message(&e);
                format!("management access policy refused: {e}")
            })?;
    }

    if security.access_policy.is_none() {
        return Err("management access policy required".into());
    }

    let tls = management
        .tls
        .clone()
        .ok_or("management requires verified client certificates")?;

    let app = create_mgmt_server(
        config,
        session_manager,
        policy_cfg,
        policy_file,
        security,
        accounting,
        coa_registry,
    );

    let server_config = build_mgmt_server_config(&tls)?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("Starting management API on https://{addr} (mTLS)");
    serve_mtls(listener, app, server_config, MgmtLimits::default()).await
}

#[cfg(all(feature = "observability", not(feature = "tls")))]
#[allow(
    clippy::too_many_arguments,
    reason = "same signature as the TLS listener"
)]
pub async fn start_mgmt_server(
    _config: Arc<Config>,
    _session_manager: Arc<SharedSessionManager>,
    _policy_cfg: Arc<RwLock<PolicyConfig>>,
    _policy_file: Option<Arc<str>>,
    _security: MgmtSecurity,
    _accounting: Option<Arc<dyn AccountingHandler>>,
    _coa_registry: Arc<crate::coa::NasRegistry>,
    _addr: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    Err(crate::config::MGMT_TLS_NEEDS_FEATURE.into())
}

/// Serve the router over plain HTTP. Each request gets a [`ConnContext`] with the
/// address of its TCP peer and no certificate, so identity headers stay
/// untrusted. The address is never read from a header (`X-Forwarded-For`), which
/// any caller can set: behind a proxy it is the proxy's.
#[cfg(all(feature = "observability", test))]
async fn serve_plain(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    let app = app.layer(middleware::map_request(
        |ConnectInfo(peer): ConnectInfo<SocketAddr>, mut req: Request| async move {
            req.extensions_mut().insert(ConnContext::new(None, peer));
            req
        },
    ));
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

/// Bounds of the TLS management listener, which shares the process and its file
/// descriptors with RADIUS: callers must not be able to use those up.
#[cfg(all(feature = "observability", feature = "tls"))]
#[derive(Debug, Clone, Copy)]
struct MgmtLimits {
    /// TCP accept to completed TLS handshake.
    handshake_timeout: Duration,
    /// Longest wait for the complete head of a request, from the handshake or
    /// from the previous response, so it is also the idle timeout.
    header_timeout: Duration,
    /// Concurrent connections across all callers, handshakes included.
    max_connections: usize,
}

#[cfg(all(feature = "observability", feature = "tls"))]
impl Default for MgmtLimits {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(30),
            max_connections: 128,
        }
    }
}

/// Back-off after a failed `accept()` (for example `EMFILE`).
#[cfg(all(feature = "observability", feature = "tls"))]
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Callers and the OS decide how often these happen, so the lines are sampled.
#[cfg(all(feature = "observability", feature = "tls"))]
static ACCEPT_ERROR_LOG: EventSampler = EventSampler::new();
#[cfg(all(feature = "observability", feature = "tls"))]
static CONNECTION_LIMIT_LOG: EventSampler = EventSampler::new();

/// Serve the router over TLS, accepting connections in a loop and exposing each
/// verified client certificate to the request via a [`ConnContext`] extension.
/// Uses a manual `tokio-rustls` + `hyper-util` accept loop because `axum::serve`
/// does not surface the peer certificate to handlers.
#[cfg(all(feature = "observability", feature = "tls"))]
async fn serve_mtls(
    listener: tokio::net::TcpListener,
    app: Router,
    server_config: rustls::ServerConfig,
    limits: MgmtLimits,
) -> Result<(), Box<dyn std::error::Error>> {
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder;
    use tokio_rustls::TlsAcceptor;
    use tower::Service;

    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let connections = Arc::new(Semaphore::new(limits.max_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // Back off so that a persistent error (EMFILE) cannot spin.
                if let Sample::Emit { suppressed } = ACCEPT_ERROR_LOG.sample() {
                    tracing::warn!(
                        suppressed,
                        "mgmt accept error: {}",
                        LogEscaped(&e.to_string())
                    );
                }
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&connections).try_acquire_owned() else {
            if let Sample::Emit { suppressed } = CONNECTION_LIMIT_LOG.sample() {
                tracing::warn!(
                    suppressed,
                    %peer,
                    limit = limits.max_connections,
                    "mgmt connection limit reached; connection closed"
                );
            }
            continue;
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            // Held for the handshake and the whole connection.
            let _slot = slot;
            let handshake = acceptor.accept(stream);
            let tls_stream = match tokio::time::timeout(limits.handshake_timeout, handshake).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    log_handshake_failure(peer, &e);
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "mgmt TLS handshake timed out");
                    return;
                }
            };
            let cert = {
                let (_io, conn) = tls_stream.get_ref();
                conn.peer_certificates()
                    .and_then(|chain| chain.first())
                    .and_then(parse_cert_identity)
                    .map(Arc::new)
            };
            let conn_ctx = ConnContext::new(cert, peer);
            let io = TokioIo::new(tls_stream);
            let hyper_service = service_fn(move |request: hyper::Request<Incoming>| {
                let mut app = app.clone();
                let conn_ctx = conn_ctx.clone();
                async move {
                    let mut req = request.map(Body::new);
                    req.extensions_mut().insert(conn_ctx);
                    app.call(req).await
                }
            });
            // No ALPN is offered, so no client negotiates HTTP/2. Detecting
            // the version instead would wait for the first octets for ever.
            let mut builder = Builder::new(TokioExecutor::new()).http1_only();
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout);
            if let Err(e) = builder.serve_connection(io, hyper_service).await {
                log_connection_end(peer, &e);
            }
        });
    }
}

/// A failed handshake (including a missing or invalid client certificate under
/// mTLS) is expected noise from scanners, so it is logged at debug. The error
/// text can quote what the peer sent: escaped and bounded (CWE-117).
#[cfg(all(feature = "observability", feature = "tls"))]
fn log_handshake_failure(peer: SocketAddr, error: &dyn std::fmt::Display) {
    tracing::debug!(
        "mgmt TLS handshake from {peer} failed: {}",
        LogEscaped(&error.to_string())
    );
}

/// Log the error that ended a management connection, escaped and bounded.
#[cfg(all(feature = "observability", feature = "tls"))]
fn log_connection_end(peer: SocketAddr, error: &dyn std::fmt::Display) {
    tracing::debug!(
        "mgmt connection from {peer} ended: {}",
        LogEscaped(&error.to_string())
    );
}

/// Build a rustls `ServerConfig` for the management listener. When
/// `client_ca_path` is set, client certificates are required and verified against
/// that CA bundle (mTLS); otherwise the listener is server-authenticated only.
/// No session is resumed, so a client certificate is verified on every connection.
#[cfg(all(feature = "observability", feature = "tls"))]
fn build_mgmt_server_config(
    tls: &crate::config::MgmtTlsConfig,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {
    let certs = crate::tls_certs::load_cert_chain(&tls.cert_path)?;
    let key = crate::tls_certs::load_private_key(&tls.key_path)?;

    let builder = rustls::ServerConfig::builder();
    let config = if let Some(ca_path) = &tls.client_ca_path {
        let roots = crate::tls_certs::load_root_store(ca_path)?;
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = config.with_single_cert(certs, key.clone_key())?;
    crate::tls_certs::disable_resumption(&mut config);
    Ok(config)
}

/// Parse the leaf client certificate into a [`CertIdentity`] (CN, OU, SANs, and a
/// SHA-256 fingerprint) for ABAC conditions. Returns `None` if the cert can't be
/// parsed (the connection still proceeds with no cert identity).
#[cfg(all(feature = "observability", feature = "tls"))]
fn parse_cert_identity(der: &rustls::pki_types::CertificateDer<'_>) -> Option<CertIdentity> {
    use sha2::{Digest, Sha256};
    use x509_parser::prelude::*;

    let fingerprint_sha256 = {
        let mut h = Sha256::new();
        h.update(der.as_ref());
        hex_lower(&h.finalize())
    };
    let (_, cert) = X509Certificate::from_der(der.as_ref()).ok()?;
    let subject = cert.subject();
    let text = |a: &AttributeTypeAndValue| a.as_str().ok().map(str::to_string);
    let common_names = subject
        .iter_common_name()
        .map(text)
        .collect::<Option<_>>()
        .unwrap_or_default();
    let org_units = subject
        .iter_organizational_unit()
        .map(text)
        .collect::<Option<_>>()
        .unwrap_or_default();

    Some(CertIdentity {
        common_names,
        org_units,
        sans: subject_alt_names(&cert).unwrap_or_default(),
        fingerprint_sha256,
    })
}

/// The SANs that have a text form. `None` if the extension or one of its
/// entries is not valid: the list would be incomplete, and a `Deny` on a name
/// that is missing from it would not apply.
#[cfg(all(feature = "observability", feature = "tls"))]
fn subject_alt_names(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<Vec<String>> {
    use x509_parser::extensions::GeneralName;

    let Some(extension) = cert.subject_alternative_name().ok()? else {
        return Some(Vec::new());
    };
    let mut sans = Vec::new();
    for name in &extension.value.general_names {
        match name {
            GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => {
                sans.push(s.to_string())
            }
            GeneralName::IPAddress(b) => sans.push(ip_text(b)?),
            GeneralName::Invalid(..) => return None,
            // No policy value can name these, so a policy does not see them.
            // Smart card certificates have a UPN (otherName) next to an email
            // address, which stays usable.
            GeneralName::OtherName(..)
            | GeneralName::DirectoryName(_)
            | GeneralName::X400Address(_)
            | GeneralName::EDIPartyName(_)
            | GeneralName::RegisteredID(_) => {}
        }
    }
    Some(sans)
}

#[cfg(all(feature = "observability", feature = "tls"))]
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(all(feature = "observability", feature = "tls"))]
fn ip_text(b: &[u8]) -> Option<String> {
    let v4 = <[u8; 4]>::try_from(b).map(IpAddr::from);
    let ip = v4.or_else(|_| <[u8; 16]>::try_from(b).map(IpAddr::from));
    ip.ok().map(|ip| ip.to_string())
}

#[cfg(all(test, feature = "observability"))]
mod tests {
    use super::*;
    use crate::access::{ConditionEntry, ConditionOp, Effect as AEffect, Statement};
    use crate::audit::AUDIT_IDENTITY_MAX_BYTES;
    use crate::log_escape::TRUNCATION_MARKER;

    const NOBODY: ContextSources = ContextSources {
        client_certificate: false,
        trust_forwarded_identity: false,
    };
    const TRUSTED_HEADERS: ContextSources = ContextSources {
        trust_forwarded_identity: true,
        ..NOBODY
    };

    fn headers(user: &str, groups: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-auth-request-user", user.parse().unwrap());
        h.insert("x-auth-request-groups", groups.parse().unwrap());
        h
    }

    fn conn_with_cert(cn: &str, ip: &str) -> ConnContext {
        let cert = CertIdentity {
            common_names: vec![cn.into()],
            org_units: vec![],
            sans: vec![],
            fingerprint_sha256: "ab".into(),
        };
        let peer = SocketAddr::new(ip.parse().unwrap(), 5555);
        ConnContext::new(Some(Arc::new(cert)), peer)
    }

    /// The listener builds from a PEM certificate and key with and without
    /// client authentication, and refuses a key that is not the
    /// certificate's.
    #[cfg(feature = "tls")]
    #[test]
    fn mgmt_server_config_builds_and_checks_the_key() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let paths = crate::test_pki::gen_chain().write_to_tempdir();
        let mut tls = crate::config::MgmtTlsConfig {
            cert_path: paths.server_cert.clone(),
            key_path: paths.server_key.clone(),
            client_ca_path: Some(paths.ca.clone()),
        };
        assert!(build_mgmt_server_config(&tls).is_ok());
        tls.client_ca_path = None;
        assert!(build_mgmt_server_config(&tls).is_ok());
        tls.key_path = paths.client_key.clone();
        assert!(build_mgmt_server_config(&tls).is_err());
    }

    /// The management listener accepts a real key in PKCS#8, SEC1 and PKCS#1,
    /// and builds nothing from a file without a usable key or a readable CA.
    #[cfg(feature = "tls")]
    #[test]
    fn mgmt_server_config_key_encodings_and_unusable_files() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let paths = crate::test_pki::gen_chain().write_to_tempdir();
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let mut tls = crate::config::MgmtTlsConfig {
            cert_path: file("cert.pem"),
            key_path: file("key.pem"),
            client_ca_path: Some(paths.ca.clone()),
        };
        for (encoding, cert, key) in crate::test_pki::identities_in_every_key_encoding() {
            std::fs::write(&tls.cert_path, cert).unwrap();
            std::fs::write(&tls.key_path, key).unwrap();
            assert!(
                build_mgmt_server_config(&tls).is_ok(),
                "refused a key in {encoding}"
            );
        }

        tls.cert_path = paths.server_cert.clone();
        for (name, contents) in crate::test_pki::unusable_key_files() {
            std::fs::write(&tls.key_path, &contents).unwrap();
            // As the key, as the certificate and as the client CA; no error
            // quotes the file.
            let as_cert = crate::config::MgmtTlsConfig {
                cert_path: tls.key_path.clone(),
                key_path: paths.server_key.clone(),
                client_ca_path: Some(paths.ca.clone()),
            };
            let as_ca = crate::config::MgmtTlsConfig {
                cert_path: paths.server_cert.clone(),
                key_path: paths.server_key.clone(),
                client_ca_path: Some(tls.key_path.clone()),
            };
            for (role, config) in [("key", &tls), ("certificate", &as_cert), ("CA", &as_ca)] {
                if name == "certificate only" && role != "key" {
                    continue;
                }
                let Err(error) = build_mgmt_server_config(config) else {
                    panic!("accepted as the {role}: {name}");
                };
                assert!(
                    !crate::test_pki::quotes_file(
                        &crate::test_pki::printed(error.as_ref()),
                        &contents
                    ),
                    "the error quotes the {role} file: {name}"
                );
            }
        }
        tls.key_path = file("absent.pem");
        assert!(build_mgmt_server_config(&tls).is_err(), "no key file");

        // Client authentication is never dropped because its CA is unusable.
        tls.key_path = paths.server_key.clone();
        for ca in [file("absent-ca.pem"), paths.server_key.clone()] {
            tls.client_ca_path = Some(ca);
            assert!(
                build_mgmt_server_config(&tls).is_err(),
                "unusable client CA"
            );
        }
    }

    #[test]
    fn route_action_maps_known_and_rejects_unknown() {
        assert_eq!(
            route_action(&Method::PUT, "/api/v1/policy"),
            Some(("radius:PutPolicy", "arn:usgradius:mgmt:::policy"))
        );
        assert_eq!(
            route_action(&Method::GET, "/api/v1/status"),
            Some(("radius:GetStatus", "arn:usgradius:mgmt:::status"))
        );
        // Method matters: GET /policy is a different action than PUT.
        assert_eq!(
            route_action(&Method::GET, "/api/v1/policy"),
            Some(("radius:GetPolicy", "arn:usgradius:mgmt:::policy"))
        );
        assert_eq!(route_action(&Method::DELETE, "/api/v1/policy"), None);
        assert_eq!(route_action(&Method::GET, "/api/v1/secret"), None);
    }

    #[test]
    fn context_merges_cert_and_headers() {
        let conn = conn_with_cert("usg-radius-bff", "10.0.0.9");
        let ctx = build_access_context(
            "radius:GetPolicy",
            "arn:usgradius:mgmt:::policy",
            &Method::GET,
            Some(&conn),
            &headers("alice", "operators, staff"),
            true,
        );
        // A policy requiring BOTH the cert CN and a (cert-gated) OIDC group plus a
        // source-IP CIDR only passes if all three were merged into the context.
        let pol = AccessPolicy {
            version: None,
            statements: vec![Statement {
                sid: Some("ok".into()),
                effect: AEffect::Allow,
                action: vec!["radius:GetPolicy".into()],
                resource: vec!["*".into()],
                condition: vec![
                    ConditionEntry {
                        operator: ConditionOp::StringEquals,
                        key: "tls:ClientCN".into(),
                        values: vec!["usg-radius-bff".into()],
                    },
                    ConditionEntry {
                        operator: ConditionOp::StringEquals,
                        key: "identity:Group".into(),
                        values: vec!["operators".into()],
                    },
                    ConditionEntry {
                        operator: ConditionOp::IpAddress,
                        key: "request:SourceIp".into(),
                        values: vec!["10.0.0.0/8".into()],
                    },
                ],
            }],
        };
        assert!(
            pol.evaluate("radius:GetPolicy", "arn:usgradius:mgmt:::policy", &ctx)
                .allowed
        );
    }

    #[test]
    fn forwarded_headers_ignored_without_cert_unless_trusted() {
        // No cert, trust_forwarded_identity = false → identity headers are dropped,
        // so a group-gated allow does NOT match (prevents header spoofing).
        let ctx_untrusted = build_access_context(
            "radius:GetStatus",
            "arn:usgradius:mgmt:::status",
            &Method::GET,
            None,
            &headers("mallory", "operators"),
            false,
        );
        let pol = AccessPolicy {
            version: None,
            statements: vec![Statement {
                sid: Some("ops".into()),
                effect: AEffect::Allow,
                action: vec!["radius:*".into()],
                resource: vec!["*".into()],
                condition: vec![ConditionEntry {
                    operator: ConditionOp::StringEquals,
                    key: "identity:Group".into(),
                    values: vec!["operators".into()],
                }],
            }],
        };
        assert!(
            !pol.evaluate(
                "radius:GetStatus",
                "arn:usgradius:mgmt:::status",
                &ctx_untrusted
            )
            .allowed,
            "spoofable headers must be ignored without mTLS"
        );

        // A designated proxy with a verified certificate can forward headers.
        let conn = conn_with_cert("proxy", "127.0.0.1");
        let ctx_trusted = build_access_context(
            "radius:GetStatus",
            "arn:usgradius:mgmt:::status",
            &Method::GET,
            Some(&conn),
            &headers("mallory", "operators"),
            true,
        );
        assert!(
            pol.evaluate(
                "radius:GetStatus",
                "arn:usgradius:mgmt:::status",
                &ctx_trusted
            )
            .allowed
        );
    }

    #[test]
    fn reload_swaps_on_valid_and_keeps_old_on_invalid() {
        use std::io::Write;

        // Start with a policy that denies everything (empty = default deny).
        let cell: SharedAccessPolicy = Arc::new(RwLock::new(Arc::new(AccessPolicy::default())));
        let ctx = AccessContext::new();
        assert!(
            !cell
                .read()
                .unwrap()
                .evaluate("radius:GetStatus", "x", &ctx)
                .allowed
        );

        // Reload a valid policy that allows GetStatus → the cell swaps.
        let mut f = tempfile::NamedTempFile::new().unwrap();
        write!(
            f,
            r#"{{"statements":[{{"sid":"a","effect":"Allow","action":["radius:GetStatus"],"resource":["*"]}}]}}"#
        )
        .unwrap();
        let path = f.path().to_str().unwrap().to_string();
        reload_access_policy(&cell, &path, NOBODY).expect("valid reload");
        assert!(
            cell.read()
                .unwrap()
                .evaluate("radius:GetStatus", "x", &ctx)
                .allowed
        );

        // A subsequent invalid file (statement with no actions) is rejected and the
        // previously-enforced policy is kept — reload never fails open.
        let mut bad = tempfile::NamedTempFile::new().unwrap();
        write!(
            bad,
            r#"{{"statements":[{{"effect":"Allow","action":[],"resource":["*"]}}]}}"#
        )
        .unwrap();
        let bad_path = bad.path().to_str().unwrap().to_string();
        assert!(reload_access_policy(&cell, &bad_path, TRUSTED_HEADERS).is_err());
        assert!(
            cell.read()
                .unwrap()
                .evaluate("radius:GetStatus", "x", &ctx)
                .allowed,
            "invalid reload must keep the previous policy"
        );

        // So is a text condition on an address form that no caller has.
        std::fs::write(
            &bad_path,
            r#"{"statements":[{"effect":"Deny","action":["*"],"resource":["*"],"condition":[{"operator":"StringEquals","key":"request:SourceIp","values":["::ffff:10.0.0.1"]}]}]}"#,
        )
        .unwrap();
        let err = reload_access_policy(&cell, &bad_path, TRUSTED_HEADERS).unwrap_err();
        assert!(err.contains("never matches"), "{err}");

        // A policy that needs an identity to tell callers apart is refused when
        // no request can carry one, and the previous policy is kept.
        let mut open = tempfile::NamedTempFile::new().unwrap();
        write!(
            open,
            r#"{{"statements":[{{"effect":"Allow","action":["radius:PutPolicy"],"resource":["*"],"condition":[{{"operator":"StringNotEquals","key":"identity:Group","values":["contractors"]}}]}}]}}"#
        )
        .unwrap();
        let open_path = open.path().to_str().unwrap().to_string();
        let mut staff = AccessContext::new();
        staff.set("identity:Group", Some("staff"));
        let can_put = || {
            cell.read()
                .unwrap()
                .evaluate("radius:PutPolicy", "x", &staff)
                .allowed
        };
        let err = reload_access_policy(&cell, &open_path, NOBODY).unwrap_err();
        assert!(err.contains("identity:Group"), "{err}");
        assert!(!can_put(), "a refused reload must keep the previous policy");
        reload_access_policy(&cell, &open_path, TRUSTED_HEADERS).expect("identity available");
        assert!(can_put());
    }

    #[test]
    fn reload_with_an_unknown_key_keeps_the_old_policy() {
        let current = Arc::new(AccessPolicy::default());
        let cell: SharedAccessPolicy = Arc::new(RwLock::new(Arc::clone(&current)));
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r#"{"statements":[{"effect":"Allow","action":["*"],"resource":["*"],"contition":[]}]}"#,
        )
        .unwrap();
        let err = reload_access_policy(&cell, file.path().to_str().unwrap(), NOBODY).unwrap_err();
        assert!(
            err.contains("unknown keys: statements[0].contition"),
            "{err}"
        );
        assert!(Arc::ptr_eq(&cell.read().unwrap(), &current), "swapped");
    }

    /// `PUT /api/v1/policy` with a condition field that its type does not
    /// take: 422, and neither the live policy nor the file changes. The same
    /// policy without the field is stored and loads as a `POLICY_FILE`.
    #[tokio::test]
    async fn policy_put_refuses_a_misplaced_condition_field() {
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, "{}").unwrap();
        let mut state = mgmt_state_with_accounting(None);
        state.policy_file = Some(Arc::from(path.to_str().unwrap()));
        let app = authenticated_test_app(
            state.config,
            state.session_manager,
            Arc::clone(&state.policy),
            state.policy_file,
            MgmtSecurity::default(),
            None,
            state.coa_registry,
        );
        let put = |extra: &str| {
            let body = format!(
                r#"{{"policy_sets":[{{"id":"s","name":"s","rules":[],"condition":{{"type":"always"{extra}}}}}]}}"#
            );
            let request = Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/policy")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            app.clone().oneshot(request)
        };

        let response = put(r#","value":"x""#).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(*state.policy.read().unwrap(), PolicyConfig::default());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");

        let response = put("").await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let stored = PolicyConfig::from_json(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(*state.policy.read().unwrap(), stored);
        assert_eq!(stored.policy_sets.len(), 1);
    }

    /// `method uri` with a JSON body: the status and the body of the answer.
    async fn call(app: &Router, method: Method, uri: &str, body: String) -> (StatusCode, String) {
        use tower::ServiceExt;

        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn authenticated_test_app(
        config: Arc<Config>,
        session_manager: Arc<SharedSessionManager>,
        policy: Arc<RwLock<PolicyConfig>>,
        policy_file: Option<Arc<str>>,
        security: MgmtSecurity,
        accounting: Option<Arc<dyn AccountingHandler>>,
        coa_registry: Arc<crate::coa::NasRegistry>,
    ) -> Router {
        let mut security = security;
        security.access_policy = Some(Arc::new(RwLock::new(Arc::new(AccessPolicy {
            version: None,
            statements: vec![Statement {
                sid: None,
                effect: AEffect::Allow,
                action: vec!["*".into()],
                resource: vec!["*".into()],
                condition: vec![],
            }],
        }))));
        create_mgmt_server(
            config,
            session_manager,
            policy,
            policy_file,
            security,
            accounting,
            coa_registry,
        )
        .layer(middleware::map_request(|mut request: Request| async move {
            if request.extensions().get::<ConnContext>().is_none() {
                request
                    .extensions_mut()
                    .insert(conn_with_cert("test-client", "127.0.0.1"));
            }
            request
        }))
    }

    fn open_app(policy: &Arc<RwLock<PolicyConfig>>, policy_file: Option<Arc<str>>) -> Router {
        let state = mgmt_state_with_accounting(None);
        authenticated_test_app(
            state.config,
            state.session_manager,
            Arc::clone(policy),
            policy_file,
            MgmtSecurity::default(),
            None,
            state.coa_registry,
        )
    }

    const DRY_RUN: &str = "/api/v1/policy/dry-run";

    #[tokio::test]
    async fn secure_defaults_management_requires_policy_and_verified_identity() {
        let state = mgmt_state_with_accounting(None);
        let app = create_mgmt_server(
            state.config,
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity::default(),
            None,
            state.coa_registry,
        );
        for (method, path) in [
            (Method::GET, "/api/v1/status"),
            (Method::PUT, "/api/v1/policy"),
            (Method::POST, "/api/v1/coa"),
        ] {
            assert_eq!(
                call(&app, method, path, "{}".into()).await.0,
                StatusCode::FORBIDDEN
            );
        }
    }

    #[tokio::test]
    async fn secure_defaults_forwarded_roles_require_the_pinned_peer() {
        use tower::ServiceExt;

        let pin = "ab".repeat(32);
        let state = mgmt_state_with_accounting(None);
        let config = Config {
            mgmt: Some(crate::config::MgmtConfig {
                trust_forwarded_identity: true,
                forwarded_identity_proxy_fingerprint: Some(pin.clone()),
                ..Default::default()
            }),
            ..Config::default()
        };
        let policy = AccessPolicy {
            version: None,
            statements: vec![Statement {
                sid: None,
                effect: AEffect::Allow,
                action: vec!["*".into()],
                resource: vec!["*".into()],
                condition: vec![ConditionEntry {
                    operator: ConditionOp::StringEquals,
                    key: "identity:Group".into(),
                    values: vec!["operators".into()],
                }],
            }],
        };
        let app = create_mgmt_server(
            Arc::new(config),
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity {
                access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                trust_forwarded_identity: true,
                audit: None,
            },
            None,
            state.coa_registry,
        );
        for (fingerprint, expected) in [
            (None, StatusCode::FORBIDDEN),
            (Some("cd".repeat(32)), StatusCode::FORBIDDEN),
            (Some(pin), StatusCode::OK),
        ] {
            let cert = fingerprint.map(|fingerprint_sha256| {
                Arc::new(CertIdentity {
                    common_names: vec!["operator-client".into()],
                    org_units: vec![],
                    sans: vec![],
                    fingerprint_sha256,
                })
            });
            let request = Request::builder()
                .uri("/api/v1/status")
                .header("X-Auth-Request-Groups", "operators")
                .extension(ConnContext::new(cert, ([127, 0, 0, 1], 10000).into()))
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                expected
            );
        }
    }

    /// `PUT` and the dry-run refuse the same policies with the same text, and
    /// the policy in force and its file stay.
    #[tokio::test]
    async fn put_and_dry_run_refuse_a_policy_alike() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, "{}").unwrap();
        let live = Arc::new(RwLock::new(PolicyConfig::default()));
        let app = open_app(&live, Some(Arc::from(path.to_str().unwrap())));
        let timeout = r#"{"authz_profiles":[{"id":"p","name":"p","effect":"accept","attributes":[{"name":"Session-Timeout","value":"1h"}]}],"default_profile":"p"}"#;
        let unknown = r#"{"policy_sets":[{"id":"s","name":"s","rules":[],"condition":{"type":"present","attribute":"NAS-Port-Typ"}}]}"#;
        for (policy, expected) in [
            (
                timeout,
                "attribute 'Session-Timeout' = '1h' is not a whole number",
            ),
            (unknown, "unknown attribute 'NAS-Port-Typ'"),
        ] {
            let (status, put) = call(&app, Method::PUT, "/api/v1/policy", policy.to_string()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(put.contains(expected), "{put}");
            let body = format!(r#"{{"policy":{policy},"request":{{}}}}"#);
            let (status, dry_run) = call(&app, Method::POST, DRY_RUN, body).await;
            assert_eq!((status, dry_run), (StatusCode::BAD_REQUEST, put));
        }
        assert_eq!(*live.read().unwrap(), PolicyConfig::default());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
    }

    /// The answer of the dry-run is the decision of `enforce` on the same
    /// input, with a string, a list and names in another case.
    #[tokio::test]
    async fn dry_run_answers_what_the_server_enforces() {
        let app = open_app(&Arc::default(), None);
        let policy = r#"{"authz_profiles":[{"id":"deny","name":"deny","effect":"reject"},{"id":"permit","name":"permit","effect":"accept","attributes":[{"name":"Class","value":"c"}]}],"policy_sets":[{"id":"s","name":"s","rules":[{"id":"r","name":"r","condition":{"type":"attr","attribute":"Called-Station-Id","operator":"equals","value":"guest"},"profile":"deny"}]}],"default_profile":"permit"}"#;
        for (attributes, effect, cause) in [
            (r#"{"Called-Station-Id":"staff"}"#, "accept", None),
            (r#"{"Called-Station-Id":["staff","lab"]}"#, "accept", None),
            (
                r#"{"Called-Station-Id":["staff","guest"]}"#,
                "reject",
                Some("repeated"),
            ),
            (
                r#"{"Called-Station-Id":"staff","called-station-id":"guest"}"#,
                "reject",
                Some("repeated"),
            ),
            (r#"{"Called-Station-Id":""}"#, "reject", Some("malformed")),
            (r#"{"Called-Station-Id":"guest"}"#, "reject", None),
            ("{}", "reject", Some("missing")),
        ] {
            let request = format!(r#"{{"attributes":{attributes}}}"#);
            let body = format!(r#"{{"policy":{policy},"request":{request}}}"#);
            let (status, answer) = call(&app, Method::POST, DRY_RUN, body).await;
            assert_eq!(status, StatusCode::OK);
            let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(answer["effect"], effect, "{attributes}");
            assert_eq!(
                answer["undecided"][0]["attributes"][0]["cause"].as_str(),
                cause,
                "{attributes}"
            );
            let enforced = crate::policy_enforce::enforce(
                &PolicyConfig::from_json(policy).unwrap(),
                &serde_json::from_str(&request).unwrap(),
            );
            assert_eq!(answer, serde_json::to_value(enforced.decision).unwrap());
        }

        let body = r#"{"policy":{},"request":{"attributes":{}}}"#.to_string();
        let (_, answer) = call(&app, Method::POST, DRY_RUN, body).await;
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(answer["effect"], "accept");
        assert!(answer["reason"].as_str().unwrap().contains("not applied"));
    }

    #[tokio::test]
    async fn put_warns_about_a_policy_that_is_not_applied() {
        use crate::log_escape::test_support::LogCapture;

        let app = open_app(&Arc::default(), None);
        let profile = r#""authz_profiles":[{"id":"p","name":"p","effect":"reject"}]"#;
        for (policy, warned) in [
            (format!("{{{profile}}}"), true),
            (format!(r#"{{{profile},"default_profile":"p"}}"#), false),
        ] {
            let capture = LogCapture::start();
            let (status, _) = call(&app, Method::PUT, "/api/v1/policy", policy).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(capture.text().contains("it is not applied"), warned);
        }
    }

    #[tokio::test]
    async fn coa_refuses_changes_that_cannot_be_encoded() {
        let app = open_app(&Arc::default(), None);
        let change = |changes: &str| {
            let body = format!(
                r#"{{"nas":"n","action":"coa","acct_session_id":"s","changes":[{changes}]}}"#
            );
            call(&app, Method::POST, "/api/v1/coa", body)
        };
        let (status, text) = change(
            r#"{"name":"Class","value":"c"},{"name":"Filter-Id","value":""},{"name":"Tunnel-Type","value":"16777216"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            text,
            "unsupported or invalid CoA change attribute(s): \
             Filter-Id (expected text of 1 to 253 octets), \
             Tunnel-Type (expected a whole number from 0 to 16777215)\n"
        );
        // Encodable: refused only because the NAS is not connected.
        let (status, _) = change(r#"{"name":"Tunnel-Type","value":"13"}"#).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// An open API over a registry with one NAS, "nas", and the end of its
    /// connection that receives the jobs.
    fn app_with_nas() -> (
        Router,
        tokio::sync::mpsc::Receiver<crate::coa::CoaJob>,
        crate::coa::ConnGuard,
    ) {
        let state = mgmt_state_with_accounting(None);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let guard = state.coa_registry.register("nas".to_string(), tx);
        let app = authenticated_test_app(
            state.config,
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity::default(),
            None,
            state.coa_registry,
        );
        (app, rx, guard)
    }

    /// RFC 5176 §3: without a usable session identifier the NAS may apply the
    /// request to every session. Such a body is refused with 400 and a reason,
    /// and nothing reaches the connection.
    #[tokio::test]
    async fn coa_refuses_bodies_it_cannot_carry_out() {
        let (app, mut jobs, _guard) = app_with_nas();
        let long = "x".repeat(254);
        let too_large = vec![r#"{"name":"Class","value":"V"}"#.replace('V', &long[1..]); 17];
        let timeout = r#"{"name":"Session-Timeout","value":"60"}"#;
        let id = r#""acct_session_id":"s""#;
        let no_identifier = "no session identifier: set at least one of acct_session_id";
        for (rest, reason) in [
            (r#""action":"disconnect""#.into(), no_identifier),
            (
                r#""action":"disconnect","acct_session_id":null"#.into(),
                "acct_session_id: invalid type: null, expected a string",
            ),
            // Beside a good identifier too: left out, it would widen the match.
            (
                r#""action":"disconnect","acct_session_id":null,"calling_station_id":"AA""#.into(),
                "acct_session_id: invalid type: null, expected a string",
            ),
            (
                format!(r#""action":"disconnect",{id},"calling_station_id":null"#),
                "calling_station_id: invalid type: null, expected a string",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_port_id":null"#),
                "nas_port_id: invalid type: null, expected a string",
            ),
            (
                format!(r#""action":"coa",{id}"#),
                "the action 'coa' needs at least one change",
            ),
            (
                format!(r#""action":"coa",{id},"changes":[]"#),
                "the action 'coa' needs at least one change",
            ),
            (
                format!(r#""action":"coa","changes":[{timeout}]"#),
                no_identifier,
            ),
            (
                r#""action":"disconnect","session_id":"8A01""#.into(),
                "unknown field `session_id`",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_port":"1""#),
                "unknown field `nas_port`",
            ),
            (
                format!(r#""action":"disconnect",{id},{id}"#),
                "duplicate field `acct_session_id`",
            ),
            (
                r#""action":"disconnect","acct_session_id":"""#.into(),
                "invalid acct_session_id: expected text of 1 to 253 octets",
            ),
            (
                format!(
                    r#""action":"disconnect","acct_session_id":"{long}","calling_station_id":"AA""#
                ),
                "invalid acct_session_id",
            ),
            (
                format!(r#""action":"disconnect",{id},"calling_station_id":"""#),
                "invalid calling_station_id",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_port_id":"{long}""#),
                "invalid nas_port_id",
            ),
            (
                format!(r#""action":"disconnect",{id},"changes":[{timeout}]"#),
                "changes are for the action 'coa', not for 'disconnect'",
            ),
            (
                format!(r#""action":"coa",{id},"changes":[{timeout},{timeout}]"#),
                "Session-Timeout may appear only once",
            ),
            (
                format!(
                    r#""action":"coa",{id},"changes":[{{"name":"Class","value":"c","tag":1}}]"#
                ),
                "unknown field `tag`",
            ),
            (
                format!(r#""action":"coa",{id},"changes":[{}]"#, too_large.join(",")),
                "failed to encode it",
            ),
            (format!(r#""action":"reboot",{id}"#), "unknown variant"),
            // NAS identification alone matches every session of the NAS.
            (
                r#""action":"disconnect","nas_ip_address":"192.0.2.7","nas_ipv6_address":"2001:db8::7","nas_identifier":"sw""#.into(),
                no_identifier,
            ),
            (
                format!(r#""action":"disconnect",{id},"user_name":null"#),
                "user_name: invalid type: null, expected a string",
            ),
            (
                format!(r#""action":"disconnect",{id},"user_name":"""#),
                "invalid user_name: expected text of 1 to 253 octets",
            ),
            (
                format!(r#""action":"disconnect",{id},"user_name":"{long}""#),
                "invalid user_name",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_identifier":null"#),
                "nas_identifier: invalid type: null, expected a string",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_identifier":"""#),
                "invalid nas_identifier",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_identifier":"{long}""#),
                "invalid nas_identifier",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ip_address":null"#),
                "nas_ip_address: invalid type: null",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ip_address":"""#),
                "nas_ip_address: invalid IPv4 address",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ip_address":"2001:db8::7""#),
                "nas_ip_address: invalid IPv4 address",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ip_address":"0.0.0.0""#),
                "invalid nas_ip_address: expected the unicast address of the NAS",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ipv6_address":null"#),
                "nas_ipv6_address: invalid type: null",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ipv6_address":"192.0.2.7""#),
                "nas_ipv6_address: invalid IPv6 address",
            ),
            (
                format!(r#""action":"disconnect",{id},"nas_ipv6_address":"ff02::1""#),
                "invalid nas_ipv6_address: expected the unicast address of the NAS",
            ),
        ] {
            let body = format!(r#"{{"nas":"nas",{rest}}}"#);
            let (status, text) = call(&app, Method::POST, "/api/v1/coa", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{rest}: {text}");
            assert!(text.contains(reason), "{rest}: {text}");
            assert!(jobs.try_recv().is_err(), "{rest}: sent to the NAS");
        }
    }

    /// The log names the caller, the NAS and the session before the NAS can
    /// act, so that it does so even if the HTTP client leaves. Text from the
    /// request is escaped, and the values of the changes are not logged.
    #[tokio::test]
    async fn coa_is_logged_with_its_caller_before_it_is_answered() {
        use crate::log_escape::test_support::{
            LogCapture, assert_field_escaped_on, forged_value, lines_with,
        };
        use tower::ServiceExt;

        let (app, mut jobs, _guard) = app_with_nas();
        let body = serde_json::json!({
            "nas": "nas",
            "action": "coa",
            "acct_session_id": forged_value("8A01"),
            "nas_port_id": "e0",
            "user_name": forged_value("bob"),
            "nas_ip_address": "192.0.2.7",
            "nas_ipv6_address": "2001:db8::7",
            "nas_identifier": "sw",
            "changes": [{"name": "Filter-Id", "value": "quarantine-acl"}],
        });
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/coa")
            .header("content-type", "application/json")
            .header(FORWARDED_USER, "alice")
            .body(Body::from(body.to_string()))
            .unwrap();
        request
            .extensions_mut()
            .insert(conn_with_cert(&forged_value("ui-bff"), "192.0.2.7"));

        let capture = LogCapture::start();
        let handler = tokio::spawn(app.oneshot(request));
        let job = jobs.recv().await.unwrap();
        // hyper drops the handler when the client closes its connection.
        handler.abort();
        assert!(handler.await.unwrap_err().is_cancelled());
        assert!(job.reply.is_closed());
        // Every field reaches the request, in its own attribute.
        let packet = job.request.into_packet();
        let types: Vec<u8> = packet.attributes.iter().map(|a| a.attr_type).collect();
        assert_eq!(types, [44, 87, 1, 4, 95, 32, 11]);
        assert_eq!(packet.attributes[3].value, [192, 0, 2, 7]);
        assert_eq!(packet.attributes[5].value, b"sw");

        let log = capture.text();
        let requested = "CoA/Disconnect requested";
        assert_eq!(lines_with(&log, requested).len(), 1, "{log}");
        assert_field_escaped_on(&log, requested, "principal");
        for field in [
            r#"nas="nas" action="coa""#,
            r#"principal="ui-bff\n"#,
            r#"identity_source="client_certificate_cn""#,
            r#"unverified_user="alice""#,
            r#"acct_session_id: "8A01\n{\"event\""#,
            r#"nas_port_id: "e0""#,
            r#"user_name: "bob\n{\"event\""#,
            r#"nas_identifier: "sw", nas_ip_address: 192.0.2.7, nas_ipv6_address: 2001:db8::7 }"#,
        ] {
            assert!(lines_with(&log, requested)[0].contains(field), "{log}");
        }
        assert!(!log.contains("quarantine-acl"), "{log}");
    }

    /// What the caller gets for each outcome, `None` for a connection that
    /// closes without an answer. That and a request that was not sent are
    /// logged here, an answer of the NAS only by the connection task.
    #[tokio::test]
    async fn coa_reports_and_logs_the_outcome() {
        use crate::coa::CoaError;
        use crate::log_escape::test_support::{LogCapture, lines_with};
        use radius_proto::{Attribute, Code, Packet};

        let reply = |code, causes: &[&[u8]]| {
            let mut packet = Packet::new(code, 0, [0; 16]);
            for cause in causes {
                packet.add_attribute(Attribute::new(101, cause.to_vec()).unwrap());
            }
            Some(Ok(packet))
        };
        let mut seen = std::collections::HashSet::new();
        for (outcome, status, answer, logged) in [
            (
                reply(Code::DisconnectAck, &[]),
                200,
                r#"{"result":"ack","code":41}"#,
                None,
            ),
            // One value of 5 octets, which is no Error-Cause, and two that are.
            (
                reply(
                    Code::DisconnectNak,
                    &[&[0, 0, 1, 0xf6, 0], &[0, 0, 1, 0xf7], &[0, 0, 0x27, 0x0f]],
                ),
                409,
                r#"{"result":"nak","code":42,"error_cause":503,"error_cause_name":"SessionContextNotFound","error_causes":[503,9999]}"#,
                None,
            ),
            (
                Some(Err(CoaError::NoFreeIdentifier)),
                503,
                "request not sent: no free RADIUS Identifier",
                Some("request not sent: no free RADIUS Identifier"),
            ),
            (
                None,
                502,
                "closed before the NAS answered",
                Some("closed before the NAS answered"),
            ),
        ] {
            let (app, mut jobs, _guard) = app_with_nas();
            let connection = tokio::spawn(async move {
                let job = jobs.recv().await.unwrap();
                if let Some(outcome) = outcome {
                    job.reply.send(outcome).unwrap();
                }
            });
            let capture = LogCapture::start();
            let body = r#"{"nas":"nas","action":"disconnect","acct_session_id":"s"}"#;
            let (got, text) = call(&app, Method::POST, "/api/v1/coa", body.to_string()).await;
            connection.await.unwrap();
            assert_eq!(got.as_u16(), status, "{text}");
            assert!(text.contains(answer), "{text}");
            let log = capture.text();
            let lines = lines_with(&log, "CoA/Disconnect without an answer");
            assert_eq!(lines.len(), usize::from(logged.is_some()), "{log}");
            for expected in logged.into_iter().chain([
                r#"nas="nas" action="disconnect" principal="test-client" identity_source="client_certificate_cn""#,
                r#"acct_session_id: "s""#,
            ]) {
                assert!(lines.iter().all(|l| l.contains(expected)), "{log}");
            }
            // One number links the lines of a request.
            let ids: Vec<&str> = lines_with(&log, "CoA/Disconnect ")
                .into_iter()
                .map(|l| l.split_once("request_id=").unwrap().1)
                .map(|l| l.split_once(' ').unwrap().0)
                .collect();
            assert_eq!(ids.len(), 1 + lines.len(), "{log}");
            assert!(ids.iter().all(|id| *id == ids[0]), "{log}");
            assert!(seen.insert(ids[0].to_string()), "not a new number: {log}");
        }
    }

    /// The error of a server started with `policy` and `mgmt`. A listener that
    /// did start would never return.
    async fn start_error(policy: &str, mgmt: crate::config::MgmtConfig) -> String {
        let policy: AccessPolicy = serde_json::from_str(policy).unwrap();
        let state = mgmt_state_with_accounting(None);
        let trust_forwarded_identity = mgmt.trust_forwarded_identity;
        let mut config = Config::example();
        config.mgmt = Some(mgmt);
        let start = start_mgmt_server(
            Arc::new(config),
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity {
                access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                trust_forwarded_identity,
                ..Default::default()
            },
            None,
            state.coa_registry,
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), start)
            .await
            .expect("refused, not served")
            .unwrap_err()
            .to_string()
    }

    fn deny_json(key: &str) -> String {
        format!(
            r#"{{"statements":[{{"effect":"Deny","action":["*"],"resource":["*"],"condition":[{{"operator":"StringEquals","key":"{key}","values":["x"]}}]}}]}}"#
        )
    }

    /// An embedder that skipped the check gets an error, not a listener.
    #[tokio::test]
    async fn dead_policy_is_never_served() {
        let err = start_error(&deny_json("tls:ClientCN"), Default::default()).await;
        assert!(err.contains("mgmt"));
    }

    /// The server judges the policy by its own listener. Where the policy is
    /// accepted, the start fails later, at the missing certificate files.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn start_checks_the_policy_for_its_own_listener() {
        let dir = tempfile::tempdir().unwrap();
        let missing = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        for (key, client_ca, trust, accepted) in [
            ("tls:ClientCN", true, false, true),
            ("tls:ClientCN", false, true, false),
            ("identity:Group", true, false, false),
            ("identity:Group", false, true, false),
            ("identity:Group", false, false, false),
        ] {
            let mgmt = crate::config::MgmtConfig {
                tls: Some(crate::config::MgmtTlsConfig {
                    cert_path: missing("cert"),
                    key_path: missing("key"),
                    client_ca_path: client_ca.then(|| missing("ca")),
                }),
                trust_forwarded_identity: trust,
                forwarded_identity_proxy_fingerprint: trust.then(|| "ab".repeat(32)),
                access_policy_file: Some(missing("policy")),
            };
            let err = start_error(&deny_json(key), mgmt).await;
            let refused = err.contains("requires mgmt.tls")
                || err.starts_with("management access policy refused");
            assert_eq!(!refused, accepted, "{key}, {client_ca}, {trust}: {err}");
        }
    }

    /// Real requests: certificates, forwarded headers and peer addresses of
    /// every form, over all routes. Each comes with the texts that its keys are
    /// expected to hold.
    fn sample_requests() -> Vec<(AccessContext, Vec<(&'static str, String)>)> {
        use axum::http::HeaderValue;

        // CN, OU, SAN, user, email, groups, peer address and how it is written.
        #[rustfmt::skip]
        let samples: [[&'static str; 8]; 9] = [
            ["bff.radius.svc", "R&D", "bff.example.mil", "x", "x@example.mil", "staff", "10.0.0.1", "10.0.0.1"],
            ["10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.1", "a+b@[10.0.0.1]", "10.0.0.1", "192.168.100.200", "192.168.100.200"],
            ["Zo\u{eb} (ops), 1/2", "\u{130}T", "https://h/a?b=*c", "doe, j", "\"q\"@h", "/ops/admins, kiosk", "::ffff:10.1.2.3", "10.1.2.3"],
            ["*.example.mil", "a*b", "*.example.mil", "a*b", "*@h", "a*b", "2001:db8::1", "2001:db8::1"],
            ["10.0.0.0/8", "10.0.0.0/8", "::ffff:10.0.0.1", "10.0.0.0/8", "h", "10.0.0.0/8", "::1", "::1"],
            ["2001:0db8::1", "true", "2001:db8::1", "true", "true", "true", "fd00::", "fd00::"],
            ["AB:CD", "GET", "x@example.mil", "a\tb", "a b", "a b", "2001:0:0:1::", "2001:0:0:1::"],
            ["?", "?", "urn:x", "~", "!", "~", "2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"],
            ["x", "x", "x", " x ", "x\t", "x", "::ffff:0:a00:1", "::ffff:0:a00:1"],
        ];
        assert_eq!(samples.len(), ROUTES.len());
        let build = |(i, sample): (usize, [&'static str; 8])| {
            let [cn, ou, san, user, email, groups, peer, written] = sample;
            let route = &ROUTES[i];
            let fingerprint = format!("{:02x}", 0x1b + 0x10 * i).repeat(32);
            let cert = CertIdentity {
                common_names: vec![cn.into()],
                org_units: vec![ou.into()],
                sans: vec![san.into()],
                fingerprint_sha256: fingerprint.clone(),
            };
            let peer = SocketAddr::new(peer.parse().unwrap(), 5555);
            let conn = ConnContext::new(Some(Arc::new(cert)), peer);
            let mut headers = HeaderMap::new();
            for (name, value) in [
                (FORWARDED_USER, user),
                ("x-auth-request-email", email),
                (FORWARDED_GROUPS, groups),
            ] {
                headers.insert(name, HeaderValue::from_static(value));
            }
            let method = route.method.parse().unwrap();
            let ctx = build_access_context(
                route.action,
                route.resource,
                &method,
                Some(&conn),
                &headers,
                true,
            );
            let mut texts = vec![
                ("tls:ClientCN", cn.to_string()),
                ("tls:ClientOU", ou.to_string()),
                ("tls:ClientSAN", san.to_string()),
                ("tls:Fingerprint", fingerprint),
                ("identity:User", user.to_string()),
                ("identity:Email", email.to_string()),
                ("request:Action", route.action.to_string()),
                ("request:Resource", route.resource.to_string()),
                ("request:Method", route.method.to_string()),
                (SOURCE_IP, written.to_string()),
            ];
            texts.extend(
                groups
                    .split(',')
                    .map(|g| ("identity:Group", g.trim().to_string())),
            );
            (ctx, texts)
        };
        samples.into_iter().enumerate().map(build).collect()
    }

    /// `text`, and every pattern with one wildcard in place of a part of it.
    fn patterns_for(text: &str) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        let part = |range: &[char]| range.iter().collect::<String>();
        let mut found = vec![text.to_string(), text.to_uppercase(), text.to_lowercase()];
        for start in 0..=chars.len() {
            for end in start..=chars.len() {
                let (head, tail) = (part(&chars[..start]), part(&chars[end..]));
                found.push(format!("{head}*{tail}"));
                if end == start + 1 {
                    found.push(format!("{head}?{tail}"));
                }
            }
        }
        found
    }

    fn condition(operator: ConditionOp, key: &str, value: &str) -> ConditionEntry {
        ConditionEntry {
            operator,
            key: key.into(),
            values: vec![value.into()],
        }
    }

    /// Does a `Deny` with this condition load on a listener with client
    /// certificates?
    fn loads(condition: &ConditionEntry) -> bool {
        let mut policy = deny_one("", "");
        policy.statements[1].condition = vec![condition.clone()];
        policy
            .validate(ContextSources {
                client_certificate: true,
                trust_forwarded_identity: true,
            })
            .is_ok()
    }

    /// Why the plan lets a rule refuse a value that a request could hold.
    fn refused_by_choice(key: &str, like: bool, value: &str) -> Option<&'static str> {
        // The rule lets the start of a wildcard certificate's name through.
        let name = match key {
            "tls:ClientCN" | "tls:ClientSAN" => value.strip_prefix("*.").unwrap_or(value),
            _ => value,
        };
        if !like && name.contains('*') {
            Some("wildcard under an exact operator")
        } else if key == "tls:ClientCN" && value == "10.0.0.0/8" {
            Some("range as a name")
        } else if key == SOURCE_IP && like && value.to_lowercase().starts_with("::ffff:") {
            Some("IPv4-mapped prefix")
        } else if key.starts_with("identity:") && value.trim() != value {
            Some("spaces around a header value")
        } else {
            None
        }
    }

    /// Forms that a person may write and the server does not.
    const FOREIGN: [&str; 14] = [
        "",
        "PATCH",
        "HEAD",
        "radius:Delete*",
        "10.01.*",
        "10.0.0",
        "::ffff:10.*",
        "2001:0db8:*",
        "2001:db8:0:0:0:0:0:1",
        "1b:1b:1b*",
        "staff ",
        "staff,kiosk",
        "\u{212a}iosk",
        "caf\u{e9}",
    ];

    /// Every key with the patterns for its own texts, the texts of the other
    /// keys and [`FOREIGN`].
    fn conditions_to_check(texts: &[(&str, String)]) -> Vec<(&'static str, String)> {
        let mut found = std::collections::BTreeSet::new();
        for (key, _) in crate::access_rules::KEYS {
            found.extend(FOREIGN.map(|value| (key, value.to_string())));
            found.extend(texts.iter().map(|(_, text)| (key, text.clone())));
            let own = texts.iter().filter(|(owner, _)| *owner == key);
            found.extend(
                own.flat_map(|(_, text)| patterns_for(text))
                    .map(|p| (key, p)),
            );
        }
        found.into_iter().collect()
    }

    /// The load rules against evaluation: whatever matches a request that
    /// `build_access_context` can produce is accepted, except for the choices
    /// in [`refused_by_choice`]. On `request:Action`, `Resource` and `Method`,
    /// whose values are all known, exactly the dead conditions are refused.
    #[test]
    fn load_rules_agree_with_evaluation() {
        use ConditionOp::*;
        let requests = sample_requests();
        let mut texts = Vec::new();
        for (ctx, held) in &requests {
            for (key, text) in held {
                let c = condition(StringEquals, key, text);
                assert!(c.matches(ctx), "{key} is not written as expected");
                texts.push((*key, text.clone()));
            }
        }
        let mut chosen = std::collections::BTreeSet::new();
        let mut refused = 0;
        let mut check = |operator, negated, key: &str, value: &str| {
            let c = condition(operator, key, value);
            let held = requests.iter().filter(|(ctx, _)| c.matches(ctx)).count();
            let (accepted, not_accepted) = (loads(&c), loads(&condition(negated, key, value)));
            refused += usize::from(!accepted);
            if key.starts_with("request:") && key != SOURCE_IP {
                assert_eq!(accepted, held > 0, "{operator:?} on {key}: {value}");
                // "Not any value" leaves no route.
                let useful = held > 0 && held < requests.len();
                assert_eq!(not_accepted, useful, "{negated:?} on {key}: {value}");
                return;
            }
            assert_eq!(accepted, not_accepted, "{operator:?} on {key}");
            if held > 0 && !accepted {
                let why = refused_by_choice(key, operator == StringLike, value);
                assert!(
                    why.is_some(),
                    "{operator:?} on {key} matches but is refused"
                );
                chosen.extend(why);
            }
        };
        for (key, value) in conditions_to_check(&texts) {
            check(StringEquals, StringNotEquals, key, &value);
            check(StringLike, StringNotLike, key, &value);
        }
        assert_eq!(chosen.len(), 4, "a choice is no longer needed: {chosen:?}");
        assert!(refused > 100, "only {refused} refused");
    }

    /// Every range around `ip`, an IPv4 one also in IPv4-mapped form.
    fn ranges_around(ip: std::net::IpAddr) -> Vec<String> {
        match ip {
            std::net::IpAddr::V6(_) => (0..=128).map(|n| format!("{ip}/{n}")).collect(),
            std::net::IpAddr::V4(v4) => {
                let mapped = v4.to_ipv6_mapped();
                (0..=32)
                    .flat_map(|n| [format!("{ip}/{n}"), format!("{mapped}/{}", 96 + n)])
                    .collect()
            }
        }
    }

    /// Every range around an address a request can hold is accepted.
    #[test]
    fn load_accepts_every_range_that_holds_a_caller() {
        let mut checked = 0;
        let mut check = |ctx: &AccessContext, key: &str, ip| {
            for net in ranges_around(ip) {
                let c = condition(ConditionOp::IpAddress, key, &net);
                let not = condition(ConditionOp::NotIpAddress, key, &net);
                assert!(c.matches(ctx) && !not.matches(ctx), "{key}: {net}");
                assert!(loads(&c) && loads(&not), "{key}: {net}");
                checked += 1;
            }
        };
        for (ctx, held) in &sample_requests() {
            for (key, text) in held {
                let holds_address = ["tls:ClientCN", "tls:ClientSAN", SOURCE_IP].contains(key);
                if let (true, Ok(ip)) = (holds_address, text.parse()) {
                    check(ctx, key, ip);
                }
            }
        }
        assert!(checked > 500, "only {checked} ranges");
    }

    /// An action and a resource pattern are refused exactly when no route
    /// matches both, whatever the effect.
    #[test]
    fn load_refuses_exactly_the_patterns_no_route_has() {
        let sources = ContextSources::default();
        let patterns = |field: fn(&crate::access_rules::Route) -> &'static str| {
            let mut found = vec!["*".to_string()];
            for text in ROUTES.iter().map(field) {
                found.extend([text.to_string(), text.to_uppercase(), format!("{text}x")]);
                let cuts = (0..text.len()).step_by(3);
                found.extend(
                    cuts.flat_map(|i| [format!("{}*", &text[..i]), format!("*{}", &text[i..])]),
                );
            }
            found.sort();
            found.dedup();
            found
        };
        let resources = patterns(|r| r.resource);
        let mut seen = [0, 0];
        for action in patterns(|r| r.action) {
            for resource in &resources {
                let mut policy = deny_one("", "");
                let mut statement = policy.statements.remove(0);
                statement.action = vec![action.clone()];
                statement.resource = vec![resource.clone()];
                policy.statements = vec![statement];
                let ctx = AccessContext::new();
                let applies = ROUTES
                    .iter()
                    .any(|r| policy.evaluate(r.action, r.resource, &ctx).allowed);
                let loaded = policy.validate(sources).is_ok();
                assert_eq!(loaded, applies, "{action} on {resource}");
                policy.statements[0].effect = AEffect::Deny;
                assert_eq!(policy.validate(sources).is_ok(), applies, "Deny {action}");
                seen[usize::from(applies)] += 1;
            }
        }
        assert!(seen.iter().all(|n| *n > 100), "{seen:?}");
    }

    /// One dead value among good ones is refused wherever it is.
    #[test]
    fn load_checks_every_value_and_every_condition() {
        let good = condition(ConditionOp::StringEquals, SOURCE_IP, "10.0.0.1");
        let dead = condition(ConditionOp::StringEquals, SOURCE_IP, "10.0.0.0/8");
        let mut both = [good.clone(), good.clone()];
        both[0].values.extend(dead.values.clone());
        both[1].values.splice(0..0, dead.values.clone());
        assert!(loads(&good));
        for c in &both {
            assert!(!loads(c));
        }
        for pair in [[good.clone(), dead.clone()], [dead, good]] {
            let mut policy = deny_one("", "");
            policy.statements[1].condition = pair.to_vec();
            assert!(policy.validate(NOBODY).is_err());
        }
    }

    /// The keys that a policy may use are the ones a full request has.
    #[test]
    fn context_sets_exactly_the_known_keys() {
        let cert = CertIdentity {
            common_names: vec!["bff".into()],
            org_units: vec!["ops".into()],
            sans: vec!["bff.example.mil".into()],
            fingerprint_sha256: "ab".repeat(32),
        };
        let conn = ConnContext::new(
            Some(Arc::new(cert)),
            SocketAddr::from(([192, 0, 2, 7], 5555)),
        );
        let mut headers = headers("alice", "staff");
        headers.insert("x-auth-request-email", "a@example.mil".parse().unwrap());
        let ctx = build_access_context("a", "r", &Method::GET, Some(&conn), &headers, true);
        let mut known = crate::access_rules::KEYS.map(|(key, _)| key);
        known.sort_unstable();
        assert_eq!(ctx.keys(), known);
    }

    /// Every route in the table has a handler for its method, and no other
    /// method of its path has one.
    #[tokio::test]
    async fn routes_table_matches_the_router() {
        use tower::ServiceExt;

        let state = mgmt_state_with_accounting(None);
        let app = authenticated_test_app(
            state.config,
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity::default(),
            None,
            state.coa_registry,
        );
        for route in &ROUTES {
            for method in [
                Method::GET,
                Method::PUT,
                Method::POST,
                Method::DELETE,
                Method::PATCH,
            ] {
                let request = Request::builder()
                    .method(&method)
                    .uri(route.path)
                    .body(Body::empty())
                    .unwrap();
                let status = app.clone().oneshot(request).await.unwrap().status();
                assert_ne!(status, StatusCode::NOT_FOUND, "{}", route.path);
                let handled = status != StatusCode::FORBIDDEN;
                let mapped = route_action(&method, route.path);
                assert_eq!(handled, mapped.is_some(), "{method} {}", route.path);
                if method == route.method {
                    assert_eq!(mapped, Some((route.action, route.resource)));
                }
            }
        }
    }

    /// An `Allow` for everyone and a `Deny` for `value` of `key`.
    fn deny_one(key: &str, value: &str) -> AccessPolicy {
        let statement = |effect, condition| Statement {
            sid: None,
            effect,
            action: vec!["*".into()],
            resource: vec!["*".into()],
            condition,
        };
        let condition = ConditionEntry {
            operator: ConditionOp::StringEquals,
            key: key.into(),
            values: vec![value.into()],
        };
        AccessPolicy {
            version: None,
            statements: vec![
                statement(AEffect::Allow, vec![]),
                statement(AEffect::Deny, vec![condition]),
            ],
        }
    }

    fn proxy_test_config(cert: Option<&CertIdentity>) -> Arc<Config> {
        Arc::new(Config {
            mgmt: Some(crate::config::MgmtConfig {
                trust_forwarded_identity: true,
                forwarded_identity_proxy_fingerprint: cert
                    .map(|cert| cert.fingerprint_sha256.clone()),
                ..Default::default()
            }),
            ..Config::default()
        })
    }

    /// The status of `GET /api/v1/status` under `policy`, and the body.
    async fn status_under(
        policy: AccessPolicy,
        conn: ConnContext,
        headers: HeaderMap,
    ) -> (StatusCode, String) {
        use tower::ServiceExt;

        let state = mgmt_state_with_accounting(None);
        let app = create_mgmt_server(
            proxy_test_config(conn.cert.as_deref()),
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity {
                access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                trust_forwarded_identity: true,
                ..Default::default()
            },
            None,
            state.coa_registry,
        );
        let mut request = Request::builder()
            .uri("/api/v1/status")
            .body(Body::empty())
            .unwrap();
        *request.headers_mut() = headers;
        request.extensions_mut().insert(conn);
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// A client certificate without a usable group list is not a caller in no
    /// group.
    #[tokio::test]
    async fn certificate_without_forwarded_group_is_denied_by_a_group_deny() {
        let with = |user: Option<&str>, groups: &[&str]| {
            let value = |v: &str| axum::http::HeaderValue::from_bytes(v.as_bytes()).unwrap();
            let mut headers = HeaderMap::new();
            if let Some(user) = user {
                headers.insert(FORWARDED_USER, value(user));
            }
            for list in groups {
                headers.append(FORWARDED_GROUPS, value(list));
            }
            headers
        };
        let get = |headers| {
            status_under(
                deny_one("identity:Group", "contractors"),
                conn_with_cert("usg-radius-bff", "192.0.2.7"),
                headers,
            )
        };
        for (case, headers) in [
            ("no headers", with(None, &[])),
            ("user without groups", with(Some("alice"), &[])),
            ("empty group list", with(Some("alice"), &["", " , "])),
            ("non-ASCII group", with(Some("alice"), &["staff,caf\u{e9}"])),
            (
                "one unreadable header",
                with(Some("alice"), &["staff", "caf\u{e9}"]),
            ),
        ] {
            let (status, body) = get(headers).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{case}");
            assert!(
                body.ends_with("(the request has no identity:Group)\n"),
                "{case}: {body}"
            );
        }
        let (status, body) = get(with(Some("alice"), &["contractors"])).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.contains("has no"), "{body}");
        let (status, _) = get(with(Some("alice"), &["staff"])).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// "Everyone but" a CN does not include a certificate without one.
    #[tokio::test]
    async fn certificate_without_cn_is_not_everyone_but() {
        let mut policy = deny_one("tls:ClientCN", "legacy");
        let mut everyone_but = policy.statements.remove(1);
        everyone_but.effect = AEffect::Allow;
        everyone_but.condition[0].operator = ConditionOp::StringNotEquals;
        policy.statements = vec![everyone_but];
        let without_cn = ConnContext::new(
            Some(Arc::new(CertIdentity {
                fingerprint_sha256: "ab".repeat(32),
                ..Default::default()
            })),
            SocketAddr::from(([192, 0, 2, 7], 5555)),
        );
        for (conn, expected) in [
            (without_cn, StatusCode::FORBIDDEN),
            (conn_with_cert("legacy", "192.0.2.7"), StatusCode::FORBIDDEN),
            (conn_with_cert("bff", "192.0.2.7"), StatusCode::OK),
        ] {
            let (status, _) = status_under(policy.clone(), conn, HeaderMap::new()).await;
            assert_eq!(status, expected);
        }
    }

    /// A `Deny` on a group applies whichever groups header names it. One
    /// unreadable header makes the whole list unknown.
    #[test]
    fn every_groups_header_counts() {
        let conn = conn_with_cert("proxy", "127.0.0.1");
        let unreadable = axum::http::HeaderValue::from_bytes("caf\u{e9}".as_bytes()).unwrap();
        let mut headers = HeaderMap::new();
        headers.append(FORWARDED_GROUPS, "staff".parse().unwrap());
        headers.append(FORWARDED_GROUPS, "visitors, contractors".parse().unwrap());
        let allowed = |headers: &HeaderMap, group: &str| {
            let ctx = build_access_context("a", "r", &Method::GET, Some(&conn), headers, true);
            deny_one("identity:Group", group)
                .evaluate("a", "r", &ctx)
                .allowed
        };
        for group in ["staff", "visitors", "contractors"] {
            assert!(!allowed(&headers, group), "{group}");
        }
        assert!(allowed(&headers, "operators"));
        headers.append(FORWARDED_GROUPS, unreadable);
        assert!(!allowed(&headers, "operators"), "unreadable header");
    }

    /// A connection whose self-signed certificate has these names of the type
    /// `oid` in its subject, and this SAN extension.
    #[cfg(feature = "tls")]
    fn conn_with_names(
        oid: [u64; 4],
        names: Vec<rcgen::DnValue>,
        san: Option<&[u8]>,
    ) -> ConnContext {
        use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};

        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        // rcgen keeps one value per type, and the encoded OID is the same.
        let standard = match oid {
            [2, 5, 4, 3] => DnType::CommonName,
            _ => DnType::OrganizationalUnitName,
        };
        let types = [standard, DnType::CustomDnType(oid.to_vec())];
        assert!(names.len() <= types.len());
        for (ty, name) in types.into_iter().zip(names) {
            params.distinguished_name.push(ty, name);
        }
        params.custom_extensions = san
            .map(|der| CustomExtension::from_oid_content(&[2, 5, 29, 17], der.to_vec()))
            .into_iter()
            .collect();
        let key = KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        let cert = parse_cert_identity(&der).expect("the certificate parses");
        ConnContext::new(
            Some(Arc::new(cert)),
            SocketAddr::from(([192, 0, 2, 7], 5555)),
        )
    }

    /// Is `conn` allowed when everyone is, except `value` of `key`?
    #[cfg(feature = "tls")]
    fn allowed_but_for(conn: &ConnContext, key: &str, value: &str) -> bool {
        let headers = HeaderMap::new();
        let ctx = build_access_context("a", "r", &Method::GET, Some(conn), &headers, false);
        deny_one(key, value).evaluate("a", "r", &ctx).allowed
    }

    #[cfg(feature = "tls")]
    fn utf8_name(name: &str) -> rcgen::DnValue {
        rcgen::DnValue::Utf8String(name.into())
    }

    /// A name in an encoding that the server does not read.
    #[cfg(feature = "tls")]
    fn unreadable_name() -> rcgen::DnValue {
        rcgen::DnValue::BmpString("PKI".try_into().unwrap())
    }

    #[cfg(feature = "tls")]
    const CN: [u64; 4] = [2, 5, 4, 3];
    #[cfg(feature = "tls")]
    const OU: [u64; 4] = [2, 5, 4, 11];

    /// A `Deny` on a CN or an OU applies whichever of the certificate's it is.
    /// One that cannot be read leaves the certificate without a known one.
    #[cfg(feature = "tls")]
    #[test]
    fn every_cn_and_ou_is_a_value() {
        for (oid, key) in [(CN, "tls:ClientCN"), (OU, "tls:ClientOU")] {
            for (names, known) in [
                (vec![utf8_name("Users"), utf8_name("legacy")], true),
                (vec![utf8_name("legacy"), utf8_name("Users")], true),
                (vec![unreadable_name(), utf8_name("legacy")], false),
                (vec![utf8_name("legacy"), unreadable_name()], false),
                (vec![], false),
            ] {
                let conn = conn_with_names(oid, names, None);
                assert!(!allowed_but_for(&conn, key, "LEGACY"), "{key}");
                assert_eq!(allowed_but_for(&conn, key, "other"), known, "{key}");
            }
        }
    }

    /// The record names a certificate by all its CNs, and by its fingerprint
    /// if one of them cannot be read.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn denied_certificate_is_named_by_every_cn() {
        let conn = conn_with_names(CN, vec![utf8_name("Users"), utf8_name("svc-7")], None);
        let out = denied(AccessPolicy::default(), Some(conn), None, false).await;
        assert_attributed(&out, "Users, svc-7", "client_certificate_cn", None, None);

        let conn = conn_with_names(CN, vec![utf8_name("Users"), unreadable_name()], None);
        let fingerprint = conn.cert.as_ref().unwrap().fingerprint_sha256.clone();
        let out = denied(AccessPolicy::default(), Some(conn), None, false).await;
        let source = "client_certificate_fingerprint";
        assert_attributed(&out, &fingerprint, source, None, None);
    }

    /// A SAN entry or extension that is not valid leaves the certificate
    /// without a known SAN. A valid entry of a type without a text form does
    /// not hide the others.
    #[cfg(feature = "tls")]
    #[test]
    fn invalid_san_makes_the_key_absent() {
        fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
            let body = parts.concat();
            assert!(body.len() < 128, "short form of the length");
            [&[tag, body.len() as u8][..], &body].concat()
        }
        let dns = |name: &[u8]| der(0x82, &[name]);
        let legacy = dns(b"legacy");
        let oid = |body: &[u8]| der(0x06, &[body]);
        // otherName with the OID of a Microsoft UPN (1.3.6.1.4.1.311.20.2.3).
        let upn_oid = oid(&[0x2b, 6, 1, 4, 1, 0x82, 0x37, 20, 2, 3]);
        let upn = der(0xa0, &[&upn_oid, &der(0xa0, &[&der(0x0c, &[b"1@mil"])])]);
        // directoryName: CN=x.
        let attribute = der(0x30, &[&oid(&[0x55, 4, 3]), &der(0x0c, &[b"x"])]);
        let directory = der(0xa4, &[&der(0x30, &[&der(0x31, &[&attribute])])]);
        let registered_id = der(0x88, &[&[0x2a, 3]]);

        let sequence = |entry: &[u8]| [der(0x30, &[entry, &legacy]), der(0x30, &[&legacy, entry])];
        for (case, entry, known) in [
            ("another DNS name", dns(b"ok"), true),
            ("IPv4 address", der(0x87, &[&[10, 0, 0, 1]]), true),
            ("UPN", upn, true),
            ("directory name", directory, true),
            ("registered ID", registered_id, true),
            ("not UTF-8", dns(&[b'o', 0xe9]), false),
            (
                "IP address of 5 octets",
                der(0x87, &[&[10, 0, 0, 1, 0]]),
                false,
            ),
            ("unknown type", der(0x89, &[b"x"]), false),
            ("not a general name", der(0x0c, &[b"x"]), false),
        ] {
            for san in sequence(&entry) {
                let conn = conn_with_names(CN, vec![], Some(&san));
                let key = "tls:ClientSAN";
                assert!(!allowed_but_for(&conn, key, "legacy"), "{case}");
                assert_eq!(allowed_but_for(&conn, key, "other"), known, "{case}");
            }
        }
        for san in [&b"junk"[..], &der(0x30, &[]), &[0x30, 9, 0x82]] {
            let conn = conn_with_names(CN, vec![], Some(san));
            assert!(!allowed_but_for(&conn, "tls:ClientSAN", "other"));
        }
    }

    fn mgmt_state_with_accounting(
        accounting: Option<Arc<dyn crate::accounting::AccountingHandler>>,
    ) -> MgmtState {
        use crate::state::{MemoryStateBackend, SharedSessionManager};
        MgmtState::new(
            Arc::new(Config::example()),
            Arc::new(SharedSessionManager::new(Arc::new(
                MemoryStateBackend::new(),
            ))),
            Arc::new(RwLock::new(PolicyConfig::default())),
            None,
            MgmtSecurity::default(),
            accounting,
            crate::coa::NasRegistry::new(),
        )
    }

    #[tokio::test]
    async fn sessions_endpoint_lists_active_and_hides_stopped() {
        use crate::accounting::{AccountingHandler, SimpleAccountingHandler};
        use radius_proto::{Code, Packet};

        let acct = Arc::new(SimpleAccountingHandler::new());
        let pkt = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
        let nas = "10.0.0.1".parse().unwrap();
        acct.handle_start("sess-1", "alice", nas, &pkt)
            .await
            .unwrap();
        acct.handle_start("sess-2", "bob", nas, &pkt).await.unwrap();
        // Stop one — it must no longer appear in the live list.
        acct.handle_stop("sess-1", "alice", nas, &pkt)
            .await
            .unwrap();

        let state = mgmt_state_with_accounting(Some(acct));
        let Json(list) = sessions(State(state)).await;
        assert_eq!(list.len(), 1, "only the un-stopped session is active");
        assert_eq!(list[0].session_id, "sess-2");
        assert_eq!(list[0].username, "bob");
        assert_eq!(list[0].nas_ip, "10.0.0.1");
        assert_eq!(list[0].nas_id, None, "the packet names no NAS");
    }

    #[tokio::test]
    async fn sessions_endpoint_empty_without_accounting() {
        let state = mgmt_state_with_accounting(None);
        let Json(list) = sessions(State(state)).await;
        assert!(list.is_empty());
    }

    /// Without the `tls` feature a configured TLS listener is refused before
    /// the port is bound, also when the config was never validated.
    #[cfg(not(feature = "tls"))]
    #[tokio::test]
    async fn configured_tls_is_never_served_as_plain_http() {
        let mut config = Config::example();
        config.mgmt = Some(crate::config::MgmtConfig {
            tls: Some(crate::config::MgmtTlsConfig {
                cert_path: "c".into(),
                key_path: "k".into(),
                client_ca_path: Some("ca".into()),
            }),
            ..Default::default()
        });
        let state = mgmt_state_with_accounting(None);
        let start = start_mgmt_server(
            Arc::new(config),
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity::default(),
            None,
            state.coa_registry,
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        // A listener that did start would never return.
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), start)
            .await
            .expect("refused, not served")
            .unwrap_err()
            .to_string();
        assert!(err.contains("mgmt.tls") && err.contains("`tls` feature"));
    }

    // --- CWE-117: what the management API writes to the log ---

    /// The log of one `GET /api/v1/status` that `policy` denies.
    async fn denied_log(policy: AccessPolicy, conn: Option<ConnContext>, user: &str) -> String {
        denied(policy, conn, Some(user), false).await.0
    }

    /// The log and the audit record of one `GET /api/v1/status` that `policy`
    /// denies.
    async fn denied(
        policy: AccessPolicy,
        conn: Option<ConnContext>,
        user: Option<&str>,
        trust_forwarded_identity: bool,
    ) -> (String, serde_json::Value) {
        use crate::log_escape::test_support::LogCapture;
        use crate::state::{MemoryStateBackend, SharedSessionManager};
        use tower::ServiceExt;

        let audit_file = tempfile::NamedTempFile::new().unwrap();
        let audit_path = audit_file.path().to_str().unwrap().to_string();
        let app = create_mgmt_server(
            proxy_test_config(conn.as_ref().and_then(|context| context.cert.as_deref())),
            Arc::new(SharedSessionManager::new(Arc::new(
                MemoryStateBackend::new(),
            ))),
            Arc::new(RwLock::new(PolicyConfig::default())),
            None,
            MgmtSecurity {
                access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                trust_forwarded_identity,
                audit: Some(Arc::new(AuditLogger::new(Some(audit_path)).unwrap())),
            },
            None,
            crate::coa::NasRegistry::new(),
        );
        let mut request = Request::builder()
            .uri("/api/v1/status")
            .body(Body::empty())
            .unwrap();
        if let Some(user) = user {
            *request.headers_mut() = headers(user, "staff");
        }
        if let Some(conn) = conn {
            request.extensions_mut().insert(conn);
        }
        let capture = LogCapture::start();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let records = std::fs::read_to_string(audit_file.path()).unwrap();
        assert_eq!(records.lines().count(), 1, "one audit record per denial");
        (capture.text(), serde_json::from_str(&records).unwrap())
    }

    /// The log line and the audit record both attribute the denial to
    /// `principal` from `source`, with exactly these other users.
    fn assert_attributed(
        (log, record): &(String, serde_json::Value),
        principal: &str,
        source: &str,
        forwarded_user: Option<&str>,
        unverified_user: Option<&str>,
    ) {
        use crate::log_escape::test_support::lines_with;

        let lines = lines_with(log, DENIED);
        assert_eq!(lines.len(), 1, "one log line per denial");
        let mut fields = format!("principal={principal:?} identity_source={source:?} ");
        for (name, user) in [
            ("forwarded_user", forwarded_user),
            ("unverified_user", unverified_user),
        ] {
            if let Some(user) = user {
                fields += &format!("{name}={user:?} ");
            }
            assert!(
                record.get(name).and_then(|v| v.as_str()) == user,
                "audit record: {name}"
            );
        }
        fields += "reason=";
        assert!(lines[0].contains(&fields), "log line: identity fields");
        assert!(record["username"] == principal, "audit record: username");
        assert!(record["identity_source"] == source, "audit record: source");
        assert!(record["event_type"] == "unauthorized_client");
    }

    /// A connection whose certificate was issued with `cn`.
    #[cfg(feature = "tls")]
    fn conn_with_issued_cert(cn: &str) -> ConnContext {
        use crate::test_pki::{ChainSpec, gen_chain_from};

        let chain = gen_chain_from(&ChainSpec {
            client_cn: cn,
            ..ChainSpec::default()
        });
        let cert = parse_cert_identity(&chain.client_cert_der).map(Arc::new);
        assert!(cert.is_some(), "the certificate parses");
        ConnContext::new(cert, SocketAddr::from(([192, 0, 2, 7], 5555)))
    }

    fn conn_without_cert() -> ConnContext {
        ConnContext::new(None, SocketAddr::from(([192, 0, 2, 7], 5555)))
    }

    /// The defect this guards: with no certificate and forwarded identities
    /// untrusted, a caller could put any name in the audit trail.
    #[tokio::test]
    async fn denied_untrusted_header_is_only_an_unverified_user() {
        for conn in [None, Some(conn_without_cert())] {
            let out = denied(AccessPolicy::default(), conn, Some("alice"), false).await;
            assert_attributed(&out, "unknown", "none", None, Some("alice"));
        }
    }

    #[tokio::test]
    async fn denied_header_trusted_by_configuration_names_its_source() {
        let conn = Some(conn_without_cert());
        let out = denied(AccessPolicy::default(), conn, Some("alice"), true).await;
        assert_attributed(&out, "unknown", "none", None, Some("alice"));
        assert!(out.1["client_ip"] == "192.0.2.7", "audit record: client_ip");
    }

    /// The certificate stays the principal; the user it forwarded is kept.
    #[tokio::test]
    async fn denied_certificate_with_forwarded_user_records_both() {
        for trust in [false, true] {
            let conn = conn_with_cert("usg-radius-bff", "192.0.2.7");
            let out = denied(AccessPolicy::default(), Some(conn), Some("alice"), trust).await;
            let source = "client_certificate_cn";
            assert_attributed(
                &out,
                "usg-radius-bff",
                source,
                trust.then_some("alice"),
                (!trust).then_some("alice"),
            );
        }
    }

    #[tokio::test]
    async fn denied_certificate_alone_records_only_the_certificate() {
        let conn = conn_with_cert("usg-radius-bff", "192.0.2.7");
        let out = denied(AccessPolicy::default(), Some(conn), None, true).await;
        assert_attributed(&out, "usg-radius-bff", "client_certificate_cn", None, None);
    }

    /// A certificate without a usable CN is not anonymous, and a forwarded
    /// user does not take its place.
    #[tokio::test]
    async fn denied_certificate_without_cn_is_named_by_fingerprint() {
        let fingerprint = "ab".repeat(32);
        for common_names in [vec![], vec![String::new()], vec![" ".to_string()]] {
            let conn = ConnContext {
                cert: Some(Arc::new(CertIdentity {
                    common_names,
                    fingerprint_sha256: fingerprint.clone(),
                    ..CertIdentity::default()
                })),
                ..conn_without_cert()
            };
            let out = denied(AccessPolicy::default(), Some(conn), Some("alice"), true).await;
            let source = "client_certificate_fingerprint";
            assert_attributed(&out, &fingerprint, source, Some("alice"), None);
        }
    }

    #[tokio::test]
    async fn denied_without_any_identity_is_unknown() {
        for (user, trust) in [
            (None, false),
            (None, true),
            (Some(""), false),
            (Some(""), true),
        ] {
            let conn = Some(conn_without_cert());
            let out = denied(AccessPolicy::default(), conn, user, trust).await;
            assert_attributed(&out, "unknown", "none", None, None);
        }
    }

    /// No header text yields a certificate source, in the log line or in the
    /// record, whether or not the header is trusted.
    #[tokio::test]
    async fn denied_header_cannot_forge_a_certificate_identity() {
        const CLAIMS: [&str; 3] = [
            "client_certificate_cn",
            r#"bff" identity_source="client_certificate_cn"#,
            r#"bff","identity_source":"client_certificate_cn"#,
        ];
        for claim in CLAIMS {
            let conn = Some(conn_without_cert());
            let out = denied(AccessPolicy::default(), conn.clone(), Some(claim), false).await;
            assert_attributed(&out, "unknown", "none", None, Some(claim));
            let out = denied(AccessPolicy::default(), conn, Some(claim), true).await;
            assert_attributed(&out, "unknown", "none", None, Some(claim));
        }
    }

    /// Every place a header value can land in the audit record is bounded.
    #[tokio::test]
    async fn denied_audit_identity_values_are_bounded() {
        let long = "a".repeat(5_000);
        let bff = || Some(conn_with_cert("usg-radius-bff", "192.0.2.7"));
        for (conn, trust, key) in [
            (None, false, "unverified_user"),
            (None, true, "unverified_user"),
            (bff(), true, "forwarded_user"),
        ] {
            let (_, record) = denied(AccessPolicy::default(), conn, Some(&long), trust).await;
            let value = record[key].as_str().unwrap_or_default();
            assert_eq!(value.len(), AUDIT_IDENTITY_MAX_BYTES, "{key}");
            assert!(value.ends_with(TRUNCATION_MARKER), "{key}");
        }
    }

    /// Several user headers are ambiguous: policy evaluation sees no user, and
    /// the record has every name as unverified. A non-ASCII name is seen by
    /// neither.
    #[test]
    fn several_user_headers_are_no_user_but_are_recorded() {
        let mut twice = headers("alice", "staff");
        twice.append(FORWARDED_USER, "bob".parse().unwrap());
        let bff = conn_with_cert("usg-radius-bff", "192.0.2.7");
        for (conn, trust, source) in [
            (None, false, IdentitySource::None),
            (None, true, IdentitySource::None),
            (Some(&bff), false, IdentitySource::ClientCertificateCn),
        ] {
            let caller = Caller::new(conn, &twice, trust);
            assert!(caller.forwarded(FORWARDED_USER).is_none());
            let who = caller.attribution();
            assert_eq!(who.source, source);
            assert!(who.forwarded_user.is_none());
            assert!(who.unverified_user.as_deref() == Some("alice, bob"), "both");
        }

        let mut non_ascii = HeaderMap::new();
        let value = axum::http::HeaderValue::from_bytes("jos\u{e9}".as_bytes()).unwrap();
        non_ascii.insert(FORWARDED_USER, value);
        for trust in [false, true] {
            let caller = Caller::new(None, &non_ascii, trust);
            assert!(caller.forwarded(FORWARDED_USER).is_none());
            let who = caller.attribution();
            assert_eq!(who.source, IdentitySource::None);
            assert!(who.unverified_user.is_none());
        }
    }

    /// A `Deny` on a user or email applies when the header is there twice,
    /// whichever value it names.
    #[test]
    fn several_identity_headers_count_against_the_caller() {
        let conn = conn_with_cert("proxy", "127.0.0.1");
        for (key, header) in [
            ("identity:User", FORWARDED_USER),
            ("identity:Email", "x-auth-request-email"),
        ] {
            let mut headers = HeaderMap::new();
            let allowed = |headers: &HeaderMap, value| {
                let ctx = build_access_context("a", "r", &Method::GET, Some(&conn), headers, true);
                deny_one(key, value).evaluate("a", "r", &ctx).allowed
            };
            headers.append(header, "first".parse().unwrap());
            assert!(allowed(&headers, "second"), "{key}: one header");
            headers.append(header, "second".parse().unwrap());
            for value in ["first", "second", "third"] {
                assert!(!allowed(&headers, value), "{key}: two headers");
            }
        }
    }

    #[test]
    fn bounded_identity_cuts_only_past_the_bound_and_between_chars() {
        let at = "a".repeat(AUDIT_IDENTITY_MAX_BYTES);
        assert!(bounded_identity(&at) == at);
        let cut = bounded_identity(&"\u{7528}".repeat(400));
        assert!(cut.len() <= AUDIT_IDENTITY_MAX_BYTES);
        let kept = cut.strip_suffix(TRUNCATION_MARKER).unwrap_or_default();
        assert!(!kept.is_empty() && kept.chars().all(|c| c == '\u{7528}'));
    }

    /// The record names a non-blank user as trusted exactly when policy
    /// evaluation saw that user.
    #[test]
    fn attribution_and_policy_trust_the_same_headers() {
        let bff = conn_with_cert("usg-radius-bff", "192.0.2.7");
        let bare = conn_without_cert();
        let headers = headers("alice", "staff");
        let policy = AccessPolicy {
            version: None,
            statements: vec![Statement {
                sid: None,
                effect: AEffect::Allow,
                action: vec!["*".into()],
                resource: vec!["*".into()],
                condition: vec![ConditionEntry {
                    operator: ConditionOp::StringEquals,
                    key: "identity:User".into(),
                    values: vec!["alice".into()],
                }],
            }],
        };
        for conn in [None, Some(&bare), Some(&bff)] {
            for trust in [false, true] {
                let ctx = build_access_context("a", "r", &Method::GET, conn, &headers, trust);
                let seen = policy.evaluate("a", "r", &ctx).allowed;
                let who = Caller::new(conn, &headers, trust).attribution();
                let recorded =
                    who.source == IdentitySource::ForwardedHeader || who.forwarded_user.is_some();
                assert_eq!(seen, recorded, "trusted");
                assert_eq!(!seen, who.unverified_user.is_some(), "unverified");
            }
        }
    }

    const DENIED: &str = "mgmt access DENIED";

    /// A client certificate whose Common Name holds a line break and
    /// `key=value` text cannot forge a log line or a field when its request
    /// is denied.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn denied_request_log_escapes_certificate_cn() {
        use crate::log_escape::test_support::{
            assert_field_escaped_on, assert_hostile_field_contained, hostile_value,
        };

        let conn = conn_with_issued_cert(&hostile_value("bff"));
        let log = denied_log(AccessPolicy::default(), Some(conn), "alice").await;
        assert_field_escaped_on(&log, DENIED, "principal");
        assert_hostile_field_contained(&log, DENIED, "principal");
    }

    /// A parsed certificate with an empty CN is named by its fingerprint.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn denied_issued_certificate_with_empty_cn_uses_fingerprint() {
        let conn = conn_with_issued_cert("");
        let fingerprint = conn.cert.as_ref().unwrap().fingerprint_sha256.clone();
        assert_eq!(fingerprint.len(), 64);
        let out = denied(AccessPolicy::default(), Some(conn), None, false).await;
        let source = "client_certificate_fingerprint";
        assert_attributed(&out, &fingerprint, source, None, None);
    }

    /// The forwarded-user header is quoted in each field it can land in. A
    /// header value cannot hold a line break, but it can hold `key=value`.
    #[tokio::test]
    async fn denied_request_log_quotes_forwarded_user() {
        use crate::log_escape::test_support::{FORGED_FIELD, assert_hostile_field_contained};

        let user = format!("mallory {FORGED_FIELD}");
        let bff = conn_with_cert("usg-radius-bff", "192.0.2.7");
        for (conn, trust, field) in [
            (None, false, "unverified_user"),
            (None, true, "unverified_user"),
            (Some(bff), true, "forwarded_user"),
        ] {
            let (log, _) = denied(AccessPolicy::default(), conn, Some(&user), trust).await;
            assert_hostile_field_contained(&log, DENIED, field);
        }
    }

    /// The deny reason names the policy statement.
    #[tokio::test]
    async fn denied_request_log_quotes_reason() {
        use crate::log_escape::test_support::{assert_hostile_field_contained, hostile_value};

        let policy = AccessPolicy {
            version: None,
            statements: vec![Statement {
                sid: Some(hostile_value("sid")),
                effect: AEffect::Deny,
                action: vec!["*".into()],
                resource: vec!["*".into()],
                condition: Vec::new(),
            }],
        };
        let log = denied_log(policy, Some(conn_with_cert("client", "127.0.0.1")), "alice").await;
        assert_hostile_field_contained(&log, DENIED, "reason");
    }

    /// TLS and connection errors are prose: escaped and bounded.
    #[cfg(feature = "tls")]
    #[test]
    fn connection_error_logs_are_escaped_and_bounded() {
        use crate::log_escape::test_support::{assert_escaped_on, capture_logs, forged_value};

        let peer = SocketAddr::from(([192, 0, 2, 7], 5555));
        for error in [forged_value("x"), forged_value("x") + &"y".repeat(5_000)] {
            let ((), log) = capture_logs(|| {
                log_handshake_failure(peer, &error);
                log_connection_end(peer, &error);
            });
            assert_escaped_on(&log, "mgmt TLS handshake from 192.0.2.7:5555 failed: ");
            assert_escaped_on(&log, "mgmt connection from 192.0.2.7:5555 ended: ");
            assert_eq!(log.lines().count(), 2);
            assert_eq!(log.contains(TRUNCATION_MARKER), error.len() > 5_000);
        }
    }

    // --- request:SourceIp over a real socket ---

    /// One statement with one condition on the caller's address.
    fn on_source_ip(effect: AEffect, operator: ConditionOp, cidr: &str) -> Statement {
        Statement {
            sid: Some("ip".into()),
            effect,
            action: vec!["*".into()],
            resource: vec!["*".into()],
            condition: vec![ConditionEntry {
                operator,
                key: SOURCE_IP.into(),
                values: vec![cidr.into()],
            }],
        }
    }

    /// A listening management server and its live policy and audit file.
    struct Listening {
        addr: SocketAddr,
        policy: SharedAccessPolicy,
        audit: tempfile::NamedTempFile,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// How a test reaches the management API.
    enum Transport {
        Plain,
        #[cfg(feature = "tls")]
        Tls(tokio_rustls::TlsConnector),
    }

    async fn listen(
        bind: &str,
        #[cfg(feature = "tls")] tls: Option<(rustls::ServerConfig, MgmtLimits)>,
    ) -> Listening {
        let audit = tempfile::NamedTempFile::new().unwrap();
        let audit_path = audit.path().to_str().unwrap().to_string();
        let policy: SharedAccessPolicy = Arc::default();
        let state = mgmt_state_with_accounting(None);
        let app = create_mgmt_server(
            state.config,
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity {
                access_policy: Some(Arc::clone(&policy)),
                trust_forwarded_identity: false,
                audit: Some(Arc::new(AuditLogger::new(Some(audit_path)).unwrap())),
            },
            None,
            state.coa_registry,
        );
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            #[cfg(feature = "tls")]
            if let Some((config, limits)) = tls {
                let _ = serve_mtls(listener, app, config, limits).await;
                return;
            }
            let _ = serve_plain(listener, app).await;
        });
        Listening {
            addr,
            policy,
            audit,
            task,
        }
    }

    /// The HTTP status of `GET /api/v1/status` sent from `from`, with headers
    /// that claim another address and identity.
    async fn get_status(server: &Listening, from: &str, via: &Transport) -> u16 {
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

        async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> String {
            stream
                .write_all(
                    b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                      X-Forwarded-For: 203.0.113.9\r\nX-Real-IP: 203.0.113.9\r\n\
                      Forwarded: for=203.0.113.9\r\nX-Auth-Request-User: alice\r\n\r\n",
                )
                .await
                .unwrap();
            let mut response = Vec::new();
            // A TLS peer may close without close_notify; the status is in by then.
            let _ = stream.read_to_end(&mut response).await;
            String::from_utf8_lossy(&response).into_owned()
        }

        let to = SocketAddr::new(from.parse().unwrap(), server.addr.port());
        let request = async {
            let stream = tokio::net::TcpStream::connect(to).await.unwrap();
            match via {
                Transport::Plain => exchange(stream).await,
                #[cfg(feature = "tls")]
                Transport::Tls(connector) => {
                    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                    exchange(connector.connect(name, stream).await.unwrap()).await
                }
            }
        };
        let response = tokio::time::timeout(std::time::Duration::from_secs(10), request)
            .await
            .expect("answered");
        let status = response.split(' ').nth(1).unwrap_or_default();
        status.parse().expect("an HTTP status")
    }

    /// Every operator and effect decides on the address of the loopback caller,
    /// and each denial records that address. `caller` is both the address the
    /// request is sent from and the text expected in the audit record.
    #[cfg(feature = "tls")]
    async fn assert_ip_rules(server: &Listening, caller: &str, via: &Transport) {
        use AEffect::{Allow, Deny};
        use ConditionOp::{IpAddress, NotIpAddress};

        let (inside, outside) = if caller == "::1" {
            ("::1/128", "fd00::/8")
        } else {
            ("127.0.0.0/8", "10.0.0.0/8")
        };
        let mut denials = 0;
        for (effect, operator, cidr, expected) in [
            (Allow, IpAddress, inside, 200),
            (Allow, IpAddress, outside, 403),
            (Allow, NotIpAddress, inside, 403),
            (Allow, NotIpAddress, outside, 200),
            (Deny, IpAddress, inside, 403),
            (Deny, IpAddress, outside, 200),
            (Deny, NotIpAddress, inside, 200),
            (Deny, NotIpAddress, outside, 403),
            // The address the headers claim is not the caller's.
            (Allow, IpAddress, "203.0.113.9/32", 403),
            (Deny, IpAddress, "203.0.113.9/32", 200),
        ] {
            let mut statements = vec![on_source_ip(effect, operator, cidr)];
            if effect == Deny {
                statements.push(Statement {
                    condition: Vec::new(),
                    ..on_source_ip(Allow, operator, cidr)
                });
            }
            *server.policy.write().unwrap() = Arc::new(AccessPolicy {
                version: None,
                statements,
            });
            let status = get_status(server, caller, via).await;
            assert_eq!(status, expected, "{effect:?} {operator:?} {cidr}");
            denials += usize::from(expected == 403);
        }

        let records = std::fs::read_to_string(server.audit.path()).unwrap();
        assert_eq!(records.lines().count(), denials);
        for record in records.lines() {
            let record: serde_json::Value = serde_json::from_str(record).unwrap();
            assert!(record["client_ip"] == caller, "audit record: client_ip");
        }
    }

    async fn listen_plain(bind: &str) -> Listening {
        listen(
            bind,
            #[cfg(feature = "tls")]
            None,
        )
        .await
    }

    #[tokio::test]
    async fn plain_http_applies_ip_rules_to_ipv4_callers() {
        let server = listen_plain("127.0.0.1:0").await;
        assert_eq!(
            get_status(&server, "127.0.0.1", &Transport::Plain).await,
            403
        );
    }

    #[tokio::test]
    async fn plain_http_applies_ip_rules_to_ipv6_callers() {
        let server = listen_plain("[::1]:0").await;
        assert_eq!(get_status(&server, "::1", &Transport::Plain).await, 403);
    }

    /// The bind address of the binary: an IPv4 caller arrives IPv4-mapped.
    #[tokio::test]
    async fn plain_http_dual_stack_listener_sees_ipv4_callers_as_ipv4() {
        let server = listen_plain("[::]:0").await;
        assert_eq!(
            get_status(&server, "127.0.0.1", &Transport::Plain).await,
            403
        );
    }

    /// The peer address brings no trust: over plain HTTP the forwarded user is
    /// still only an unverified one.
    #[tokio::test]
    async fn plain_http_peer_address_does_not_make_headers_trusted() {
        let server = listen_plain("127.0.0.1:0").await;
        let mut statement = on_source_ip(AEffect::Allow, ConditionOp::IpAddress, "127.0.0.0/8");
        statement.condition.push(ConditionEntry {
            operator: ConditionOp::StringEquals,
            key: "identity:User".into(),
            values: vec!["alice".into()],
        });
        *server.policy.write().unwrap() = Arc::new(AccessPolicy {
            version: None,
            statements: vec![statement],
        });
        assert_eq!(
            get_status(&server, "127.0.0.1", &Transport::Plain).await,
            403
        );
        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(server.audit.path()).unwrap()).unwrap();
        assert!(record["identity_source"] == "none", "audit record: source");
        assert!(record["unverified_user"] == "alice", "audit record: user");
        assert!(
            record["client_ip"] == "127.0.0.1",
            "audit record: client_ip"
        );
    }

    /// The TLS listener with and without client certificates, dual-stack.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_dual_stack_listener_applies_ip_rules() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let chain = crate::test_pki::gen_chain_with(&["localhost"], false);
        let paths = chain.write_to_tempdir();
        for client_ca_path in [Some(paths.ca.clone())] {
            let config = build_mgmt_server_config(&crate::config::MgmtTlsConfig {
                cert_path: paths.server_cert.clone(),
                key_path: paths.server_key.clone(),
                client_ca_path,
            })
            .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(chain.ca_der.clone()).unwrap();
            let client = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![chain.client_cert_der.clone()],
                    chain.client_key_der.clone_key(),
                )
                .unwrap();
            let via = Transport::Tls(Arc::new(client).into());
            for caller in ["127.0.0.1", "::1"] {
                let server = listen("[::]:0", Some((config.clone(), MgmtLimits::default()))).await;
                assert_ip_rules(&server, caller, &via).await;
            }
        }
    }

    /// Connect, and send a request. The kind of handshake, or `None` if the
    /// server refuses the connection. Connections through one `connector`
    /// share its session cache.
    #[cfg(feature = "tls")]
    async fn served(
        connector: &tokio_rustls::TlsConnector,
        server: &Listening,
    ) -> Option<rustls::HandshakeKind> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let exchange = async {
            let stream = tokio::net::TcpStream::connect(server.addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            // TLS 1.3: the client may finish before the server refuses it.
            let mut tls = connector.connect(name, stream).await.ok()?;
            tls.write_all(b"GET /api/v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .ok()?;
            tls.flush().await.ok()?;
            let mut answer = [0u8; 8];
            tls.read_exact(&mut answer).await.ok()?;
            assert_eq!(&answer, b"HTTP/1.1");
            tls.get_ref().1.handshake_kind()
        };
        tokio::time::timeout(crate::test_pki::PROMPT, exchange)
            .await
            .expect("answered or refused")
    }

    /// Every connection is a full handshake, with TLS 1.2 session IDs and
    /// TLS 1.3 tickets alike, and a client certificate that has expired since
    /// the first one is refused.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_reconnect_verifies_the_client_certificate_again() {
        use crate::test_pki::{ChainSpec, TestClock, assert_no_resumption, gen_chain_from};
        use rustls::version::{TLS12, TLS13};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let chain = gen_chain_from(&ChainSpec {
            client_expires: Some(2100),
            ..ChainSpec::default()
        });
        let paths = chain.write_to_tempdir();
        let full = Some(rustls::HandshakeKind::Full);
        for version in [&TLS12, &TLS13] {
            let client = || -> tokio_rustls::TlsConnector {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(chain.ca_der.clone()).unwrap();
                let config = rustls::ClientConfig::builder_with_protocol_versions(&[version])
                    .with_root_certificates(roots)
                    .with_client_auth_cert(
                        vec![chain.client_cert_der.clone()],
                        chain.client_key_der.clone_key(),
                    );
                Arc::new(config.unwrap()).into()
            };
            for client_ca_path in [None, Some(paths.ca.clone())] {
                let mtls = client_ca_path.is_some();
                let mut config = build_mgmt_server_config(&crate::config::MgmtTlsConfig {
                    cert_path: paths.server_cert.clone(),
                    key_path: paths.server_key.clone(),
                    client_ca_path,
                })
                .unwrap();
                assert_no_resumption(&config);
                let clock = Arc::new(TestClock::default());
                config.time_provider = clock.clone();
                let server = listen("127.0.0.1:0", Some((config, MgmtLimits::default()))).await;

                let known = client();
                for connection in 1..=3 {
                    let kind = served(&known, &server).await;
                    assert_eq!(kind, full, "{version:?} mTLS {mtls} {connection}");
                }

                clock.advance_years(100);
                let expected = if mtls { None } else { full };
                for (name, client) in [("new", client()), ("known", known)] {
                    let kind = served(&client, &server).await;
                    assert_eq!(kind, expected, "{version:?} mTLS {mtls} {name} client");
                }
            }
        }
    }

    /// A TLS listener with `limits` and a client that trusts it.
    #[cfg(feature = "tls")]
    async fn listen_limited(limits: MgmtLimits) -> (Listening, tokio_rustls::TlsConnector) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let chain = crate::test_pki::gen_chain_with(&["localhost"], false);
        let paths = chain.write_to_tempdir();
        let config = build_mgmt_server_config(&crate::config::MgmtTlsConfig {
            cert_path: paths.server_cert.clone(),
            key_path: paths.server_key.clone(),
            client_ca_path: None,
        })
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(chain.ca_der.clone()).unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = listen("127.0.0.1:0", Some((config, limits))).await;
        (server, Arc::new(client).into())
    }

    /// Whether the server closes `stream` well within the test's patience.
    #[cfg(feature = "tls")]
    async fn is_closed(mut stream: impl tokio::io::AsyncRead + Unpin) -> bool {
        use tokio::io::AsyncReadExt;
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
            .await
            .is_ok()
    }

    #[cfg(feature = "tls")]
    const SHORT: Duration = Duration::from_millis(200);
    #[cfg(feature = "tls")]
    const LONG: Duration = Duration::from_secs(60);

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_listener_closes_a_stalled_handshake() {
        let (server, _) = listen_limited(MgmtLimits {
            handshake_timeout: SHORT,
            header_timeout: LONG,
            max_connections: 8,
        })
        .await;
        let silent = tokio::net::TcpStream::connect(server.addr).await.unwrap();
        assert!(is_closed(silent).await);
    }

    /// Nothing, part of the HTTP/2 preface, and part of a request.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_listener_closes_a_connection_without_a_whole_request() {
        use tokio::io::AsyncWriteExt;
        let (server, connector) = listen_limited(MgmtLimits {
            handshake_timeout: LONG,
            header_timeout: SHORT,
            max_connections: 8,
        })
        .await;
        for sent in ["", "PRI * HT", "GET /api/v1/status HTTP/1.1\r\nHost: x\r\n"] {
            let stream = tokio::net::TcpStream::connect(server.addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut stream = connector.connect(name, stream).await.unwrap();
            stream.write_all(sent.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            assert!(is_closed(stream).await, "{sent:?}");
        }
    }

    /// A connection over the limit is closed at once, and the slot of one that
    /// ends is free again.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_listener_bounds_its_connections() {
        let (server, connector) = listen_limited(MgmtLimits {
            handshake_timeout: LONG,
            header_timeout: LONG,
            max_connections: 1,
        })
        .await;
        let held = tokio::net::TcpStream::connect(server.addr).await.unwrap();
        let refused = tokio::net::TcpStream::connect(server.addr).await.unwrap();
        assert!(is_closed(refused).await);

        drop(held);
        let served = async {
            loop {
                let stream = tokio::net::TcpStream::connect(server.addr).await.unwrap();
                let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                if connector.connect(name, stream).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("the slot is given back");
    }

    /// A router served without a peer address: every IP rule counts against the
    /// caller.
    #[tokio::test]
    async fn missing_peer_address_fails_closed() {
        use tower::ServiceExt;

        for (effect, operator) in [
            (AEffect::Allow, ConditionOp::NotIpAddress),
            (AEffect::Allow, ConditionOp::IpAddress),
            (AEffect::Deny, ConditionOp::NotIpAddress),
            (AEffect::Deny, ConditionOp::IpAddress),
        ] {
            let mut statements = vec![on_source_ip(effect, operator, "10.0.0.0/8")];
            if effect == AEffect::Deny {
                statements.push(Statement {
                    condition: Vec::new(),
                    ..on_source_ip(AEffect::Allow, operator, "10.0.0.0/8")
                });
            }
            let policy = AccessPolicy {
                version: None,
                statements,
            };
            let state = mgmt_state_with_accounting(None);
            let app = create_mgmt_server(
                state.config,
                state.session_manager,
                state.policy,
                None,
                MgmtSecurity {
                    access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                    ..Default::default()
                },
                None,
                state.coa_registry,
            );
            let request = Request::builder()
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap();
            let status = app.oneshot(request).await.unwrap().status();
            assert_eq!(status, StatusCode::FORBIDDEN, "{effect:?} {operator:?}");
        }
    }
}
