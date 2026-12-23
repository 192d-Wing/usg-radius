//! Management API.
//!
//! Exposes the running configuration (clients, users — secrets redacted), server
//! status, active sessions, and the live authorization policy (editable via PUT)
//! as JSON for the operator UI. Behind the `observability` feature (pulls in axum).
//!
//! Access control is **opt-in** (see [`MgmtSecurity`] and [`crate::access`]): with
//! `mgmt.tls` configured the listener serves TLS, and with its `client_ca_path` it
//! requires and verifies client certificates (mTLS); with `mgmt.access_policy_file` configured an IAM-style ABAC policy authorizes
//! every request (default deny). With neither configured the API is open and a
//! prominent warning is logged at startup.

#[cfg(feature = "observability")]
use crate::access::{AccessContext, AccessPolicy, SOURCE_IP};
#[cfg(feature = "observability")]
use crate::accounting::AccountingHandler;
#[cfg(feature = "observability")]
use crate::audit::{AuditEntry, AuditEventType, AuditLogger, IdentitySource};
#[cfg(feature = "observability")]
use crate::config::Config;
#[cfg(feature = "observability")]
use crate::log_escape::{LogEscaped, TRUNCATION_MARKER};
#[cfg(feature = "observability")]
use crate::policy::{Decision, Dictionary, PolicyConfig, RequestContext, dictionary};
#[cfg(feature = "observability")]
use crate::state::SharedSessionManager;
#[cfg(all(feature = "observability", any(feature = "tls", test)))]
use axum::body::Body;
#[cfg(feature = "observability")]
use axum::{
    Json, Router,
    extract::{ConnectInfo, Request, State},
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
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "observability")]
use std::sync::{Arc, RwLock};
#[cfg(feature = "observability")]
use std::time::Instant;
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
/// With `identity_available` false (see [`crate::config::MgmtConfig::identity_available`])
/// a policy that would grant more without an identity is refused too
/// ([`AccessPolicy::validate_without_identity`]).
#[cfg(feature = "observability")]
pub fn reload_access_policy(
    cell: &SharedAccessPolicy,
    path: &str,
    identity_available: bool,
) -> Result<(), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let parsed = AccessPolicy::from_json(&raw, identity_available)
        .map_err(|e| format!("refused {path}: {e}"))?;
    *cell
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(parsed);
    Ok(())
}

/// Identity parsed from a verified mTLS client certificate.
#[cfg(feature = "observability")]
#[derive(Clone, Debug, Default)]
pub struct CertIdentity {
    pub common_name: Option<String>,
    pub org_unit: Option<String>,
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

#[cfg(feature = "observability")]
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
    let p = st.policy.read().expect("policy lock poisoned").clone();
    Json(p)
}

/// Replace the authorization policy: validate referential integrity, persist to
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

    *st.policy.write().expect("policy lock poisoned") = new_policy.clone();
    tracing::info!("authorization policy updated");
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

/// Evaluate a candidate policy against a request without saving it ("what-if").
#[cfg(feature = "observability")]
async fn policy_dry_run(Json(body): Json<DryRunRequest>) -> Json<Decision> {
    Json(body.policy.evaluate(&body.request))
}

/// Map an HTTP method + path to the granular IAM `(action, resource)` it requires.
/// Unknown routes return `None`, which the middleware treats as deny.
#[cfg(feature = "observability")]
fn route_action(method: &Method, path: &str) -> Option<(&'static str, &'static str)> {
    use Method as M;
    match (method, path) {
        (&M::GET, "/api/v1/status") => Some(("radius:GetStatus", "arn:usgradius:mgmt:::status")),
        (&M::GET, "/api/v1/clients") => {
            Some(("radius:ListClients", "arn:usgradius:mgmt:::clients"))
        }
        (&M::GET, "/api/v1/users") => Some(("radius:ListUsers", "arn:usgradius:mgmt:::users")),
        (&M::GET, "/api/v1/sessions") => {
            Some(("radius:ListSessions", "arn:usgradius:mgmt:::sessions"))
        }
        (&M::GET, "/api/v1/dictionary") => {
            Some(("radius:GetDictionary", "arn:usgradius:mgmt:::dictionary"))
        }
        (&M::GET, "/api/v1/policy") => Some(("radius:GetPolicy", "arn:usgradius:mgmt:::policy")),
        (&M::PUT, "/api/v1/policy") => Some(("radius:PutPolicy", "arn:usgradius:mgmt:::policy")),
        (&M::POST, "/api/v1/policy/dry-run") => {
            Some(("radius:SimulatePolicy", "arn:usgradius:mgmt:::policy"))
        }
        (&M::POST, "/api/v1/coa") => Some(("radius:SendCoA", "arn:usgradius:mgmt:::coa")),
        _ => None,
    }
}

/// Read a single header value as an owned String.
#[cfg(feature = "observability")]
fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Upper bound, in bytes, on one identity value in the audit record,
/// truncation marker included.
#[cfg(feature = "observability")]
const AUDIT_IDENTITY_MAX_BYTES: usize = 512;

/// `value`, cut at a char boundary to [`AUDIT_IDENTITY_MAX_BYTES`].
#[cfg(feature = "observability")]
fn bounded_identity(value: &str) -> String {
    if value.len() <= AUDIT_IDENTITY_MAX_BYTES {
        return value.to_string();
    }
    let end = value.floor_char_boundary(AUDIT_IDENTITY_MAX_BYTES - TRUNCATION_MARKER.len());
    format!("{}{TRUNCATION_MARKER}", &value[..end])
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
            forwarded_trusted: cert.is_some() || trust_forwarded_identity,
        }
    }

    /// A forwarded identity header, if it is trusted.
    fn forwarded(&self, name: &str) -> Option<String> {
        self.forwarded_trusted
            .then(|| header_str(self.headers, name))
            .flatten()
    }

    /// The identity to record for this caller.
    fn attribution(&self) -> Attribution {
        let named = |v: &String| !v.trim().is_empty();
        let trusted = self.forwarded(FORWARDED_USER).filter(named);
        let mut attribution = Attribution {
            principal: "unknown".to_string(),
            source: IdentitySource::None,
            forwarded_user: None,
            unverified_user: None,
        };
        if let Some(cert) = self.cert {
            (attribution.principal, attribution.source) =
                match cert.common_name.as_ref().filter(|v| named(v)) {
                    Some(cn) => (cn.clone(), IdentitySource::ClientCertificateCn),
                    None => (
                        cert.fingerprint_sha256.clone(),
                        IdentitySource::ClientCertificateFingerprint,
                    ),
                };
            attribution.forwarded_user = trusted;
        } else if let Some(user) = trusted {
            attribution.principal = user;
            attribution.source = IdentitySource::ForwardedHeader;
        } else if !self.forwarded_trusted {
            attribution.unverified_user = header_str(self.headers, FORWARDED_USER).filter(named);
        }
        attribution
    }
}

/// Who a denied request is attributed to. `source` is set by the server alone,
/// so it says what `principal` is worth whatever its text looks like.
#[cfg(feature = "observability")]
struct Attribution {
    principal: String,
    source: IdentitySource,
    /// User forwarded over a verified client certificate.
    forwarded_user: Option<String>,
    /// User claimed in a header that policy evaluation ignored.
    unverified_user: Option<String>,
}

/// `user` as an escaped, quoted log value; `None` writes no field at all.
#[cfg(feature = "observability")]
fn quoted_user(user: &Option<String>) -> Option<tracing::field::DebugValue<LogEscaped<'_>>> {
    user.as_deref()
        .map(|u| tracing::field::debug(LogEscaped(u)))
}

#[cfg(feature = "observability")]
const FORWARDED_USER: &str = "x-auth-request-user";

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
        ctx.set("tls:ClientCN", c.common_name.clone())
            .set("tls:ClientOU", c.org_unit.clone())
            .set("tls:Fingerprint", Some(c.fingerprint_sha256.clone()))
            .set_multi("tls:ClientSAN", c.sans.iter().cloned());
    }
    if let Some(c) = conn {
        ctx.set(SOURCE_IP, Some(c.peer_ip.to_string()));
    }

    ctx.set("identity:User", caller.forwarded(FORWARDED_USER))
        .set("identity:Email", caller.forwarded("x-auth-request-email"));
    if let Some(groups) = caller.forwarded("x-auth-request-groups") {
        ctx.set_multi(
            "identity:Group",
            groups
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
    }
    ctx
}

/// Authorization middleware (only mounted when an access policy is configured).
/// Maps the route to its IAM action/resource, builds the ABAC context from the
/// connection + headers, evaluates the policy (default deny), and returns 403 on
/// denial while auditing it.
#[cfg(feature = "observability")]
async fn authorize(State(st): State<MgmtState>, req: Request, next: Next) -> Response {
    // Clone the current policy Arc out of the swappable cell, then drop the lock —
    // so a concurrent SIGHUP reload never blocks (or is blocked by) evaluation.
    let policy = match &st.security.access_policy {
        Some(cell) => Arc::clone(
            &cell
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ),
        // Defensive: middleware shouldn't be mounted without a policy.
        None => return next.run(req).await,
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let Some((action, resource)) = route_action(&method, &path) else {
        return (StatusCode::FORBIDDEN, "unknown management route").into_response();
    };

    let conn = req.extensions().get::<ConnContext>().cloned();
    let ctx = build_access_context(
        action,
        resource,
        &method,
        conn.as_ref(),
        req.headers(),
        st.security.trust_forwarded_identity,
    );
    let decision = policy.evaluate(action, resource, &ctx);

    if decision.allowed {
        tracing::debug!(action, resource, reason = ?LogEscaped(&decision.reason), "mgmt access allowed");
        return next.run(req).await;
    }

    // Deny: audit + 403.
    let who = Caller::new(
        conn.as_ref(),
        req.headers(),
        st.security.trust_forwarded_identity,
    )
    .attribution();
    tracing::warn!(
        action,
        resource,
        principal = ?LogEscaped(&who.principal),
        identity_source = who.source.as_str(),
        forwarded_user = quoted_user(&who.forwarded_user),
        unverified_user = quoted_user(&who.unverified_user),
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

/// Build the management API router. When `security.access_policy` is set, an
/// IAM-style authorization middleware is mounted ahead of the handlers.
///
/// Only [`start_mgmt_server`] tells the router who the TCP peer is. Served any
/// other way, no request has a `request:SourceIp`: an `Allow` with a condition on
/// it then never applies and a `Deny` with one always does.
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
    let enforce = security.access_policy.is_some();
    let state = MgmtState::new(
        config,
        session_manager,
        policy_cfg,
        policy_file,
        security,
        accounting,
        coa_registry,
    );
    let mut app = Router::new()
        .route("/api/v1/status", get(status))
        .route("/api/v1/clients", get(clients))
        .route("/api/v1/users", get(users))
        .route("/api/v1/sessions", get(sessions))
        .route("/api/v1/policy", get(policy).put(policy_put))
        .route("/api/v1/dictionary", get(dictionary_handler))
        .route("/api/v1/policy/dry-run", post(policy_dry_run))
        .route("/api/v1/coa", post(coa));
    if enforce {
        app = app.layer(middleware::from_fn_with_state(state.clone(), authorize));
    }
    app.layer(TraceLayer::new_for_http()).with_state(state)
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

/// `POST /api/v1/coa` body: which NAS, which session, and what to do.
#[cfg(feature = "observability")]
#[derive(Deserialize)]
struct CoaBody {
    /// NAS identity — its RadSec client-cert Common Name.
    nas: String,
    action: CoaAction,
    /// Session-identifying attributes (RFC 5176 §2.3); at least one should be set.
    #[serde(default)]
    acct_session_id: Option<String>,
    #[serde(default)]
    calling_station_id: Option<String>,
    #[serde(default)]
    nas_port_id: Option<String>,
    /// For `action = "coa"`: authorization changes to apply, named like policy
    /// reply attributes (e.g. `Filter-Id`, `Tunnel-Private-Group-ID`).
    #[serde(default)]
    changes: Vec<crate::policy::ReplyAttribute>,
}

/// `POST /api/v1/coa` result.
#[cfg(feature = "observability")]
#[derive(Serialize)]
struct CoaResult {
    /// `"ack"` or `"nak"`.
    result: &'static str,
    /// The RADIUS response code (41/44 = ACK, 42/45 = NAK).
    code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_cause: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_cause_name: Option<String>,
}

/// Originate an RFC 5176 CoA/Disconnect to a connected NAS over its RadSec link
/// and report the NAS's ACK/NAK. 404 if the NAS isn't connected, 504 on timeout.
#[cfg(feature = "observability")]
async fn coa(State(st): State<MgmtState>, Json(body): Json<CoaBody>) -> Response {
    use radius_proto::{AttributeType, Code, ErrorCause};

    let session = crate::coa::SessionKey {
        acct_session_id: body.acct_session_id,
        calling_station_id: body.calling_station_id,
        nas_port_id: body.nas_port_id,
    };
    let request = match body.action {
        CoaAction::Disconnect => crate::coa::disconnect_request(&session),
        CoaAction::Coa => {
            // Encode every requested change; reject the whole request if any name
            // is unsupported rather than silently applying a partial change.
            let mut changes = Vec::with_capacity(body.changes.len());
            let mut unknown = Vec::new();
            for c in &body.changes {
                match crate::policy_enforce::reply_attribute(c) {
                    Some(attr) => changes.push(attr),
                    None => unknown.push(c.name.clone()),
                }
            }
            if !unknown.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    format!(
                        "unsupported or invalid CoA change attribute(s): {}\n",
                        unknown.join(", ")
                    ),
                )
                    .into_response();
            }
            crate::coa::coa_request(&session, changes)
        }
    };

    match st
        .coa_registry
        .send(&body.nas, request, std::time::Duration::from_secs(5))
        .await
    {
        Ok(reply) => {
            let is_ack = matches!(reply.code, Code::CoaAck | Code::DisconnectAck);
            let error_cause = reply
                .find_attribute(AttributeType::ErrorCause as u8)
                .and_then(|a| a.value.get(..4))
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
            let dto = CoaResult {
                result: if is_ack { "ack" } else { "nak" },
                code: reply.code.as_u8(),
                error_cause,
                error_cause_name: error_cause
                    .and_then(ErrorCause::from_u32)
                    .map(|c| format!("{c:?}")),
            };
            let status = if is_ack {
                StatusCode::OK
            } else {
                StatusCode::CONFLICT
            };
            (status, Json(dto)).into_response()
        }
        Err(crate::coa::CoaError::NasNotConnected(n)) => (
            StatusCode::NOT_FOUND,
            format!("NAS '{n}' is not connected\n"),
        )
            .into_response(),
        Err(crate::coa::CoaError::Timeout) => {
            (StatusCode::GATEWAY_TIMEOUT, "NAS did not answer in time\n").into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, format!("{e}\n")).into_response(),
    }
}

/// The startup warning for an access policy on a listener that does not verify
/// client certificates (`mtls` false), if one is due.
#[cfg(feature = "observability")]
fn forwarded_identity_warning(security: &MgmtSecurity, mtls: bool) -> Option<&'static str> {
    let policy = security.access_policy.as_ref()?;
    if mtls {
        return None;
    }
    if security.trust_forwarded_identity {
        return Some(
            "mgmt.trust_forwarded_identity is true and the management listener does not verify \
             client certificates (mgmt.tls.client_ca_path): any caller that reaches it can set \
             the X-Auth-Request-* headers and be any user or group to the access policy, unless \
             something in front authenticates every caller",
        );
    }
    policy
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .uses_forwarded_identity()
        .then_some(
            "the management access policy has identity:* conditions, but the X-Auth-Request-* \
             headers are ignored: the listener does not verify client certificates and \
             mgmt.trust_forwarded_identity is false (the default). Allow statements that \
             require a user or group never apply, and Deny statements with a negative \
             identity:* condition (StringNotEquals, StringNotLike) apply to every caller. Set \
             mgmt.tls.client_ca_path (needs a build with the `tls` feature), or set \
             mgmt.trust_forwarded_identity to true if something in front of the listener \
             authenticates every caller",
        )
}

/// Start the management API server on `addr`.
///
/// Serving mode is chosen from `config.mgmt.tls`:
/// * with TLS configured the listener serves HTTPS (a build without the `tls`
///   feature returns an error before it binds) and, when `client_ca_path` is
///   set, requires + verifies client certificates (mTLS) and exposes the
///   verified identity to the authorization middleware;
/// * otherwise it serves plain HTTP. When no access policy is configured the API
///   is **unauthenticated** and a prominent warning is logged.
#[cfg(feature = "observability")]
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
    // `Config::validate` refuses this too; an embedder may not have called it.
    #[cfg(not(feature = "tls"))]
    if config.mgmt.as_ref().is_some_and(|m| m.tls.is_some()) {
        return Err(crate::config::MGMT_TLS_NEEDS_FEATURE.into());
    }

    let mtls = config
        .mgmt
        .as_ref()
        .and_then(|m| m.tls.as_ref())
        .is_some_and(|t| t.client_ca_path.is_some());
    // The binary refuses this before it gets here; an embedder may not have.
    if let Some(policy) = &security.access_policy
        && !mtls
        && !security.trust_forwarded_identity
    {
        policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .validate_without_identity()
            .map_err(|e| {
                let e = crate::strict_json::policy_message(&e);
                format!("management access policy refused: {e}")
            })?;
    }

    if security.access_policy.is_none() {
        tracing::warn!(
            "management API is UNAUTHENTICATED (no mgmt.access_policy_file): anyone who can \
             reach {addr} can read state, REWRITE the live authorization policy, and \
             DISCONNECT or CoA active sessions. Configure mgmt.tls + mgmt.access_policy_file \
             to enforce IAM-style access control."
        );
    }

    #[cfg(feature = "tls")]
    let tls = config.mgmt.as_ref().and_then(|m| m.tls.clone());
    #[cfg(not(feature = "tls"))]
    let tls: Option<crate::config::MgmtTlsConfig> = None;

    if let Some(warning) = forwarded_identity_warning(&security, mtls) {
        tracing::warn!("{warning}");
    }

    let app = create_mgmt_server(
        config,
        session_manager,
        policy_cfg,
        policy_file,
        security,
        accounting,
        coa_registry,
    );

    match tls {
        #[cfg(feature = "tls")]
        Some(tls) => {
            tracing::info!(
                "Starting management API on https://{} (mTLS: {})",
                addr,
                tls.client_ca_path.is_some()
            );
            let server_config = build_mgmt_server_config(&tls)?;
            let listener = tokio::net::TcpListener::bind(addr).await?;
            serve_mtls(listener, app, server_config).await
        }
        _ => {
            tracing::info!("Starting management API on http://{}", addr);
            let listener = tokio::net::TcpListener::bind(addr).await?;
            serve_plain(listener, app).await?;
            Ok(())
        }
    }
}

/// Serve the router over plain HTTP. Each request gets a [`ConnContext`] with the
/// address of its TCP peer and no certificate, so identity headers stay
/// untrusted. The address is never read from a header (`X-Forwarded-For`), which
/// any caller can set: behind a proxy it is the proxy's.
#[cfg(feature = "observability")]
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

/// Serve the router over TLS, accepting connections in a loop and exposing each
/// verified client certificate to the request via a [`ConnContext`] extension.
/// Uses a manual `tokio-rustls` + `hyper-util` accept loop because `axum::serve`
/// does not surface the peer certificate to handlers.
#[cfg(all(feature = "observability", feature = "tls"))]
async fn serve_mtls(
    listener: tokio::net::TcpListener,
    app: Router,
    server_config: rustls::ServerConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use tokio_rustls::TlsAcceptor;
    use tower::Service;

    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("mgmt accept error: {}", LogEscaped(&e.to_string()));
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    log_handshake_failure(peer, &e);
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
            if let Err(e) = Builder::new(TokioExecutor::new())
                .serve_connection(io, hyper_service)
                .await
            {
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
    Ok(config.with_single_cert(certs, key.clone_key())?)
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
    let first = |it: Option<&x509_parser::x509::AttributeTypeAndValue>| {
        it.and_then(|a| a.as_str().ok()).map(str::to_string)
    };
    let common_name = first(subject.iter_common_name().next());
    let org_unit = first(subject.iter_organizational_unit().next());

    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            match gn {
                GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => {
                    sans.push(s.to_string())
                }
                GeneralName::IPAddress(b) => sans.push(fmt_ip_bytes(b)),
                _ => {}
            }
        }
    }
    Some(CertIdentity {
        common_name,
        org_unit,
        sans,
        fingerprint_sha256,
    })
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
fn fmt_ip_bytes(b: &[u8]) -> String {
    match b.len() {
        4 => std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => String::new(),
    }
}

#[cfg(all(test, feature = "observability"))]
mod tests {
    use super::*;
    use crate::access::{ConditionEntry, ConditionOp, Effect as AEffect, Statement};

    fn headers(user: &str, groups: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-auth-request-user", user.parse().unwrap());
        h.insert("x-auth-request-groups", groups.parse().unwrap());
        h
    }

    fn conn_with_cert(cn: &str, ip: &str) -> ConnContext {
        let cert = CertIdentity {
            common_name: Some(cn.into()),
            org_unit: None,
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
            false,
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

        // Same request but trust_forwarded_identity = true → headers honored.
        let ctx_trusted = build_access_context(
            "radius:GetStatus",
            "arn:usgradius:mgmt:::status",
            &Method::GET,
            None,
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
    fn forwarded_identity_warning_covers_policy_without_mtls() {
        let security = |key: Option<&str>, trust_forwarded_identity| MgmtSecurity {
            access_policy: key.map(|key| {
                Arc::new(RwLock::new(Arc::new(AccessPolicy {
                    version: None,
                    statements: vec![Statement {
                        sid: None,
                        effect: AEffect::Allow,
                        action: vec!["*".into()],
                        resource: vec!["*".into()],
                        condition: vec![ConditionEntry {
                            operator: ConditionOp::StringEquals,
                            key: key.into(),
                            values: vec!["x".into()],
                        }],
                    }],
                })))
            }),
            trust_forwarded_identity,
            audit: None,
        };
        let warning = |key, trust, mtls| forwarded_identity_warning(&security(key, trust), mtls);

        for key in ["identity:User", "identity:Email", "identity:Group"] {
            assert!(
                warning(Some(key), true, false)
                    .unwrap()
                    .contains("any user or group")
            );
            assert!(
                warning(Some(key), false, false)
                    .unwrap()
                    .contains("are ignored")
            );
            assert_eq!(warning(Some(key), true, true), None);
            assert_eq!(warning(Some(key), false, true), None);
        }
        // Without an identity condition only the trusting setting is worth a warning.
        assert!(warning(Some("tls:ClientCN"), true, false).is_some());
        assert_eq!(warning(Some("tls:ClientCN"), false, false), None);
        // No policy: the UNAUTHENTICATED warning covers it.
        assert_eq!(warning(None, true, false), None);
        assert!(!MgmtSecurity::default().trust_forwarded_identity);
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
        reload_access_policy(&cell, &path, false).expect("valid reload");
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
        assert!(reload_access_policy(&cell, &bad_path, true).is_err());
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
        let err = reload_access_policy(&cell, &bad_path, true).unwrap_err();
        assert!(err.contains("never matches"), "{err}");

        // A policy that needs an identity to stay closed is refused when no
        // request can carry one, and the previous policy is kept.
        let mut open = tempfile::NamedTempFile::new().unwrap();
        write!(
            open,
            r#"{{"statements":[{{"effect":"Allow","action":["radius:PutPolicy"],"resource":["*"],"condition":[{{"operator":"StringNotEquals","key":"identity:Group","values":["contractors"]}}]}}]}}"#
        )
        .unwrap();
        let open_path = open.path().to_str().unwrap().to_string();
        let can_put = || {
            cell.read()
                .unwrap()
                .evaluate("radius:PutPolicy", "x", &ctx)
                .allowed
        };
        let err = reload_access_policy(&cell, &open_path, false).unwrap_err();
        assert!(err.contains("identity:*"), "{err}");
        assert!(!can_put(), "a refused reload must keep the previous policy");
        reload_access_policy(&cell, &open_path, true).expect("identity available");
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
        let err = reload_access_policy(&cell, file.path().to_str().unwrap(), true).unwrap_err();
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
        let app = create_mgmt_server(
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

    /// An embedder that skipped the check gets an error, not a listener.
    #[tokio::test]
    async fn policy_that_opens_up_without_identity_is_never_served() {
        let policy: AccessPolicy = serde_json::from_str(
            r#"{"statements":[{"effect":"Deny","action":["*"],"resource":["*"],"condition":[{"operator":"StringEquals","key":"identity:User","values":["mallory"]}]}]}"#,
        )
        .unwrap();
        let state = mgmt_state_with_accounting(None);
        let start = start_mgmt_server(
            Arc::new(Config::example()),
            state.session_manager,
            state.policy,
            None,
            MgmtSecurity {
                access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                ..Default::default()
            },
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
        assert!(err.contains("block nothing"), "{err}");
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
            Arc::new(Config::example()),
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
        assert_attributed(&out, "alice", "forwarded_header", None, None);
        assert!(out.1["client_ip"] == "192.0.2.7", "audit record: client_ip");
    }

    /// The certificate stays the principal; the user it forwarded is kept.
    #[tokio::test]
    async fn denied_certificate_with_forwarded_user_records_both() {
        for trust in [false, true] {
            let conn = conn_with_cert("usg-radius-bff", "192.0.2.7");
            let out = denied(AccessPolicy::default(), Some(conn), Some("alice"), trust).await;
            let source = "client_certificate_cn";
            assert_attributed(&out, "usg-radius-bff", source, Some("alice"), None);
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
        for common_name in [None, Some(String::new()), Some(" ".to_string())] {
            let conn = ConnContext {
                cert: Some(Arc::new(CertIdentity {
                    common_name,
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
            assert_attributed(&out, claim, "forwarded_header", None, None);
        }
    }

    /// Every place a header value can land in the audit record is bounded.
    #[tokio::test]
    async fn denied_audit_identity_values_are_bounded() {
        let long = "a".repeat(5_000);
        let bff = || Some(conn_with_cert("usg-radius-bff", "192.0.2.7"));
        for (conn, trust, key) in [
            (None, false, "unverified_user"),
            (None, true, "username"),
            (bff(), false, "forwarded_user"),
        ] {
            let (_, record) = denied(AccessPolicy::default(), conn, Some(&long), trust).await;
            let value = record[key].as_str().unwrap_or_default();
            assert_eq!(value.len(), AUDIT_IDENTITY_MAX_BYTES, "{key}");
            assert!(value.ends_with(TRUNCATION_MARKER), "{key}");
        }
    }

    /// Of several user headers the record names the first, the one policy
    /// evaluation reads. A non-ASCII name is seen by neither.
    #[test]
    fn attribution_reads_the_header_value_that_policy_reads() {
        let mut twice = headers("alice", "staff");
        twice.append(FORWARDED_USER, "bob".parse().unwrap());
        let who = Caller::new(None, &twice, false).attribution();
        assert!(who.unverified_user.as_deref() == Some("alice"), "first");
        assert!(Caller::new(None, &twice, true).attribution().principal == "alice");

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
            (None, true, "principal"),
            (Some(bff), false, "forwarded_user"),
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
        let log = denied_log(policy, None, "alice").await;
        assert_hostile_field_contained(&log, DENIED, "reason");
    }

    /// TLS and connection errors are prose: escaped and bounded.
    #[cfg(feature = "tls")]
    #[test]
    fn connection_error_logs_are_escaped_and_bounded() {
        use crate::log_escape::TRUNCATION_MARKER;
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
        #[cfg(feature = "tls")] tls: Option<rustls::ServerConfig>,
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
            if let Some(config) = tls {
                let _ = serve_mtls(listener, app, config).await;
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
        assert_ip_rules(&server, "127.0.0.1", &Transport::Plain).await;
    }

    #[tokio::test]
    async fn plain_http_applies_ip_rules_to_ipv6_callers() {
        let server = listen_plain("[::1]:0").await;
        assert_ip_rules(&server, "::1", &Transport::Plain).await;
    }

    /// The bind address of the binary: an IPv4 caller arrives IPv4-mapped.
    #[tokio::test]
    async fn plain_http_dual_stack_listener_sees_ipv4_callers_as_ipv4() {
        let server = listen_plain("[::]:0").await;
        assert_ip_rules(&server, "127.0.0.1", &Transport::Plain).await;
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
        for client_ca_path in [None, Some(paths.ca.clone())] {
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
                let server = listen("[::]:0", Some(config.clone())).await;
                assert_ip_rules(&server, caller, &via).await;
            }
        }
    }

    /// A router served without a peer address: no IP rule opens up.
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
