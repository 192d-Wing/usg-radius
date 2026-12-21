use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Parse error: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("Invalid configuration: {0}")]
    Invalid(String),
    #[error("Environment variable not found: {0}")]
    EnvVarNotFound(String),
}

/// Whether `name` is a variable name `${...}` may reference:
/// `[A-Za-z_][A-Za-z0-9_]*`.
fn is_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Expand `${VAR_NAME}` references from the environment.
///
/// Single pass, left to right: a substituted value is appended to the output
/// and never scanned again, so a value that itself contains `${...}` is kept
/// verbatim (no second expansion, no self-reference loop, and no fragment of
/// a secret supplied through the environment can end up in an error). Only
/// `${NAME}` with `NAME` matching `[A-Za-z_][A-Za-z0-9_]*` is a reference;
/// any other `${...}` (or an unterminated `${`) is literal text.
///
/// Returns `EnvVarNotFound(NAME)` if a referenced variable is unset; `NAME`
/// is text from the configuration file, never from the environment.
pub(crate) fn expand_env_vars(s: &str) -> Result<String, ConfigError> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("${") {
        let (before, from_marker) = rest.split_at(start);
        out.push_str(before);
        let inner = from_marker.get(2..).unwrap_or_default();
        match inner.find('}') {
            Some(end) if is_env_var_name(inner.get(..end).unwrap_or_default()) => {
                let name = inner.get(..end).unwrap_or_default();
                let value =
                    env::var(name).map_err(|_| ConfigError::EnvVarNotFound(name.to_string()))?;
                out.push_str(&value);
                rest = inner.get(end + 1..).unwrap_or_default();
            }
            _ => {
                // Not a reference: keep the `${` and continue after it.
                out.push_str("${");
                rest = inner;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// User configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub attributes: HashMap<String, String>,
}

/// Client configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    /// Client IP address or network (supports CIDR notation)
    pub address: String,
    /// Shared secret for this client
    pub secret: String,
    /// Optional client name/description
    #[serde(default)]
    pub name: Option<String>,
    /// Enable/disable this client
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Expected NAS-Identifier for this client (if specified, will be validated)
    #[serde(default)]
    pub nas_identifier: Option<String>,
}

fn default_enabled() -> bool {
    true
}

impl Client {
    /// Parse the client address as an IP network
    pub fn parse_network(&self) -> Result<IpNetwork, ConfigError> {
        // Try to parse as CIDR notation first
        if let Ok(network) = self.address.parse::<IpNetwork>() {
            return Ok(network);
        }

        // Try to parse as a single IP address
        if let Ok(ip) = self.address.parse::<IpAddr>() {
            // Convert to /32 (IPv4) or /128 (IPv6) network
            return Ok(IpNetwork::from(ip));
        }

        Err(ConfigError::Invalid(format!(
            "Invalid client address: {}",
            self.address
        )))
    }

    /// Check if a source IP address matches this client
    pub fn matches(&self, source_ip: IpAddr) -> Result<bool, ConfigError> {
        let network = self.parse_network()?;
        Ok(network.contains(source_ip))
    }

    /// Get the shared secret for this client
    pub fn get_secret(&self) -> &[u8] {
        self.secret.as_bytes()
    }
}

/// Where Accounting-Request (RFC 2866) is accepted over UDP. Ignored under
/// `transport = "radsec"`, where accounting shares the TLS connection
/// (RFC 6614 §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountingPort {
    /// `"accounting_port": 1813` — a dedicated UDP socket on
    /// `listen_address:<port>` (RFC 2866 §2). Default.
    Dedicated(u16),
    /// `"accounting_port": "shared"` | `"disabled"`.
    Named(AccountingPortMode),
}

/// The two non-numeric forms of [`AccountingPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountingPortMode {
    /// No second socket; Accounting-Request is accepted on the authentication
    /// socket (the pre-1813 behaviour).
    Shared,
    /// No second socket and Accounting-Request is discarded over UDP.
    Disabled,
}

impl Default for AccountingPort {
    fn default() -> Self {
        AccountingPort::Dedicated(default_accounting_port())
    }
}

impl AccountingPort {
    /// The port of the dedicated accounting socket, `Some(p)` only for
    /// [`AccountingPort::Dedicated`].
    pub fn dedicated(self) -> Option<u16> {
        match self {
            AccountingPort::Dedicated(port) => Some(port),
            AccountingPort::Named(_) => None,
        }
    }

    /// Whether Accounting-Request is admitted on the authentication socket.
    /// True only for `"shared"`.
    pub fn accepts_accounting_on_auth_socket(self) -> bool {
        matches!(self, AccountingPort::Named(AccountingPortMode::Shared))
    }
}

impl std::fmt::Display for AccountingPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountingPort::Dedicated(port) => write!(f, "{port}"),
            AccountingPort::Named(AccountingPortMode::Shared) => f.write_str("shared"),
            AccountingPort::Named(AccountingPortMode::Disabled) => f.write_str("disabled"),
        }
    }
}

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Server listen address
    #[serde(default = "default_listen_address")]
    pub listen_address: String,

    /// Server listen port
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,

    /// UDP accounting port (RFC 2866 §2). An integer binds a dedicated socket
    /// on `listen_address:<port>` (default 1813); `"shared"` accepts
    /// Accounting-Request on the authentication socket instead; `"disabled"`
    /// turns UDP accounting off. Ignored under `transport = "radsec"`.
    #[serde(default)]
    pub accounting_port: AccountingPort,

    /// Default shared secret (used if client doesn't specify one)
    #[serde(default = "default_secret")]
    pub secret: String,

    /// List of authorized clients
    #[serde(default)]
    pub clients: Vec<Client>,

    /// List of users for authentication
    #[serde(default)]
    pub users: Vec<User>,

    /// Enable verbose logging (deprecated: use log_level instead)
    #[serde(default)]
    pub verbose: bool,

    /// Log level: "trace", "debug", "info", "warn", "error" (default: "info")
    #[serde(default)]
    pub log_level: Option<String>,

    /// Audit log file path (JSON format, optional)
    #[serde(default)]
    pub audit_log_path: Option<String>,

    /// Accounting log file path (JSON Lines format, optional)
    /// When specified, enables file-based accounting with one JSON record per line.
    /// Example: "/var/log/radius/accounting.jsonl"
    #[serde(default)]
    pub accounting_log_path: Option<String>,

    /// PostgreSQL database for accounting storage (optional): a `connection`
    /// block (TLS with `ca_path`, or the `allow_cleartext` lab opt-in) plus
    /// pool bounds. Validated at load; `${VAR}` is expanded in its password.
    #[serde(default)]
    pub accounting_database: Option<crate::pg_transport::AccountingDatabaseConfig>,

    /// Removed: the URL form. Kept only so an old configuration fails to
    /// load with a migration message; never serialised or shown.
    #[serde(default, skip_serializing)]
    pub accounting_database_url: Option<crate::pg_transport::LegacyDbUrl>,

    /// Accounting data retention period in days (optional)
    /// When specified, accounting records older than this will be deleted.
    /// Applies to both file-based and database accounting.
    /// Example: 90 (keep 90 days of history)
    #[serde(default)]
    pub accounting_retention_days: Option<u32>,

    /// Strict RFC 2865 compliance mode (default: true)
    /// When enabled, enforces strict validation of attribute values and types.
    /// Set to false for lenient mode if compatibility with non-compliant clients is needed.
    #[serde(default = "default_strict_rfc_compliance")]
    pub strict_rfc_compliance: bool,

    /// Request cache TTL in seconds (default: 60)
    #[serde(default)]
    pub request_cache_ttl: Option<u64>,

    /// Maximum number of cached requests (default: 10000)
    #[serde(default)]
    pub request_cache_max_entries: Option<usize>,

    /// Rate limit: requests per second per client (default: 100, 0 = unlimited)
    #[serde(default)]
    pub rate_limit_per_client_rps: Option<u32>,

    /// Rate limit: burst capacity per client (default: 200)
    #[serde(default)]
    pub rate_limit_per_client_burst: Option<u32>,

    /// Rate limit: requests per second globally (default: 1000, 0 = unlimited)
    #[serde(default)]
    pub rate_limit_global_rps: Option<u32>,

    /// Rate limit: global burst capacity (default: 2000)
    #[serde(default)]
    pub rate_limit_global_burst: Option<u32>,

    /// Concurrent units of work per source IP. UDP: in-flight requests per
    /// source IP; RadSec: open TCP/TLS connections per peer IP, counted from
    /// accept (before the handshake). 0 = unlimited. Default 100.
    #[serde(default)]
    pub max_concurrent_connections: Option<u32>,

    /// Maximum number of source IPs the request rate limiter tracks at once
    /// (default: 65536, must be at least 1). A new source beyond it is
    /// dropped until idle sources are swept.
    #[serde(default)]
    pub rate_limit_max_tracked_sources: Option<usize>,

    /// Deprecated, has no effect. Accepted so existing files still load; a
    /// warning is logged at load.
    #[serde(default)]
    pub max_bandwidth_bps: Option<u64>,

    /// RadSec: seconds from TCP accept to a completed TLS handshake before
    /// the connection is closed and its slot released (default: 30, must be
    /// at least 1). CRL/OCSP revocation fetches for the NAS certificate run
    /// inside the handshake, so keep it above their worst-case total
    /// (RFC 6613 §2.6.7: configurable connection limits).
    #[serde(default)]
    pub radsec_handshake_timeout_secs: Option<u64>,

    /// RadSec: seconds a connection may go without an inbound RADIUS frame
    /// before it is closed and its slot released (default: 300, must be at
    /// least 1). Keep it above the NAS's Status-Server watchdog interval
    /// (RFC 6613 §2.6, §2.6.7 idle timeouts; RFC 3539 §3.4).
    #[serde(default)]
    pub radsec_idle_timeout_secs: Option<u64>,

    /// RadSec: maximum concurrent TCP connections across all peers, counted
    /// from accept (before the handshake). A connection over it is closed
    /// at accept (default: 4096, must be at least 1). The per-peer-IP cap is
    /// `max_concurrent_connections`.
    #[serde(default)]
    pub radsec_max_connections: Option<usize>,

    /// LDAP configuration for LDAP/AD authentication
    #[serde(default)]
    pub ldap: Option<crate::ldap_auth::LdapConfig>,

    /// PostgreSQL configuration for database-backed authentication
    #[serde(default)]
    pub postgres: Option<crate::postgres_auth::PostgresConfig>,

    /// Proxy configuration for RADIUS proxying
    #[serde(default)]
    pub proxy: Option<crate::proxy::ProxyConfig>,

    /// EAP / EAP-TLS / EAP-TEAP configuration. When set, the server uses
    /// EapAuthHandler instead of the plain SimpleAuthHandler.
    #[serde(default)]
    pub eap: Option<EapConfig>,

    /// Management API security (mTLS + IAM-style ABAC access policy). When unset,
    /// the management API stays open (today's behavior) and logs a warning.
    #[serde(default)]
    pub mgmt: Option<MgmtConfig>,

    /// RADIUS transport. Per the authenticator SERVER-CONTRACT (G-1) the locked
    /// transport is RadSec (RADIUS over TLS 1.3, ML-KEM-1024-only); plain UDP is a
    /// transitional, non-FIPS fallback that must be opted into explicitly.
    #[serde(default)]
    pub transport: Transport,

    /// RadSec listener settings. Required when `transport = "radsec"`.
    #[serde(default)]
    pub radsec: Option<RadSecConfig>,
}

/// RADIUS transport selector (SERVER-CONTRACT §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// RadSec: RADIUS over mutually-authenticated TLS 1.3 with ML-KEM-1024-only
    /// key exchange (RFC 6614, FIPS 203). The locked, FIPS-posture transport.
    #[default]
    Radsec,
    /// Plain UDP/1812+1813 with a per-client shared secret. **Not FIPS-approved**
    /// and spoofable; permitted only for development against legacy NASes. The
    /// daemon logs a prominent warning when this is selected.
    UdpInsecure,
}

/// RadSec listener configuration (RFC 6614). The listener terminates TLS 1.3 with
/// the ML-KEM-1024-only FIPS provider and requires a client certificate (mTLS):
/// the NAS client-cert identity replaces UDP's spoofable shared-secret + source-IP
/// trust. Inside the tunnel the payload is standard RADIUS, using the fixed
/// shared secret `"radsec"` for the Authenticator/Message-Authenticator math.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadSecConfig {
    /// Listen address (default `::`, dual-stack).
    #[serde(default = "default_listen_address")]
    pub listen_address: String,
    /// Listen port (default 2083, the RadSec IANA port).
    #[serde(default = "default_radsec_port")]
    pub listen_port: u16,
    /// Server certificate chain (PEM, leaf first) presented to the NAS.
    pub cert_path: String,
    /// Server private key (PEM).
    pub key_path: String,
    /// CA bundle used to verify NAS client certificates (PEM). Always required —
    /// RadSec is mutually authenticated.
    pub client_ca_path: String,
    /// CRL/OCSP revocation checking of NAS client certificates. Omitted ⇒ chain
    /// validation only. Needs a binary built with the `revocation` feature.
    #[serde(default)]
    pub revocation: Option<RevocationConfig>,
}

/// Management API security configuration. Enforcement is *opt-in*: when an
/// `access_policy_file` is configured the IAM-style policy is applied (default
/// deny); when `tls` is configured the listener serves HTTPS and, if
/// `client_ca_path` is present, requires + verifies client certificates (mTLS).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MgmtConfig {
    /// TLS for the management listener. When omitted the listener is plain HTTP.
    #[serde(default)]
    pub tls: Option<MgmtTlsConfig>,
    /// Path to the IAM-style access policy JSON. When set, authorization is enforced.
    #[serde(default)]
    pub access_policy_file: Option<String>,
    /// Trust `X-Auth-Request-*` identity headers (forwarded by oauth2-proxy via the
    /// BFF) when building the ABAC principal. Headers are only honored when the peer
    /// was authenticated by mTLS, OR when this is explicitly true without mTLS.
    #[serde(default = "default_true")]
    pub trust_forwarded_identity: bool,
}

/// TLS certificate paths for the management API listener.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MgmtTlsConfig {
    pub cert_path: String,
    pub key_path: String,
    /// CA bundle used to verify client certificates. Present ⇒ mTLS (client cert
    /// required); absent ⇒ server-only TLS.
    #[serde(default)]
    pub client_ca_path: Option<String>,
}

/// EAP configuration block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EapConfig {
    /// TLS certificate configuration for EAP-TLS, and for the EAP-TEAP
    /// tunnel unless `teap_tls` is set.
    pub tls: EapTlsConfig,
    /// TLS configuration of the EAP-TEAP Phase 1 tunnel (RFC 9930 §3.2) when
    /// it differs from `tls`: typically the same certificate without
    /// `require_client_cert`, so that TEAP peers authenticate with the inner
    /// Basic-Password-Auth method only. Omitted ⇒ TEAP uses `tls` (including
    /// `require_client_cert`, but never `allow_anonymous_identity`).
    ///
    /// A Phase 1 client certificate (with `require_client_cert`) must
    /// identify the inner Basic-Password-Auth identity (same SAN/CN rules as
    /// EAP-TLS); the inner method always runs. `allow_anonymous_identity`
    /// here accepts an anonymous outer identity on EAP-TEAP and authorizes
    /// the inner identity, which must lie in the outer realm; it does not
    /// require client certificates and requires `enable_teap`.
    #[serde(default)]
    pub teap_tls: Option<EapTlsConfig>,
    /// Enable EAP-TLS (Type 13). Default: false.
    #[serde(default)]
    pub enable_tls: bool,
    /// Enable EAP-TEAP (Type 55, RFC 9930). Default: false.
    ///
    /// Off by default: TEAP's only inner method is Basic-Password-Auth, which
    /// needs the inner handler to supply the user's cleartext password (the
    /// in-memory `users` list does; a user without one always fails). When
    /// enabled, TEAP is offered before EAP-TLS; EAP-TLS supplicants switch
    /// with an EAP-Nak.
    #[serde(default)]
    pub enable_teap: bool,
    /// Seconds an EAP conversation may sit without a packet from the peer
    /// before its state (EAP session plus TLS/TEAP context) is evicted.
    /// Default 120. An evicted conversation fails closed: the next packet
    /// carrying its State is rejected.
    #[serde(default = "default_eap_session_idle_timeout_secs")]
    pub session_idle_timeout_secs: u64,
    /// Maximum number of live EAP conversations. When reached, the least
    /// recently used one is evicted to make room. Default 4096, which bounds
    /// the EAP state to a few hundred MiB in the worst case under the default
    /// rate limits.
    #[serde(default = "default_eap_max_sessions")]
    pub max_sessions: usize,
}

fn default_eap_session_idle_timeout_secs() -> u64 {
    radius_proto::eap::EapSessionManager::DEFAULT_IDLE_TIMEOUT_SECS
}

fn default_eap_max_sessions() -> usize {
    radius_proto::eap::EapSessionManager::DEFAULT_MAX_SESSIONS
}

/// TLS certificate paths for EAP-TLS / EAP-TEAP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EapTlsConfig {
    pub cert_path: String,
    pub key_path: String,
    #[serde(default)]
    pub ca_path: Option<String>,
    #[serde(default)]
    pub require_client_cert: bool,
    /// CRL/OCSP revocation checking of supplicant certificates. Requires
    /// `require_client_cert` and `ca_path`. Omitted ⇒ chain validation only.
    /// Needs a binary built with the `revocation` feature.
    #[serde(default)]
    pub revocation: Option<RevocationConfig>,
    /// RFC 9190 §2.1.8: accept an anonymous outer identity (`@realm`,
    /// `anonymous@realm`, RFC 7542 §2.4) on TLS 1.3 EAP-TLS and authorize as
    /// the client certificate's single rfc822Name/UPN in that realm, which is
    /// returned as User-Name in the Access-Accept (RFC 2865 §5.1). Default
    /// false. Under `eap.tls` it requires `require_client_cert = true` and
    /// `ca_path` and applies to EAP-TLS only (EAP-TEAP never inherits it).
    /// Under `eap.teap_tls` it means RFC 9930 §2 for EAP-TEAP instead: the
    /// inner (Phase 2) identity is authorized and must be `local@<outer
    /// realm>`; requires `eap.enable_teap`, not client certificates.
    #[serde(default)]
    pub allow_anonymous_identity: bool,
}

/// Certificate revocation checking for peer certificates (EAP-TLS supplicants
/// under `eap.tls.revocation`, RadSec NAS clients under `radsec.revocation`).
///
/// Revocation is checked at TLS handshake time, after the certificate chain
/// has been validated against the CA bundle. Fetches block the handshake for
/// at most the configured timeout; prefer static CRL files (or short timeouts)
/// where the RADIUS client's own timeout is tight.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationConfig {
    /// Which sources to consult. Default `crl_only`.
    #[serde(default)]
    pub mode: RevocationMode,
    /// What to do when the status cannot be determined (CRL/OCSP unreachable,
    /// stale, unparseable, or no source covers the certificate). Default
    /// `fail_closed`: reject the client. A positive "revoked" answer always
    /// rejects, whatever this is set to.
    #[serde(default)]
    pub on_error: RevocationFailurePolicy,
    /// CRL settings (used by `crl_only`, `prefer_ocsp` and `both`).
    #[serde(default)]
    pub crl: CrlSettings,
    /// OCSP settings (used by `ocsp_only`, `prefer_ocsp` and `both`).
    #[serde(default)]
    pub ocsp: OcspSettings,
}

impl Default for RevocationConfig {
    fn default() -> Self {
        Self {
            mode: RevocationMode::CrlOnly,
            on_error: RevocationFailurePolicy::FailClosed,
            crl: CrlSettings::default(),
            ocsp: OcspSettings::default(),
        }
    }
}

/// Revocation sources to consult.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    /// CRLs only: static files first, then the certificate's CRL Distribution
    /// Points when `crl.fetch` is on.
    #[default]
    CrlOnly,
    /// OCSP only, against the responder in the certificate's Authority
    /// Information Access extension.
    OcspOnly,
    /// OCSP first; CRL when OCSP cannot answer.
    PreferOcsp,
    /// Both OCSP and CRL; revoked by either ⇒ rejected.
    Both,
}

impl RevocationMode {
    /// Whether this mode consults CRLs.
    pub fn uses_crl(self) -> bool {
        matches!(self, Self::CrlOnly | Self::PreferOcsp | Self::Both)
    }

    /// Whether this mode consults OCSP.
    pub fn uses_ocsp(self) -> bool {
        matches!(self, Self::OcspOnly | Self::PreferOcsp | Self::Both)
    }
}

/// What to do when revocation status cannot be determined.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RevocationFailurePolicy {
    /// Reject the client (secure default).
    #[default]
    FailClosed,
    /// Accept the client and log a warning. Availability over security; only
    /// for environments that accept the exposure.
    FailOpen,
}

/// CRL source, fetch and cache settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrlSettings {
    /// CRL files (PEM or DER) loaded at startup and matched to certificates
    /// by issuer. Suits air-gapped deployments; refresh them (and restart)
    /// before `nextUpdate` or the check fails per `on_error`.
    #[serde(default)]
    pub static_files: Vec<String>,
    /// Fetch CRLs over HTTP(S) from the certificate's CRL Distribution Points
    /// when no current static CRL covers its issuer. Default true.
    #[serde(default = "default_true")]
    pub fetch: bool,
    /// HTTP timeout per fetch, seconds. Default 5.
    #[serde(default = "default_revocation_timeout_secs")]
    pub fetch_timeout_secs: u64,
    /// How long a fetched CRL is reused, seconds (also bounded by its
    /// `nextUpdate`). Default 3600.
    #[serde(default = "default_revocation_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// Maximum number of fetched CRLs kept in memory. Default 100.
    #[serde(default = "default_revocation_cache_entries")]
    pub max_cache_entries: usize,
    /// Largest CRL accepted from a distribution point, bytes. Default 10 MiB.
    #[serde(default = "default_crl_max_size_bytes")]
    pub max_size_bytes: usize,
}

impl Default for CrlSettings {
    fn default() -> Self {
        Self {
            static_files: Vec::new(),
            fetch: true,
            fetch_timeout_secs: default_revocation_timeout_secs(),
            cache_ttl_secs: default_revocation_cache_ttl_secs(),
            max_cache_entries: default_revocation_cache_entries(),
            max_size_bytes: default_crl_max_size_bytes(),
        }
    }
}

/// OCSP fetch and cache settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OcspSettings {
    /// HTTP timeout per responder query, seconds. Default 5.
    #[serde(default = "default_revocation_timeout_secs")]
    pub fetch_timeout_secs: u64,
    /// Upper bound on how long a response is reused, seconds (also bounded by
    /// its `nextUpdate`). Default 3600.
    #[serde(default = "default_revocation_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// Maximum number of responses kept in memory. Default 100.
    #[serde(default = "default_revocation_cache_entries")]
    pub max_cache_entries: usize,
    /// Send an RFC 8954 nonce and require the responder to echo it. Default
    /// true.
    #[serde(default = "default_true")]
    pub nonce: bool,
    /// Largest OCSP response accepted, bytes. Default 1 MiB.
    #[serde(default = "default_ocsp_max_response_bytes")]
    pub max_response_size_bytes: usize,
}

impl Default for OcspSettings {
    fn default() -> Self {
        Self {
            fetch_timeout_secs: default_revocation_timeout_secs(),
            cache_ttl_secs: default_revocation_cache_ttl_secs(),
            max_cache_entries: default_revocation_cache_entries(),
            nonce: true,
            max_response_size_bytes: default_ocsp_max_response_bytes(),
        }
    }
}

impl RevocationConfig {
    /// Validate the block; `at` names it in errors (`eap.tls.revocation`,
    /// `radsec.revocation`).
    ///
    /// Without the `revocation` cargo feature any block is an error: a config
    /// that asks for revocation checking must not start a binary that cannot
    /// enforce it.
    #[cfg(not(feature = "revocation"))]
    pub fn validate(&self, at: &str) -> Result<(), ConfigError> {
        Err(ConfigError::Invalid(format!(
            "{at}: this binary was built without the `revocation` feature, so revocation \
             checking cannot be enforced; rebuild with `--features revocation` or remove \
             the block"
        )))
    }

    /// Validate the block; `at` names it in errors (`eap.tls.revocation`,
    /// `radsec.revocation`).
    #[cfg(feature = "revocation")]
    pub fn validate(&self, at: &str) -> Result<(), ConfigError> {
        let invalid = |msg: &str| ConfigError::Invalid(format!("{at}: {msg}"));

        if self.mode.uses_crl() {
            if !self.crl.fetch && self.crl.static_files.is_empty() {
                return Err(invalid(
                    "crl.fetch is false and crl.static_files is empty: no CRL source \
                     (mode uses CRLs)",
                ));
            }
            if self.crl.static_files.iter().any(|p| p.trim().is_empty()) {
                return Err(invalid("crl.static_files contains an empty path"));
            }
            if self.crl.fetch_timeout_secs == 0 {
                return Err(invalid("crl.fetch_timeout_secs must be > 0"));
            }
            if self.crl.cache_ttl_secs == 0 {
                return Err(invalid("crl.cache_ttl_secs must be > 0"));
            }
            if self.crl.max_cache_entries == 0 {
                return Err(invalid("crl.max_cache_entries must be > 0"));
            }
            if self.crl.max_size_bytes == 0 {
                return Err(invalid("crl.max_size_bytes must be > 0"));
            }
        }
        if self.mode.uses_ocsp() {
            if self.ocsp.fetch_timeout_secs == 0 {
                return Err(invalid("ocsp.fetch_timeout_secs must be > 0"));
            }
            if self.ocsp.cache_ttl_secs == 0 {
                return Err(invalid("ocsp.cache_ttl_secs must be > 0"));
            }
            if self.ocsp.max_cache_entries == 0 {
                return Err(invalid("ocsp.max_cache_entries must be > 0"));
            }
            if self.ocsp.max_response_size_bytes == 0 {
                return Err(invalid("ocsp.max_response_size_bytes must be > 0"));
            }
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_revocation_timeout_secs() -> u64 {
    5
}

fn default_revocation_cache_ttl_secs() -> u64 {
    3600
}

fn default_revocation_cache_entries() -> usize {
    100
}

fn default_crl_max_size_bytes() -> usize {
    10 * 1024 * 1024
}

fn default_ocsp_max_response_bytes() -> usize {
    1024 * 1024
}

fn default_listen_address() -> String {
    "::".to_string() // IPv6 unspecified - accepts both IPv6 and IPv4-mapped IPv6 on most systems
}

fn default_listen_port() -> u16 {
    1812 // Standard RADIUS authentication port
}

fn default_accounting_port() -> u16 {
    1813 // Standard RADIUS accounting port (RFC 2866 §2)
}

fn default_radsec_port() -> u16 {
    2083 // RadSec (RADIUS over TLS), IANA-assigned
}

fn default_secret() -> String {
    "testing123".to_string()
}

fn default_strict_rfc_compliance() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen_address: default_listen_address(),
            listen_port: default_listen_port(),
            accounting_port: AccountingPort::default(),
            secret: default_secret(),
            clients: vec![],
            users: vec![],
            verbose: false,
            log_level: None,
            audit_log_path: None,
            accounting_log_path: None,
            accounting_database: None,
            accounting_database_url: None,
            accounting_retention_days: None,
            strict_rfc_compliance: true,
            request_cache_ttl: None,
            request_cache_max_entries: None,
            rate_limit_per_client_rps: None,
            rate_limit_per_client_burst: None,
            rate_limit_global_rps: None,
            rate_limit_global_burst: None,
            max_concurrent_connections: None,
            rate_limit_max_tracked_sources: None,
            max_bandwidth_bps: None,
            radsec_handshake_timeout_secs: None,
            radsec_idle_timeout_secs: None,
            radsec_max_connections: None,
            ldap: None,
            postgres: None,
            proxy: None,
            eap: None,
            mgmt: None,
            // The in-code Default is the legacy UDP dev object (secret + port
            // 1812 above), so it stays udp-insecure. Config *files* default to
            // RadSec via the field's `#[serde(default)]` (SERVER-CONTRACT §1).
            transport: Transport::UdpInsecure,
            radsec: None,
        }
    }
}

impl Config {
    /// Load configuration from a JSON file
    ///
    /// Supports environment variable expansion in secret fields using ${VAR_NAME} syntax.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path)?;
        let mut config: Config = serde_json::from_str(&contents)?;

        // Expand environment variables in secrets
        config.secret = expand_env_vars(&config.secret)?;
        for client in &mut config.clients {
            client.secret = expand_env_vars(&client.secret)?;
        }
        if let Some(pg) = &mut config.postgres {
            pg.connection.password.expand_env()?;
        }
        if let Some(acct) = &mut config.accounting_database {
            acct.connection.password.expand_env()?;
        }

        config.validate()?;
        Ok(config)
    }

    /// Save configuration to a JSON file
    pub fn to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), ConfigError> {
        let contents = serde_json::to_string_pretty(self)?;
        fs::write(path, contents)?;
        Ok(())
    }

    /// Get socket address for binding
    pub fn socket_addr(&self) -> Result<SocketAddr, ConfigError> {
        let addr: IpAddr = self.listen_address.parse().map_err(|_| {
            ConfigError::Invalid(format!("Invalid IP address: {}", self.listen_address))
        })?;
        Ok(SocketAddr::new(addr, self.listen_port))
    }

    /// Socket address of the dedicated UDP accounting socket (RFC 2866 §2), or
    /// `None` when `accounting_port` is `"shared"` or `"disabled"`. Same IP as
    /// `socket_addr()`, so dual-stack (`::`) binding applies to both.
    pub fn accounting_socket_addr(&self) -> Result<Option<SocketAddr>, ConfigError> {
        let addr: IpAddr = self.listen_address.parse().map_err(|_| {
            ConfigError::Invalid(format!("Invalid IP address: {}", self.listen_address))
        })?;
        Ok(self
            .accounting_port
            .dedicated()
            .map(|port| SocketAddr::new(addr, port)))
    }

    /// Find a client by source IP address
    ///
    /// Returns the first enabled client that matches the source IP.
    /// Returns None if no matching client is found or if the clients list is empty.
    pub fn find_client(&self, source_ip: IpAddr) -> Option<&Client> {
        // Canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to plain IPv4 so a v4
        // client CIDR matches a source received over a dual-stack (`[::]`) socket.
        let source_ip = source_ip.to_canonical();
        for client in &self.clients {
            if !client.enabled {
                continue;
            }
            if let Ok(true) = client.matches(source_ip) {
                return Some(client);
            }
        }
        None
    }

    /// Get the shared secret for a source IP
    ///
    /// Returns the client-specific secret if a matching client is found,
    /// otherwise returns the default shared secret.
    pub fn get_secret_for_client(&self, source_ip: IpAddr) -> &[u8] {
        self.find_client(source_ip)
            .map(|client| client.get_secret())
            .unwrap_or_else(|| self.secret.as_bytes())
    }

    /// Validate configuration
    fn validate(&self) -> Result<(), ConfigError> {
        // Validate listen address
        let _: IpAddr = self.listen_address.parse().map_err(|_| {
            ConfigError::Invalid(format!("Invalid listen address: {}", self.listen_address))
        })?;

        // Validate port
        if self.listen_port == 0 {
            return Err(ConfigError::Invalid("Port cannot be 0".to_string()));
        }

        // Accounting port (RFC 2866 §2): a dedicated socket needs a real port
        // distinct from the authentication socket's.
        match self.accounting_port {
            AccountingPort::Dedicated(0) => {
                return Err(ConfigError::Invalid(
                    "accounting_port cannot be 0 (use \"disabled\" or \"shared\")".to_string(),
                ));
            }
            AccountingPort::Dedicated(p) if p == self.listen_port => {
                return Err(ConfigError::Invalid(format!(
                    "accounting_port {p} must differ from listen_port"
                )));
            }
            _ => {}
        }

        // Validate secret is not empty
        if self.secret.is_empty() {
            return Err(ConfigError::Invalid("Secret cannot be empty".to_string()));
        }

        // Validate clients
        for client in &self.clients {
            if client.secret.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "Client {} has empty secret",
                    client.address
                )));
            }
            // Validate that address can be parsed
            client.parse_network()?;
        }

        // A zero cap would deny every source (or, if treated as "unlimited",
        // reopen the unbounded map); refuse it.
        if self.rate_limit_max_tracked_sources == Some(0) {
            return Err(ConfigError::Invalid(
                "rate_limit_max_tracked_sources must be at least 1".to_string(),
            ));
        }
        // RadSec connection bounds: zero would close every connection (or,
        // read as "unlimited", reopen the unbounded resources they bound).
        for (key, value) in [
            (
                "radsec_handshake_timeout_secs",
                self.radsec_handshake_timeout_secs,
            ),
            ("radsec_idle_timeout_secs", self.radsec_idle_timeout_secs),
            (
                "radsec_max_connections",
                self.radsec_max_connections.map(|n| n as u64),
            ),
        ] {
            if value == Some(0) {
                return Err(ConfigError::Invalid(format!("{key} must be at least 1")));
            }
        }
        for warning in self.deprecation_warnings() {
            tracing::warn!("{warning}");
        }

        // Validate users
        for user in &self.users {
            if user.username.is_empty() {
                return Err(ConfigError::Invalid("User has empty username".to_string()));
            }
        }

        // EAP session bounds: zero would evict every conversation at once.
        if let Some(eap) = &self.eap {
            if !eap.enable_tls && !eap.enable_teap {
                return Err(ConfigError::Invalid(
                    "eap: neither enable_tls nor enable_teap is set (both default to false); \
                     enable at least one EAP method or remove the eap block"
                        .to_string(),
                ));
            }
            if eap.session_idle_timeout_secs == 0 {
                return Err(ConfigError::Invalid(
                    "eap.session_idle_timeout_secs must be at least 1".to_string(),
                ));
            }
            if eap.max_sessions == 0 {
                return Err(ConfigError::Invalid(
                    "eap.max_sessions must be at least 1".to_string(),
                ));
            }
        }

        // Revocation checking is only meaningful for verified client certificates.
        if let Some(eap) = &self.eap {
            let blocks = [("eap.tls", &eap.tls)]
                .into_iter()
                .chain(eap.teap_tls.as_ref().map(|t| ("eap.teap_tls", t)));
            for (at, tls) in blocks {
                if let Some(rev) = &tls.revocation {
                    if !tls.require_client_cert || tls.ca_path.is_none() {
                        return Err(ConfigError::Invalid(format!(
                            "{at}.revocation requires {at}.require_client_cert = true and \
                             {at}.ca_path (there is no client certificate to check otherwise)"
                        )));
                    }
                    rev.validate(&format!("{at}.revocation"))?;
                }
            }

            // RFC 9190 §2.1.8 anonymous NAI: the Peer-Id comes from the
            // client certificate, so the option needs verified client
            // certificates.
            if eap.tls.allow_anonymous_identity
                && (!eap.tls.require_client_cert || eap.tls.ca_path.is_none())
            {
                return Err(ConfigError::Invalid(
                    "eap.tls.allow_anonymous_identity requires eap.tls.require_client_cert = true \
                     and eap.tls.ca_path (the Peer-Id comes from the client certificate)"
                        .to_string(),
                ));
            }
            // RFC 9930 §2 anonymous outer identity on EAP-TEAP: the
            // authorized identity comes from Phase 2, so no client
            // certificate is needed; without EAP-TEAP the key does nothing,
            // so refuse it (fail closed).
            if !eap.enable_teap
                && eap
                    .teap_tls
                    .as_ref()
                    .is_some_and(|t| t.allow_anonymous_identity)
            {
                return Err(ConfigError::Invalid(
                    "eap.teap_tls.allow_anonymous_identity has no effect without eap.enable_teap"
                        .to_string(),
                ));
            }
        }
        if let Some(radsec) = &self.radsec
            && let Some(rev) = &radsec.revocation
        {
            rev.validate("radsec.revocation")?;
        }

        // PostgreSQL (auth backend and accounting store): the URL keys are
        // refused with a migration message; the structured blocks are checked
        // without I/O (the CA bundle is read when the pool is built).
        if self.accounting_database_url.is_some() {
            return Err(ConfigError::Invalid(
                "accounting_database_url is no longer supported: use accounting_database \
                 { connection { host, port, database, username, password, ca_path } } (see \
                 CHANGELOG)"
                    .to_string(),
            ));
        }
        if let Some(pg) = &self.postgres {
            pg.validate()
                .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        if let Some(acct) = &self.accounting_database {
            acct.validate()
                .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }

        // Proxy: pools, realms and every home server (address, secret,
        // transport, RadSec tls block) are checked here so a bad home server
        // fails at config load rather than at `RadiusServer::new`.
        if let Some(proxy) = &self.proxy {
            proxy
                .validate()
                .map_err(|e| ConfigError::Invalid(format!("proxy: {e}")))?;
        }

        // Validate management API security config.
        if let Some(mgmt) = &self.mgmt {
            if let Some(tls) = &mgmt.tls
                && (tls.cert_path.is_empty() || tls.key_path.is_empty())
            {
                return Err(ConfigError::Invalid(
                    "mgmt.tls requires both cert_path and key_path".to_string(),
                ));
            }
            // Enforcing authorization while accepting unauthenticated, spoofable
            // identity headers is a foot-gun — warn loudly but don't hard-fail
            // (the operator may terminate mTLS at a trusted mesh).
            let mtls = mgmt
                .tls
                .as_ref()
                .map(|t| t.client_ca_path.is_some())
                .unwrap_or(false);
            if mgmt.access_policy_file.is_some() && !mtls && mgmt.trust_forwarded_identity {
                tracing::warn!(
                    "mgmt.access_policy_file is set without mTLS (client_ca_path) but \
                     trust_forwarded_identity=true: identity headers are spoofable without \
                     a verified client certificate"
                );
            }
        }

        Ok(())
    }

    /// Warnings for deprecated keys that are set: accepted, ignored, and
    /// reported at load (never an error, so existing files keep loading).
    fn deprecation_warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        if self.max_bandwidth_bps.is_some() {
            warnings.push(
                "max_bandwidth_bps is deprecated and has no effect: per-client request rate \
                 limits already bound a client to rate_limit_per_client_burst + \
                 rate_limit_per_client_rps × 4096 octets per second; remove the key",
            );
        }
        warnings
    }

    /// Create an example configuration file
    pub fn example() -> Self {
        Config {
            listen_address: "::".to_string(),
            listen_port: 1812,
            accounting_port: AccountingPort::default(),
            secret: "testing123".to_string(),
            clients: vec![
                Client {
                    address: "192.168.1.0/24".to_string(),
                    secret: "client_secret_1".to_string(),
                    name: Some("Internal Network".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
                Client {
                    address: "10.0.0.1".to_string(),
                    secret: "client_secret_2".to_string(),
                    name: Some("VPN Gateway".to_string()),
                    enabled: true,
                    nas_identifier: Some("vpn-gateway.example.com".to_string()),
                },
                Client {
                    address: "2001:db8::/32".to_string(),
                    secret: "client_secret_3".to_string(),
                    name: Some("IPv6 Network".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
                Client {
                    address: "::1".to_string(),
                    secret: "client_secret_4".to_string(),
                    name: Some("IPv6 Localhost".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
            ],
            users: vec![
                User {
                    username: "admin".to_string(),
                    password: "admin123".to_string(),
                    attributes: HashMap::new(),
                },
                User {
                    username: "user1".to_string(),
                    password: "password1".to_string(),
                    attributes: HashMap::new(),
                },
            ],
            verbose: false,
            log_level: Some("info".to_string()),
            audit_log_path: Some("/var/log/radius/audit.log".to_string()),
            accounting_log_path: Some("/var/log/radius/accounting.jsonl".to_string()),
            // Not set: an `accounting_database` block needs a reachable server,
            // a CA bundle and `${VAR}` password expansion, so a generated
            // example would no longer load as-is. See config.example.json.
            accounting_database: None,
            accounting_database_url: None,
            accounting_retention_days: Some(90),
            strict_rfc_compliance: true,
            request_cache_ttl: Some(60),
            request_cache_max_entries: Some(10000),
            rate_limit_per_client_rps: Some(100),
            rate_limit_per_client_burst: Some(200),
            rate_limit_global_rps: Some(1000),
            rate_limit_global_burst: Some(2000),
            max_concurrent_connections: Some(100),
            rate_limit_max_tracked_sources: None,
            max_bandwidth_bps: None,
            radsec_handshake_timeout_secs: None,
            radsec_idle_timeout_secs: None,
            radsec_max_connections: None,
            ldap: None,
            postgres: None,
            proxy: None,
            eap: None,
            mgmt: None,
            // Example ships udp-insecure so it runs out of the box for dev; the
            // `radsec` block below shows the production transport (just flip
            // `transport` to "radsec" once the certs exist).
            transport: Transport::UdpInsecure,
            radsec: Some(RadSecConfig {
                listen_address: "::".to_string(),
                listen_port: 2083,
                cert_path: "/etc/radius/radsec/server.pem".to_string(),
                key_path: "/etc/radius/radsec/server.key".to_string(),
                client_ca_path: "/etc/radius/radsec/nas-ca.pem".to_string(),
                revocation: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.listen_port, 1812);
        assert!(!config.secret.is_empty());
    }

    #[test]
    fn test_config_validation() {
        let mut config = Config::default();
        assert!(config.validate().is_ok());

        config.secret = "".to_string();
        assert!(config.validate().is_err());
    }

    // --- accounting_port (RFC 2866 §2) ---

    #[test]
    fn accounting_port_defaults_to_1813() {
        assert_eq!(
            Config::default().accounting_port,
            AccountingPort::Dedicated(1813)
        );
        let from_json: Config = serde_json::from_str(r#"{"secret":"s"}"#).unwrap();
        assert_eq!(from_json.accounting_port, AccountingPort::Dedicated(1813));
        assert_eq!(
            from_json.accounting_socket_addr().unwrap(),
            Some("[::]:1813".parse().unwrap())
        );
    }

    #[test]
    fn accounting_port_named_modes_parse_and_round_trip() {
        let cases = [
            (
                r#"{"secret":"s","accounting_port":"shared"}"#,
                AccountingPort::Named(AccountingPortMode::Shared),
                serde_json::json!("shared"),
            ),
            (
                r#"{"secret":"s","accounting_port":"disabled"}"#,
                AccountingPort::Named(AccountingPortMode::Disabled),
                serde_json::json!("disabled"),
            ),
            (
                r#"{"secret":"s","accounting_port":1813}"#,
                AccountingPort::Dedicated(1813),
                serde_json::json!(1813),
            ),
        ];
        for (json, expected, wire) in cases {
            let config: Config = serde_json::from_str(json).unwrap();
            assert_eq!(config.accounting_port, expected);
            assert_eq!(serde_json::to_value(config.accounting_port).unwrap(), wire);
            config.validate().unwrap();
            assert_eq!(
                config.accounting_socket_addr().unwrap().is_some(),
                expected.dedicated().is_some()
            );
        }
        assert!(
            AccountingPort::Named(AccountingPortMode::Shared).accepts_accounting_on_auth_socket()
        );
        assert!(
            !AccountingPort::Named(AccountingPortMode::Disabled)
                .accepts_accounting_on_auth_socket()
        );
        assert!(!AccountingPort::Dedicated(1813).accepts_accounting_on_auth_socket());
    }

    #[test]
    fn accounting_port_zero_is_rejected() {
        let config = Config {
            accounting_port: AccountingPort::Dedicated(0),
            ..Config::default()
        };
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("accounting_port cannot be 0"), "{msg}")
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn accounting_port_equal_to_listen_port_is_rejected() {
        let config = Config {
            listen_port: 1812,
            accounting_port: AccountingPort::Dedicated(1812),
            ..Config::default()
        };
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("must differ from listen_port"), "{msg}")
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
        let config = Config {
            listen_port: 1812,
            accounting_port: AccountingPort::Dedicated(1813),
            ..Config::default()
        };
        config.validate().unwrap();
    }

    #[test]
    fn accounting_port_rejects_unknown_strings() {
        let result = serde_json::from_str::<Config>(r#"{"secret":"s","accounting_port":"both"}"#);
        assert!(result.is_err(), "\"both\" is not a valid accounting_port");
    }

    #[test]
    fn accounting_port_displays_all_three_forms() {
        assert_eq!(AccountingPort::Dedicated(1813).to_string(), "1813");
        assert_eq!(
            AccountingPort::Named(AccountingPortMode::Shared).to_string(),
            "shared"
        );
        assert_eq!(
            AccountingPort::Named(AccountingPortMode::Disabled).to_string(),
            "disabled"
        );
    }

    /// Every shipped example config parses and validates, and every UDP
    /// example names the RFC 2866 accounting port explicitly.
    #[test]
    fn example_configs_parse_and_validate() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/configs");
        let mut seen = 0;
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".json") || name == "access-policy.example.json" {
                continue;
            }
            let contents = fs::read_to_string(&path).unwrap();
            let config: Config = serde_json::from_str(&contents)
                .unwrap_or_else(|e| panic!("{name}: does not parse: {e}"));
            // `${VAR}` placeholders in secrets are non-empty strings, so
            // validation does not need the expansion `from_file` performs.
            // `docker.json` is a shell template (`${VAR:-default}` in client
            // addresses and more) expanded before the server reads it; its
            // raw form cannot validate, so only its shape is checked here.
            let shell_template = contents.contains(":-");
            // `validate()` refuses an `eap.tls.revocation` block unless this
            // binary has the `revocation` feature (CI runs the test suite both
            // with and without it), so that example is only validated when
            // the feature is on; its shape is still checked below.
            let needs_revocation_feature =
                contents.contains("\"revocation\"") && !cfg!(feature = "revocation");
            // Likewise a `transport = "radsec"` *home server* (its `tls` block
            // is the only place `server_name` appears) needs the `tls` feature.
            let needs_tls_feature = contents.contains("\"server_name\"") && !cfg!(feature = "tls");
            // A PostgreSQL block without `allow_cleartext` needs the TLS
            // bridge (`tls` feature on Unix); other builds refuse it.
            let pg_tls = config
                .postgres
                .as_ref()
                .is_some_and(|p| !p.connection.allow_cleartext)
                || config
                    .accounting_database
                    .as_ref()
                    .is_some_and(|a| !a.connection.allow_cleartext);
            let needs_pg_tls_bridge = pg_tls && !cfg!(all(feature = "tls", unix));
            if !shell_template
                && !needs_revocation_feature
                && !needs_tls_feature
                && !needs_pg_tls_bridge
            {
                config
                    .validate()
                    .unwrap_or_else(|e| panic!("{name}: does not validate: {e}"));
            }
            if config.transport == Transport::UdpInsecure {
                assert_eq!(
                    config.accounting_port,
                    AccountingPort::Dedicated(1813),
                    "{name}: UDP example should set accounting_port 1813"
                );
            }
            seen += 1;
        }
        assert!(seen >= 8, "expected the example configs, found {seen}");
    }

    #[test]
    fn example_proxy_config_json_radsec_pool_parses_and_validates() {
        // `examples/proxy_config.json` lives outside `examples/configs`, so the
        // loop above does not see it. The whole file must load as a `Config`
        // (clients use `address`, home servers are IP literals) and validate
        // under the default features, its RadSec pool must be a secret-less
        // `transport = "radsec"` server (the `tls.revocation` block is only
        // described in its `_comment`, since the default build has no
        // `revocation` feature), and the pre-RadSec pools must still read as
        // UDP.
        use crate::proxy::home_server::HomeServerTransport;

        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/proxy_config.json"
        );
        let contents = fs::read_to_string(path).unwrap();
        let config: Config = serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("proxy_config.json: does not parse as a Config: {e}"));
        let proxy = config.proxy.as_ref().expect("proxy block");
        assert!(proxy.enabled);
        assert!(
            proxy.health_check.enabled,
            "RadSec home servers need the Status-Server watchdog (RFC 6613 §2.6)"
        );

        let pool = proxy
            .pools
            .iter()
            .find(|p| p.name == "radsec_pool")
            .expect("radsec_pool");
        assert_eq!(pool.servers.len(), 1);
        let server = &pool.servers[0];
        assert_eq!(server.transport, HomeServerTransport::Radsec);
        assert!(
            server.secret.is_empty(),
            "a RadSec home server carries no secret (RFC 6614 §2.3 item 4)"
        );
        assert!(server.max_outstanding <= 255, "RFC 6613 §2.6.5");
        let tls = server.tls.as_ref().expect("tls block");
        assert_eq!(tls.server_name, "radius.partner.example.net");
        assert!(
            tls.revocation.is_none(),
            "the example must load under the default features (no `revocation`)"
        );
        assert!(
            proxy.realms.iter().any(|r| r.pool == "radsec_pool"),
            "a realm routes to the RadSec pool"
        );

        // `usg-radius --validate examples/proxy_config.json` runs this.
        let result = config.validate();
        if cfg!(feature = "tls") {
            result.unwrap_or_else(|e| panic!("proxy_config.json: does not validate: {e}"));
        } else {
            // Fail closed: a RadSec home server needs the `tls` feature.
            assert!(result.is_err());
        }

        for server in proxy
            .pools
            .iter()
            .filter(|p| p.name != "radsec_pool")
            .flat_map(|p| &p.servers)
        {
            assert_eq!(
                server.transport,
                HomeServerTransport::Udp,
                "{}",
                server.address
            );
            assert!(server.tls.is_none());
            assert!(!server.secret.is_empty());
        }
    }

    // --- proxy block validation at config load ---

    /// A full config whose proxy has one home server with the given JSON.
    fn proxy_config_json(server: &str) -> String {
        format!(
            r#"{{
                "secret": "s3cret",
                "transport": "udp-insecure",
                "accounting_port": 1813,
                "clients": [{{"address": "10.0.0.0/8", "secret": "nas-secret"}}],
                "proxy": {{
                    "enabled": true,
                    "pools": [{{"name": "home", "servers": [{server}]}}],
                    "realms": [{{"name": "home", "match": {{"type": "suffix", "pattern": "home.test"}}, "pool": "home"}}]
                }}
            }}"#
        )
    }

    #[test]
    fn config_validate_rejects_a_proxy_block_with_an_invalid_home_server() {
        // Empty secret on a UDP home server.
        let config: Config =
            serde_json::from_str(&proxy_config_json(r#"{"address": "10.0.0.1:1812"}"#)).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("proxy:"), "{err}");
        assert!(err.contains("secret"), "{err}");

        // RadSec home server without its tls block.
        let config: Config = serde_json::from_str(&proxy_config_json(
            r#"{"address": "10.0.0.1:2083", "transport": "radsec"}"#,
        ))
        .unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("proxy:"), "{err}");

        // RadSec home server with a secret.
        let config: Config = serde_json::from_str(&proxy_config_json(
            r#"{"address": "10.0.0.1:2083", "transport": "radsec", "secret": "x",
                "tls": {"ca_path": "ca", "cert_path": "c", "key_path": "k", "server_name": "h.test"}}"#,
        ))
        .unwrap();
        let err = config.validate().unwrap_err().to_string();
        // Without `tls` the feature check fails first (fail closed either way).
        let expected = if cfg!(feature = "tls") {
            "secret must not be set"
        } else {
            "`tls` feature"
        };
        assert!(err.contains(expected), "{err}");

        // A disabled proxy block is not validated (as before).
        let config: Config = serde_json::from_str(
            r#"{"secret": "s3cret", "proxy": {"enabled": false, "pools": [{"name": "p", "servers": [{"address": "bad"}]}]}}"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());
    }

    /// A pre-existing file with the rate-limit keys, including the now
    /// deprecated `max_bandwidth_bps`, still loads and validates; the
    /// deprecated key produces a warning, not an error.
    #[test]
    fn legacy_rate_limit_keys_load_with_a_deprecation_warning() {
        let secret = format!("s-{}", std::process::id());
        let json = format!(
            r#"{{"secret": "{secret}", "max_concurrent_connections": 1000,
                "max_bandwidth_bps": 10000000}}"#
        );
        let config: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(config.max_concurrent_connections, Some(1000));
        assert_eq!(config.max_bandwidth_bps, Some(10_000_000));
        assert!(config.validate().is_ok());
        let warnings = config.deprecation_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].starts_with("max_bandwidth_bps is deprecated"));
        // The warning names the key only, never a configured value.
        assert!(!warnings[0].contains("10000000"));
        assert!(!warnings[0].contains(&secret));

        assert!(Config::default().deprecation_warnings().is_empty());
        assert!(Config::example().deprecation_warnings().is_empty());
    }

    #[test]
    fn zero_max_tracked_sources_is_rejected() {
        let config = Config {
            rate_limit_max_tracked_sources: Some(0),
            ..Config::default()
        };
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("rate_limit_max_tracked_sources"), "{msg}")
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
        let config = Config {
            rate_limit_max_tracked_sources: Some(1),
            ..Config::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn radsec_connection_bounds_load_and_reject_zero() {
        let secret = format!("s-{}", std::process::id());
        let json = format!(
            r#"{{"secret": "{secret}", "radsec_handshake_timeout_secs": 45,
                "radsec_idle_timeout_secs": 600, "radsec_max_connections": 10}}"#
        );
        let config: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(config.radsec_handshake_timeout_secs, Some(45));
        assert_eq!(config.radsec_idle_timeout_secs, Some(600));
        assert_eq!(config.radsec_max_connections, Some(10));
        assert!(config.validate().is_ok());
        // Absent keys keep the defaults (backward compatible).
        assert_eq!(Config::default().radsec_idle_timeout_secs, None);

        for (key, config) in [
            (
                "radsec_handshake_timeout_secs",
                Config {
                    radsec_handshake_timeout_secs: Some(0),
                    ..Config::default()
                },
            ),
            (
                "radsec_idle_timeout_secs",
                Config {
                    radsec_idle_timeout_secs: Some(0),
                    ..Config::default()
                },
            ),
            (
                "radsec_max_connections",
                Config {
                    radsec_max_connections: Some(0),
                    ..Config::default()
                },
            ),
        ] {
            match config.validate() {
                Err(ConfigError::Invalid(msg)) => assert!(msg.contains(key), "{msg}"),
                other => panic!("{key}: expected Invalid, got {other:?}"),
            }
        }
    }

    /// The real load path (`from_file`, which validates) rejects zero for
    /// each new RadSec key, accepts the largest values, and the shipped
    /// schema declares the same minimum of 1.
    #[test]
    fn qa_radsec_bounds_through_from_file_and_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.json");
        for key in [
            "radsec_handshake_timeout_secs",
            "radsec_idle_timeout_secs",
            "radsec_max_connections",
        ] {
            fs::write(&path, format!(r#"{{"secret": "qa-secret", "{key}": 0}}"#)).unwrap();
            match Config::from_file(&path) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(!msg.contains("qa-secret"), "the error leaks the secret");
                }
                other => panic!("{key} = 0: expected Invalid, got {other:?}"),
            }
            // A negative or non-integer value is a parse error, not a default.
            fs::write(&path, format!(r#"{{"secret": "qa-secret", "{key}": -1}}"#)).unwrap();
            assert!(
                Config::from_file(&path).is_err(),
                "{key} = -1 must not load"
            );

            fs::write(&path, format!(r#"{{"secret": "qa-secret", "{key}": 1}}"#)).unwrap();
            Config::from_file(&path).unwrap_or_else(|e| panic!("{key} = 1: {e}"));
        }
        fs::write(
            &path,
            format!(
                r#"{{"secret": "qa-secret", "radsec_handshake_timeout_secs": {m},
                    "radsec_idle_timeout_secs": {m}, "radsec_max_connections": {m}}}"#,
                m = u64::MAX
            ),
        )
        .unwrap();
        Config::from_file(&path).expect("the largest values load");

        let schema: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../config.schema.json"
            ))
            .unwrap(),
        )
        .unwrap();
        for (key, default) in [
            ("radsec_handshake_timeout_secs", 30),
            ("radsec_idle_timeout_secs", 300),
            ("radsec_max_connections", 4096),
        ] {
            let prop = &schema["properties"][key];
            assert_eq!(prop["type"], "integer", "{key}");
            assert_eq!(prop["minimum"], 1, "{key}");
            assert_eq!(prop["default"], default, "{key}");
        }
    }

    /// `config.schema.json` describes the PostgreSQL blocks with exactly the
    /// serde field names, refuses the removed URL keys, and knows every
    /// top-level key of the two examples that carry those blocks.
    #[test]
    fn schema_matches_postgres_serde_types() {
        use crate::pg_transport::{AccountingDatabaseConfig, PgConnectionConfig};
        use std::collections::BTreeSet;

        let read = |rel: &str| -> serde_json::Value {
            let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
        };
        let keys = |v: &serde_json::Value| -> BTreeSet<String> {
            v.as_object().unwrap().keys().cloned().collect()
        };
        let schema = read("config.schema.json");
        let props = &schema["properties"];

        // Serialising a value lists every serde field (`url` is
        // skip_serializing, so it is absent as it should be).
        let conn = PgConnectionConfig::default();
        let acct = AccountingDatabaseConfig {
            connection: conn.clone(),
            max_connections: 10,
            acquire_timeout_secs: 30,
        };
        let pg = crate::postgres_auth::PostgresConfig::default();
        let conn_schema = &schema["definitions"]["pgConnection"];
        for (name, value, block) in [
            (
                "connection",
                serde_json::to_value(&conn).unwrap(),
                conn_schema,
            ),
            (
                "accounting_database",
                serde_json::to_value(&acct).unwrap(),
                &props["accounting_database"],
            ),
            (
                "postgres",
                serde_json::to_value(&pg).unwrap(),
                &props["postgres"],
            ),
        ] {
            assert_eq!(keys(&block["properties"]), keys(&value), "{name}");
        }
        // deny_unknown_fields on both connection and accounting_database.
        assert_eq!(conn_schema["additionalProperties"], false);
        assert_eq!(props["accounting_database"]["additionalProperties"], false);
        assert_eq!(props["postgres"]["not"]["required"][0], "url");
        assert!(props.get("accounting_database_url").is_none());
        assert_eq!(schema["additionalProperties"], false);

        for example in ["config.example.json", "examples/configs/postgres.json"] {
            for key in keys(&read(example)) {
                assert!(props.get(&key).is_some(), "{example}: {key} not in schema");
            }
        }
    }

    #[test]
    fn config_with_a_radsec_home_server_loads() {
        use crate::proxy::home_server::HomeServerTransport;

        let config: Config = serde_json::from_str(&proxy_config_json(
            r#"{
                "address": "10.0.0.1:2083",
                "transport": "radsec",
                "name": "home-radsec",
                "tls": {
                    "ca_path": "/certs/home-ca.pem",
                    "cert_path": "/certs/proxy.pem",
                    "key_path": "/certs/proxy.key",
                    "server_name": "home.example.test"
                }
            }"#,
        ))
        .unwrap();
        let server = &config.proxy.as_ref().unwrap().pools[0].servers[0];
        assert_eq!(server.transport, HomeServerTransport::Radsec);
        assert!(server.secret.is_empty());
        assert_eq!(
            server.tls.as_ref().unwrap().server_name,
            "home.example.test"
        );

        let result = config.validate();
        if cfg!(feature = "tls") {
            result.expect("a RadSec home server validates with the tls feature");
        } else {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("`tls` feature"), "{err}");
        }
    }

    /// Minimal config with an EAP-TLS block carrying the given `revocation` JSON
    /// (or none when `None`).
    fn eap_config_json(revocation: Option<&str>, require_client_cert: bool) -> String {
        let rev = revocation
            .map(|r| format!(", \"revocation\": {r}"))
            .unwrap_or_default();
        format!(
            r#"{{
                "secret": "s3cret",
                "eap": {{
                    "enable_tls": true,
                    "enable_teap": false,
                    "tls": {{
                        "cert_path": "/certs/server.crt",
                        "key_path": "/certs/server.key",
                        "ca_path": "/certs/ca.crt",
                        "require_client_cert": {require_client_cert}{rev}
                    }}
                }}
            }}"#
        )
    }

    #[test]
    fn eap_teap_is_off_by_default_and_the_eap_block_needs_a_method() {
        let config: Config = serde_json::from_str(
            r#"{"secret": "s3cret", "eap": {"enable_tls": true, "tls": {"cert_path": "c", "key_path": "k"}}}"#,
        )
        .unwrap();
        let eap = config.eap.as_ref().unwrap();
        assert!(!eap.enable_teap, "enable_teap defaults to false");
        assert!(config.validate().is_ok());

        let none: Config = serde_json::from_str(
            r#"{"secret": "s3cret", "eap": {"tls": {"cert_path": "c", "key_path": "k"}}}"#,
        )
        .unwrap();
        let err = none.validate().unwrap_err().to_string();
        assert!(err.contains("enable_teap"), "{err}");

        let teap_only: Config = serde_json::from_str(
            r#"{"secret": "s3cret", "eap": {"enable_teap": true, "tls": {"cert_path": "c", "key_path": "k"}}}"#,
        )
        .unwrap();
        assert!(teap_only.validate().is_ok());
    }

    #[test]
    fn revocation_block_is_optional_and_absent_by_default() {
        let config: Config = serde_json::from_str(&eap_config_json(None, true)).unwrap();
        assert!(config.eap.as_ref().unwrap().tls.revocation.is_none());
        assert!(config.validate().is_ok());

        let radsec: RadSecConfig =
            serde_json::from_str(r#"{"cert_path": "c", "key_path": "k", "client_ca_path": "ca"}"#)
                .unwrap();
        assert!(radsec.revocation.is_none());
    }

    #[test]
    fn eap_session_limits_default_and_reject_zero() {
        let config: Config = serde_json::from_str(&eap_config_json(None, true)).unwrap();
        let eap = config.eap.as_ref().unwrap();
        assert_eq!(
            eap.session_idle_timeout_secs,
            radius_proto::eap::EapSessionManager::DEFAULT_IDLE_TIMEOUT_SECS
        );
        assert_eq!(
            eap.max_sessions,
            radius_proto::eap::EapSessionManager::DEFAULT_MAX_SESSIONS
        );

        let mut zero_timeout = config.clone();
        zero_timeout.eap.as_mut().unwrap().session_idle_timeout_secs = 0;
        let err = zero_timeout.validate().unwrap_err().to_string();
        assert!(err.contains("session_idle_timeout_secs"), "{err}");

        let mut zero_sessions = config.clone();
        zero_sessions.eap.as_mut().unwrap().max_sessions = 0;
        let err = zero_sessions.validate().unwrap_err().to_string();
        assert!(err.contains("max_sessions"), "{err}");

        let explicit: Config = serde_json::from_str(
            r#"{"secret": "s3cret", "eap": {"enable_tls": true, "session_idle_timeout_secs": 30,
                "max_sessions": 10, "tls": {"cert_path": "c", "key_path": "k"}}}"#,
        )
        .unwrap();
        let eap = explicit.eap.unwrap();
        assert_eq!(eap.session_idle_timeout_secs, 30);
        assert_eq!(eap.max_sessions, 10);
    }

    #[test]
    fn revocation_block_defaults_to_crl_only_fail_closed_with_fetch() {
        let config: Config = serde_json::from_str(&eap_config_json(Some("{}"), true)).unwrap();
        let rev = config.eap.unwrap().tls.revocation.unwrap();
        assert_eq!(rev, RevocationConfig::default());
        assert_eq!(rev.mode, RevocationMode::CrlOnly);
        assert_eq!(rev.on_error, RevocationFailurePolicy::FailClosed);
        assert!(rev.crl.fetch);
        assert!(rev.crl.static_files.is_empty());
        assert_eq!(rev.crl.fetch_timeout_secs, 5);
        assert_eq!(rev.crl.cache_ttl_secs, 3600);
        assert_eq!(rev.crl.max_cache_entries, 100);
        assert_eq!(rev.crl.max_size_bytes, 10 * 1024 * 1024);
        assert_eq!(rev.ocsp.fetch_timeout_secs, 5);
        assert!(rev.ocsp.nonce);
        assert_eq!(rev.ocsp.max_response_size_bytes, 1024 * 1024);
    }

    #[test]
    fn revocation_block_parses_every_field_from_eap_and_radsec() {
        let json = r#"{
            "secret": "s3cret",
            "transport": "radsec",
            "eap": {
                "enable_tls": true,
                "tls": {
                    "cert_path": "c", "key_path": "k", "ca_path": "ca",
                    "require_client_cert": true,
                    "revocation": {
                        "mode": "crl_only",
                        "on_error": "fail_closed",
                        "crl": {
                            "static_files": ["/etc/radius/crl/ca.crl", "/etc/radius/crl/sub.crl"],
                            "fetch": false,
                            "fetch_timeout_secs": 3,
                            "cache_ttl_secs": 600,
                            "max_cache_entries": 10,
                            "max_size_bytes": 1048576
                        }
                    }
                }
            },
            "radsec": {
                "cert_path": "c", "key_path": "k", "client_ca_path": "ca",
                "revocation": {
                    "mode": "prefer_ocsp",
                    "on_error": "fail_open",
                    "ocsp": {
                        "fetch_timeout_secs": 2,
                        "cache_ttl_secs": 120,
                        "max_cache_entries": 50,
                        "nonce": false,
                        "max_response_size_bytes": 4096
                    }
                }
            }
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();

        let eap = config
            .eap
            .as_ref()
            .unwrap()
            .tls
            .revocation
            .as_ref()
            .unwrap();
        assert_eq!(eap.mode, RevocationMode::CrlOnly);
        assert_eq!(eap.on_error, RevocationFailurePolicy::FailClosed);
        assert_eq!(
            eap.crl.static_files,
            vec!["/etc/radius/crl/ca.crl", "/etc/radius/crl/sub.crl"]
        );
        assert!(!eap.crl.fetch);
        assert_eq!(eap.crl.fetch_timeout_secs, 3);
        assert_eq!(eap.crl.cache_ttl_secs, 600);
        assert_eq!(eap.crl.max_cache_entries, 10);
        assert_eq!(eap.crl.max_size_bytes, 1_048_576);
        // Untouched sub-block keeps its defaults.
        assert_eq!(eap.ocsp, OcspSettings::default());

        let radsec = config.radsec.as_ref().unwrap().revocation.as_ref().unwrap();
        assert_eq!(radsec.mode, RevocationMode::PreferOcsp);
        assert_eq!(radsec.on_error, RevocationFailurePolicy::FailOpen);
        assert_eq!(radsec.ocsp.fetch_timeout_secs, 2);
        assert_eq!(radsec.ocsp.cache_ttl_secs, 120);
        assert_eq!(radsec.ocsp.max_cache_entries, 50);
        assert!(!radsec.ocsp.nonce);
        assert_eq!(radsec.ocsp.max_response_size_bytes, 4096);
        assert_eq!(radsec.crl, CrlSettings::default());

        // Round-trips through serde unchanged.
        let again: Config = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        assert_eq!(again.eap.unwrap().tls.revocation.unwrap(), *eap);
        assert_eq!(again.radsec.unwrap().revocation.unwrap(), *radsec);

        #[cfg(feature = "revocation")]
        assert!(config.validate().is_ok(), "{:?}", config.validate());
    }

    #[test]
    fn revocation_mode_and_policy_reject_unknown_values() {
        let bad_mode = eap_config_json(Some(r#"{"mode": "sometimes"}"#), true);
        assert!(serde_json::from_str::<Config>(&bad_mode).is_err());
        let bad_policy = eap_config_json(Some(r#"{"on_error": "shrug"}"#), true);
        assert!(serde_json::from_str::<Config>(&bad_policy).is_err());
    }

    #[test]
    fn revocation_mode_source_predicates() {
        assert!(RevocationMode::CrlOnly.uses_crl());
        assert!(!RevocationMode::CrlOnly.uses_ocsp());
        assert!(!RevocationMode::OcspOnly.uses_crl());
        assert!(RevocationMode::OcspOnly.uses_ocsp());
        assert!(RevocationMode::PreferOcsp.uses_crl() && RevocationMode::PreferOcsp.uses_ocsp());
        assert!(RevocationMode::Both.uses_crl() && RevocationMode::Both.uses_ocsp());
    }

    #[test]
    fn revocation_requires_verified_client_certificates() {
        // No client cert is ever presented, so there is nothing to revoke.
        let config: Config = serde_json::from_str(&eap_config_json(Some("{}"), false)).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("require_client_cert"), "{err}");

        // require_client_cert without a CA bundle is equally meaningless.
        let json = r#"{
            "secret": "s3cret",
            "eap": {"enable_tls": true, "tls": {"cert_path": "c", "key_path": "k",
                    "require_client_cert": true, "revocation": {}}}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("ca_path"), "{err}");
    }

    /// `eap.tls.allow_anonymous_identity` (RFC 9190 §2.1.8) is off by
    /// default and needs verified client certificates.
    #[test]
    fn allow_anonymous_identity_defaults_off_and_needs_client_certs() {
        let config: Config = serde_json::from_str(&eap_config_json(None, true)).unwrap();
        assert!(!config.eap.as_ref().unwrap().tls.allow_anonymous_identity);
        assert!(config.validate().is_ok());

        let with_anon = |require_client_cert: bool| {
            let json = eap_config_json(None, require_client_cert).replace(
                "\"require_client_cert\"",
                "\"allow_anonymous_identity\": true, \"require_client_cert\"",
            );
            serde_json::from_str::<Config>(&json).unwrap()
        };
        let config = with_anon(true);
        assert!(config.eap.as_ref().unwrap().tls.allow_anonymous_identity);
        assert!(config.validate().is_ok());

        let err = with_anon(false).validate().unwrap_err().to_string();
        assert!(
            err.contains("eap.tls.allow_anonymous_identity") && err.contains("require_client_cert"),
            "{err}"
        );

        // No CA bundle.
        let json = r#"{
            "secret": "s3cret",
            "eap": {"enable_tls": true, "tls": {"cert_path": "c", "key_path": "k",
                    "require_client_cert": true, "allow_anonymous_identity": true}}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("eap.tls.allow_anonymous_identity") && err.contains("ca_path"),
            "{err}"
        );
    }

    /// Under `eap.teap_tls` the key (RFC 9930 §2) authorizes the inner
    /// identity, so it needs no client certificates.
    #[test]
    fn teap_tls_allow_anonymous_identity_accepted_without_client_certs() {
        let json = r#"{
            "secret": "s3cret",
            "eap": {"enable_teap": true,
                    "tls": {"cert_path": "c", "key_path": "k"},
                    "teap_tls": {"cert_path": "c", "key_path": "k",
                                 "allow_anonymous_identity": true}}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        config.validate().unwrap();
        let eap = config.eap.as_ref().unwrap();
        assert!(eap.teap_tls.as_ref().unwrap().allow_anonymous_identity);
        assert!(!eap.tls.allow_anonymous_identity);
    }

    /// Without EAP-TEAP the key would silently do nothing: refused.
    #[test]
    fn teap_tls_allow_anonymous_identity_requires_enable_teap() {
        let json = r#"{
            "secret": "s3cret",
            "eap": {"enable_tls": true,
                    "tls": {"cert_path": "c", "key_path": "k"},
                    "teap_tls": {"cert_path": "c", "key_path": "k",
                                 "allow_anonymous_identity": true}}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("eap.teap_tls.allow_anonymous_identity") && err.contains("enable_teap"),
            "{err}"
        );
    }

    #[cfg(feature = "revocation")]
    #[test]
    fn revocation_validation_rejects_crl_mode_without_a_crl_source() {
        let rev = r#"{"mode": "crl_only", "crl": {"fetch": false}}"#;
        let config: Config = serde_json::from_str(&eap_config_json(Some(rev), true)).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("eap.tls.revocation") && err.contains("no CRL source"),
            "{err}"
        );

        // OCSP-only does not need a CRL source.
        let rev = r#"{"mode": "ocsp_only", "crl": {"fetch": false}}"#;
        let config: Config = serde_json::from_str(&eap_config_json(Some(rev), true)).unwrap();
        assert!(config.validate().is_ok());
    }

    #[cfg(feature = "revocation")]
    #[test]
    fn revocation_validation_rejects_zero_limits_and_empty_paths() {
        for rev in [
            r#"{"crl": {"fetch_timeout_secs": 0}}"#,
            r#"{"crl": {"cache_ttl_secs": 0}}"#,
            r#"{"crl": {"max_cache_entries": 0}}"#,
            r#"{"crl": {"max_size_bytes": 0}}"#,
            r#"{"crl": {"fetch": false, "static_files": [""]}}"#,
            r#"{"mode": "ocsp_only", "ocsp": {"fetch_timeout_secs": 0}}"#,
            r#"{"mode": "both", "ocsp": {"cache_ttl_secs": 0}}"#,
            r#"{"mode": "prefer_ocsp", "ocsp": {"max_cache_entries": 0}}"#,
            r#"{"mode": "ocsp_only", "ocsp": {"max_response_size_bytes": 0}}"#,
        ] {
            let config: Config = serde_json::from_str(&eap_config_json(Some(rev), true)).unwrap();
            assert!(config.validate().is_err(), "should reject {rev}");
        }
        // The same rules apply to the RadSec block, named as such.
        let json = r#"{
            "secret": "s3cret",
            "radsec": {"cert_path": "c", "key_path": "k", "client_ca_path": "ca",
                       "revocation": {"crl": {"fetch_timeout_secs": 0}}}
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.starts_with("Invalid configuration: radsec.revocation"),
            "{err}"
        );
    }

    #[cfg(not(feature = "revocation"))]
    #[test]
    fn revocation_block_is_rejected_when_the_feature_is_compiled_out() {
        // Fail closed: a config that asks for revocation checking must not
        // start a binary that cannot enforce it.
        let config: Config = serde_json::from_str(&eap_config_json(Some("{}"), true)).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("revocation"), "{err}");
    }

    #[test]
    fn test_socket_addr() {
        let config = Config::default();
        let addr = config.socket_addr().unwrap();
        assert_eq!(addr.port(), 1812);
    }

    #[test]
    fn test_client_parse_network_single_ip() {
        let client = Client {
            address: "192.168.1.1".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        let network = client.parse_network().unwrap();
        assert!(network.contains("192.168.1.1".parse().unwrap()));
        assert!(!network.contains("192.168.1.2".parse().unwrap()));
    }

    #[test]
    fn test_client_parse_network_cidr() {
        let client = Client {
            address: "192.168.1.0/24".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        let network = client.parse_network().unwrap();
        assert!(network.contains("192.168.1.1".parse().unwrap()));
        assert!(network.contains("192.168.1.254".parse().unwrap()));
        assert!(!network.contains("192.168.2.1".parse().unwrap()));
    }

    #[test]
    fn test_client_matches() {
        let client = Client {
            address: "10.0.0.0/8".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        assert!(client.matches("10.1.2.3".parse().unwrap()).unwrap());
        assert!(client.matches("10.255.255.255".parse().unwrap()).unwrap());
        assert!(!client.matches("11.0.0.1".parse().unwrap()).unwrap());
    }

    #[test]
    fn test_client_invalid_address() {
        let client = Client {
            address: "invalid".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        assert!(client.parse_network().is_err());
    }

    #[test]
    fn test_config_find_client() {
        let config = Config {
            clients: vec![
                Client {
                    address: "192.168.1.0/24".to_string(),
                    secret: "secret1".to_string(),
                    name: Some("Network 1".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
                Client {
                    address: "10.0.0.1".to_string(),
                    secret: "secret2".to_string(),
                    name: Some("Single IP".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
            ],
            ..Default::default()
        };

        // Should find matching client
        let client = config.find_client("192.168.1.50".parse().unwrap());
        assert!(client.is_some());
        assert_eq!(client.unwrap().secret, "secret1");

        // Should find exact IP match
        let client = config.find_client("10.0.0.1".parse().unwrap());
        assert!(client.is_some());
        assert_eq!(client.unwrap().secret, "secret2");

        // Should not find non-matching IP
        let client = config.find_client("172.16.0.1".parse().unwrap());
        assert!(client.is_none());
    }

    #[test]
    fn test_find_client_ipv4_mapped_ipv6() {
        // Regression: when the server binds dual-stack `[::]`, IPv4 datagrams arrive
        // with a v4-mapped source (`::ffff:a.b.c.d`). It must still match a v4 client
        // CIDR — otherwise every IPv4 NAS is rejected as unauthorized.
        let config = Config {
            clients: vec![Client {
                address: "10.0.0.0/8".to_string(),
                secret: "secret".to_string(),
                name: Some("v4 net".to_string()),
                enabled: true,
                nas_identifier: None,
            }],
            ..Default::default()
        };

        let mapped: IpAddr = "::ffff:10.0.100.34".parse().unwrap();
        assert!(mapped.is_ipv6(), "test input must be the v4-mapped form");
        assert!(
            config.find_client(mapped).is_some(),
            "v4-mapped IPv6 source must match the v4 client CIDR"
        );
        // And the per-client secret lookup (which routes through find_client) too.
        assert_eq!(config.get_secret_for_client(mapped), b"secret");
    }

    #[test]
    fn test_config_find_client_disabled() {
        let config = Config {
            clients: vec![Client {
                address: "192.168.1.0/24".to_string(),
                secret: "secret1".to_string(),
                name: Some("Network 1".to_string()),
                enabled: false, // Disabled
                nas_identifier: None,
            }],
            ..Default::default()
        };

        // Should not find disabled client
        let client = config.find_client("192.168.1.50".parse().unwrap());
        assert!(client.is_none());
    }

    #[test]
    fn test_config_get_secret_for_client() {
        let config = Config {
            secret: "default_secret".to_string(),
            clients: vec![Client {
                address: "192.168.1.0/24".to_string(),
                secret: "client_secret".to_string(),
                name: Some("Network 1".to_string()),
                enabled: true,
                nas_identifier: None,
            }],
            ..Default::default()
        };

        // Should return client-specific secret
        let secret = config.get_secret_for_client("192.168.1.50".parse().unwrap());
        assert_eq!(secret, b"client_secret");

        // Should return default secret for non-matching IP
        let secret = config.get_secret_for_client("10.0.0.1".parse().unwrap());
        assert_eq!(secret, b"default_secret");
    }

    #[test]
    fn test_config_validation_with_invalid_client_address() {
        let config = Config {
            clients: vec![Client {
                address: "invalid_ip".to_string(),
                secret: "secret".to_string(),
                name: Some("Test".to_string()),
                enabled: true,
                nas_identifier: None,
            }],
            ..Default::default()
        };

        // Should fail validation due to invalid address
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_client_parse_network_ipv6_single() {
        let client = Client {
            address: "::1".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        let network = client.parse_network().unwrap();
        assert!(network.contains("::1".parse().unwrap()));
        assert!(!network.contains("::2".parse().unwrap()));
    }

    #[test]
    fn test_client_parse_network_ipv6_cidr() {
        let client = Client {
            address: "2001:db8::/32".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        let network = client.parse_network().unwrap();
        assert!(network.contains("2001:db8::1".parse().unwrap()));
        assert!(network.contains("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!network.contains("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn test_client_matches_ipv6() {
        let client = Client {
            address: "fe80::/10".to_string(),
            secret: "secret".to_string(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
        };

        assert!(client.matches("fe80::1".parse().unwrap()).unwrap());
        assert!(client.matches("fe80::dead:beef".parse().unwrap()).unwrap());
        assert!(!client.matches("2001:db8::1".parse().unwrap()).unwrap());
    }

    #[test]
    fn test_config_find_client_ipv6() {
        let config = Config {
            clients: vec![
                Client {
                    address: "2001:db8::/32".to_string(),
                    secret: "secret1".to_string(),
                    name: Some("IPv6 Network".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
                Client {
                    address: "::1".to_string(),
                    secret: "secret2".to_string(),
                    name: Some("IPv6 Localhost".to_string()),
                    enabled: true,
                    nas_identifier: None,
                },
            ],
            ..Default::default()
        };

        // Should find matching IPv6 client
        let client = config.find_client("2001:db8::50".parse().unwrap());
        assert!(client.is_some());
        assert_eq!(client.unwrap().secret, "secret1");

        // Should find exact IPv6 match
        let client = config.find_client("::1".parse().unwrap());
        assert!(client.is_some());
        assert_eq!(client.unwrap().secret, "secret2");

        // Should not find non-matching IPv6
        let client = config.find_client("2001:db9::1".parse().unwrap());
        assert!(client.is_none());
    }

    #[test]
    fn test_config_socket_addr_ipv6() {
        let config = Config {
            listen_address: "::1".to_string(),
            listen_port: 1812,
            ..Default::default()
        };

        let addr = config.socket_addr().unwrap();
        assert_eq!(addr.port(), 1812);
        assert!(addr.is_ipv6());
    }

    #[test]
    fn test_expand_env_vars() {
        // SAFETY: This test runs in isolation and sets/removes test-specific environment variables.
        // The variables are cleaned up at the end of the test.
        unsafe {
            env::set_var("TEST_SECRET", "my_secret_value");
            env::set_var("TEST_PORT", "1234");
        }

        let result = expand_env_vars("${TEST_SECRET}").unwrap();
        assert_eq!(result, "my_secret_value");

        let result = expand_env_vars("prefix_${TEST_SECRET}_suffix").unwrap();
        assert_eq!(result, "prefix_my_secret_value_suffix");

        let result = expand_env_vars("port=${TEST_PORT}").unwrap();
        assert_eq!(result, "port=1234");

        // SAFETY: Cleaning up test-specific environment variables
        unsafe {
            env::remove_var("TEST_SECRET");
            env::remove_var("TEST_PORT");
        }
    }

    #[test]
    fn test_expand_env_vars_not_found() {
        let result = expand_env_vars("${NONEXISTENT_VAR}");
        assert!(result.is_err());
        match result {
            Err(ConfigError::EnvVarNotFound(var)) => assert_eq!(var, "NONEXISTENT_VAR"),
            _ => panic!("Expected EnvVarNotFound error"),
        }
    }

    #[test]
    fn test_expand_env_vars_no_expansion() {
        let result = expand_env_vars("plain_text").unwrap();
        assert_eq!(result, "plain_text");

        let result = expand_env_vars("no_vars_here").unwrap();
        assert_eq!(result, "no_vars_here");
    }

    /// Runtime-built password so no credential literal appears in source.
    fn pg_sentinel() -> String {
        ["cfg-pg-sentinel-", &std::process::id().to_string()].concat()
    }

    fn cleartext_pg(password: &str) -> crate::pg_transport::PgConnectionConfig {
        crate::pg_transport::PgConnectionConfig {
            host: "db.example.test".into(),
            password: password.into(),
            allow_cleartext: true,
            ..Default::default()
        }
    }

    #[test]
    fn accounting_database_url_is_refused_without_echoing_it() {
        let pw = pg_sentinel();
        let json = format!(
            r#"{{"secret": "s3cret-for-test", "transport": "udp-insecure",
                "accounting_database_url": "postgresql://radius:{pw}@db/radius"}}"#
        );
        let config: Config = serde_json::from_str(&json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("accounting_database_url is no longer supported"),
            "{err}"
        );
        assert!(err.contains("accounting_database {"), "{err}");
        assert!(!err.contains(&pw), "{err}");
        assert!(!format!("{config:?}").contains(&pw));
        // Never written back out by `to_file`.
        let out = serde_json::to_string(&config).unwrap();
        assert!(!out.contains("accounting_database_url"), "{out}");
    }

    #[test]
    fn postgres_blocks_are_validated_at_load() {
        let pw = pg_sentinel();
        let ok = Config {
            postgres: Some(crate::postgres_auth::PostgresConfig {
                connection: cleartext_pg(&pw),
                ..Default::default()
            }),
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: cleartext_pg(&pw),
                max_connections: 10,
                acquire_timeout_secs: 30,
            }),
            ..Config::default()
        };
        assert!(ok.validate().is_ok());

        // TLS without ca_path, in either block.
        let mut bad = ok.clone();
        if let Some(pg) = bad.postgres.as_mut() {
            pg.connection.allow_cleartext = false;
        }
        let err = bad.validate().unwrap_err().to_string();
        assert!(
            err.contains("postgres.connection.ca_path is required"),
            "{err}"
        );
        assert!(!err.contains(&pw));

        let mut bad = ok.clone();
        if let Some(acct) = bad.accounting_database.as_mut() {
            acct.max_connections = 0;
        }
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.contains("accounting_database.max_connections"), "{err}");

        let mut bad = ok;
        if let Some(pg) = bad.postgres.as_mut() {
            pg.timeout = 0;
        }
        assert!(bad.validate().is_err());
    }

    #[test]
    fn from_file_expands_postgres_passwords() {
        let pid = std::process::id();
        let auth_var = format!("USG_RADIUS_CFG_PG_AUTH_{pid}");
        let acct_var = format!("USG_RADIUS_CFG_PG_ACCT_{pid}");
        let auth_pw = pg_sentinel();
        let acct_pw = [auth_pw.as_str(), "-acct"].concat();
        let config = Config {
            postgres: Some(crate::postgres_auth::PostgresConfig {
                connection: cleartext_pg(&format!("${{{auth_var}}}")),
                ..Default::default()
            }),
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: cleartext_pg(&format!("${{{acct_var}}}")),
                max_connections: 10,
                acquire_timeout_secs: 30,
            }),
            ..Config::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        config.to_file(&path).unwrap();

        // SAFETY: variable names unique to this test and process; removed below.
        unsafe {
            env::set_var(&auth_var, &auth_pw);
            env::set_var(&acct_var, &acct_pw);
        }
        let loaded = Config::from_file(&path);
        // SAFETY: as above.
        unsafe {
            env::remove_var(&auth_var);
            env::remove_var(&acct_var);
        }
        let loaded = loaded.unwrap();
        let pg = loaded.postgres.as_ref().unwrap();
        assert_eq!(pg.connection.password.expose(), auth_pw);
        let acct = loaded.accounting_database.as_ref().unwrap();
        assert_eq!(acct.connection.password.expose(), acct_pw);
        assert!(!format!("{loaded:?}").contains(&auth_pw));

        // An unset variable fails the load.
        assert!(matches!(
            Config::from_file(&path),
            Err(ConfigError::EnvVarNotFound(_))
        ));
    }

    // ---------------------------------------------------------------------
    // QA additions (plan §8 gap analysis).
    // ---------------------------------------------------------------------

    fn qa_write(dir: &tempfile::TempDir, json: &str) -> std::path::PathBuf {
        let path = dir.path().join("config.json");
        std::fs::write(&path, json).unwrap();
        path
    }

    // An old file with both URL keys fails to load (from_file runs validate)
    // with a migration message that never contains either URL.
    #[test]
    fn from_file_refuses_legacy_url_keys() {
        let pw = pg_sentinel();
        let dir = tempfile::tempdir().unwrap();
        for json in [
            format!(
                r#"{{"secret": "s3cret-for-test", "transport": "udp-insecure",
                    "postgres": {{"url": "postgresql://radius:{pw}@db/radius"}}}}"#
            ),
            format!(
                r#"{{"secret": "s3cret-for-test", "transport": "udp-insecure",
                    "accounting_database_url": "postgresql://acct:{pw}@db/radius"}}"#
            ),
        ] {
            let path = qa_write(&dir, &json);
            let err = Config::from_file(&path).unwrap_err();
            let shown = err.to_string();
            assert!(shown.contains("no longer supported"), "{shown}");
            assert!(!shown.contains(&pw), "{shown}");
            assert!(!format!("{err:?}").contains(&pw));
        }
    }

    // `allow_cleartext` + `ca_path` in the accounting block, and a TLS
    // accounting block without `ca_path`, are refused by Config::validate.
    #[test]
    fn accounting_block_fail_closed_rules() {
        let pw = pg_sentinel();
        let mut both = cleartext_pg(&pw);
        both.ca_path = Some("/etc/radius/pg-ca.pem".into());
        let mut no_ca = cleartext_pg(&pw);
        no_ca.allow_cleartext = false;
        for (conn, want) in [
            (both, "mutually exclusive"),
            (no_ca, "accounting_database.connection.ca_path is required"),
        ] {
            let config = Config {
                accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                    connection: conn,
                    max_connections: 10,
                    acquire_timeout_secs: 30,
                }),
                ..Config::default()
            };
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
            assert!(!err.contains(&pw), "{err}");
        }
    }

    // Builds without the TLS bridge refuse a TLS PostgreSQL block at load,
    // in both places, rather than downgrading.
    #[cfg(not(all(feature = "tls", unix)))]
    #[test]
    fn non_tls_build_refuses_tls_postgres_blocks() {
        let pw = pg_sentinel();
        let mut tls = cleartext_pg(&pw);
        tls.allow_cleartext = false;
        tls.ca_path = Some("/etc/radius/pg-ca.pem".into());
        let auth = Config {
            postgres: Some(crate::postgres_auth::PostgresConfig {
                connection: tls.clone(),
                ..Default::default()
            }),
            ..Config::default()
        };
        let acct = Config {
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: tls,
                max_connections: 10,
                acquire_timeout_secs: 30,
            }),
            ..Config::default()
        };
        for config in [auth, acct] {
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("requires the `tls` feature"), "{err}");
        }
    }

    // QA-1: a password supplied through `${VAR}` is not scanned again after
    // substitution, so an environment value that itself contains `${...}`
    // is kept verbatim (and cannot fail the load naming a fragment of it).
    #[test]
    fn qa1_env_supplied_password_is_not_re_expanded() {
        let pid = std::process::id();
        let var = format!("USG_RADIUS_QA1_PW_{pid}");
        let inner = format!("QA1FRAG{pid}");
        let value = format!("pre${{{inner}}}post");
        // SAFETY: variable name unique to this test and process; removed below.
        unsafe { env::set_var(&var, &value) };
        let mut pw = crate::pg_transport::DbPassword::from(format!("${{{var}}}"));
        let r = pw.expand_env();
        // SAFETY: as above.
        unsafe { env::remove_var(&var) };
        match r {
            Ok(()) => assert_eq!(pw.expose(), value),
            Err(e) => panic!("password from the environment re-expanded: {e}"),
        }
    }

    // QA-1/QA-2: a literal password whose `${...}` content is not a variable
    // name (typical generated-password characters) is kept verbatim. A
    // `${NAME}` with an identifier name is the documented reference syntax;
    // when NAME is unset the error names only NAME, never the text around it.
    #[test]
    fn qa1_expansion_error_does_not_echo_password_fragment() {
        let pid = std::process::id();
        // Not identifiers: kept literally, no error.
        for literal in [
            format!("ab${{x+{pid}/=}}cd"),
            format!("ab${{9{pid}}}cd"),
            format!("ab${{}}cd{pid}"),
            format!("ab${{unterminated{pid}"),
            format!("ab${{a-b{pid}}}cd"),
        ] {
            let mut pw = crate::pg_transport::DbPassword::from(literal.clone());
            pw.expand_env().unwrap();
            assert_eq!(pw.expose(), literal);
        }
        // An identifier reference that is unset: only the name is reported.
        let before = format!("QA1PRE{pid}");
        let after = format!("QA1SUF{pid}");
        let name = format!("QA1LIT{pid}");
        let mut pw = crate::pg_transport::DbPassword::from(format!("{before}${{{name}}}{after}"));
        let e = pw.expand_env().unwrap_err();
        let shown = e.to_string();
        assert!(
            matches!(&e, ConfigError::EnvVarNotFound(v) if *v == name),
            "{e}"
        );
        for frag in [&before, &after] {
            assert!(!shown.contains(frag.as_str()), "{shown}");
            assert!(!format!("{e:?}").contains(frag.as_str()), "{e:?}");
        }
    }

    // A self-referential or growing value terminates and is kept verbatim;
    // other secrets that use the helper (client secrets) behave the same.
    #[test]
    fn expand_env_vars_is_single_pass() {
        let pid = std::process::id();
        let selfref = format!("USG_RADIUS_SELFREF_{pid}");
        let grow = format!("USG_RADIUS_GROW_{pid}");
        let other = format!("USG_RADIUS_OTHER_{pid}");
        // SAFETY: variable names unique to this test and process; removed below.
        unsafe {
            env::set_var(&selfref, format!("${{{selfref}}}"));
            env::set_var(&grow, format!("a${{{grow}}}"));
            env::set_var(&other, "v$1${}x");
        }
        let r1 = expand_env_vars(&format!("${{{selfref}}}"));
        let r2 = expand_env_vars(&format!("${{{grow}}}-${{{grow}}}"));
        let r3 = expand_env_vars(&format!("p${{{other}}}${{{other}}}s"));
        // SAFETY: as above.
        unsafe {
            env::remove_var(&selfref);
            env::remove_var(&grow);
            env::remove_var(&other);
        }
        assert_eq!(r1.unwrap(), format!("${{{selfref}}}"));
        assert_eq!(r2.unwrap(), format!("a${{{grow}}}-a${{{grow}}}"));
        assert_eq!(r3.unwrap(), "pv$1${}xv$1${}xs");
        // `$NAME` without braces was never a reference.
        assert_eq!(expand_env_vars("$HOME").unwrap(), "$HOME");
        // Identifier rules.
        assert!(is_env_var_name("_A1"));
        assert!(is_env_var_name("a"));
        assert!(!is_env_var_name(""));
        assert!(!is_env_var_name("1A"));
        assert!(!is_env_var_name("A-B"));
        assert!(!is_env_var_name("A B"));
        assert!(!is_env_var_name("\u{e9}"));
    }
}
