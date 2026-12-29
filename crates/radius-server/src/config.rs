use crate::log_escape::LogEscaped;
use crate::strict_json::{StrictJsonError, UnknownKeys};
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Parse error: {0}")]
    Parse(ParseErrorInfo),
    #[error("Invalid configuration: {0}")]
    Invalid(String),
    /// Keys that no configuration block reads, by path; never a value.
    #[error("Unknown configuration keys: {0}")]
    UnknownKeys(UnknownKeys),
    #[error("Environment variable not found: {0}")]
    EnvVarNotFound(String),
}

/// A value-free summary of a `serde_json` error (CRYPTO-009).
///
/// serde_json's own message can quote the offending scalar, e.g.
/// ``invalid type: integer `123456`, expected a string`` for an unquoted
/// shared secret. Only the error category and the position are kept, so
/// neither `Display` nor `Debug` of a [`ConfigError`] can carry a secret
/// from the file into a log or onto stderr (CLAUDE.md; NIST SP 800-53 SI-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseErrorInfo {
    category: serde_json::error::Category,
    line: usize,
    column: usize,
}

impl ParseErrorInfo {
    /// The serde_json error category.
    pub fn category(&self) -> serde_json::error::Category {
        self.category
    }

    /// 1-based line of the error, or 0 when it has no position.
    pub fn line(&self) -> usize {
        self.line
    }

    /// 1-based column of the error, or 0 when it has no position.
    pub fn column(&self) -> usize {
        self.column
    }
}

impl std::fmt::Display for ParseErrorInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use serde_json::error::Category;
        let what = match self.category {
            Category::Io => "I/O error while reading JSON",
            Category::Syntax => "invalid JSON syntax",
            Category::Data => "a value has the wrong type or is not allowed for its key",
            Category::Eof => "unexpected end of JSON input",
        };
        if self.line == 0 {
            write!(f, "{what}")
        } else {
            write!(f, "{what} at line {}, column {}", self.line, self.column)
        }
    }
}

impl From<&serde_json::Error> for ParseErrorInfo {
    fn from(e: &serde_json::Error) -> Self {
        // The serde_json message is dropped here on purpose (CRYPTO-009).
        // TODO(gap): the field path of a type error is not reported; that
        // needs serde_path_to_error as a direct dependency.
        ParseErrorInfo {
            category: e.classify(),
            line: e.line(),
            column: e.column(),
        }
    }
}

impl From<serde_json::Error> for ConfigError {
    fn from(e: serde_json::Error) -> Self {
        ConfigError::Parse(ParseErrorInfo::from(&e))
    }
}

impl From<StrictJsonError> for ConfigError {
    fn from(e: StrictJsonError) -> Self {
        match e {
            StrictJsonError::UnknownKeys(keys) => ConfigError::UnknownKeys(keys),
            StrictJsonError::Json(e) => e.into(),
        }
    }
}

impl ConfigError {
    /// Whether this error is a missing configuration file (the only case in
    /// which the binary may generate an example, SEC-009).
    pub fn is_not_found(&self) -> bool {
        matches!(self, ConfigError::Io(e) if e.kind() == std::io::ErrorKind::NotFound)
    }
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
///
/// Every value read and the result are wiped on drop. The pieces are
/// collected first and the result allocated once, because a `String` that
/// grows frees its old buffer, partial secret included, unwiped. The process
/// environment itself keeps the values.
pub(crate) fn expand_env_vars(s: &str) -> Result<Zeroizing<String>, ConfigError> {
    enum Piece<'a> {
        Text(&'a str),
        Value(Zeroizing<String>),
    }
    impl Piece<'_> {
        fn as_str(&self) -> &str {
            match self {
                Piece::Text(text) => text,
                Piece::Value(value) => value,
            }
        }
    }

    let mut pieces = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find("${") {
        let (before, from_marker) = rest.split_at(start);
        pieces.push(Piece::Text(before));
        let inner = from_marker.get(2..).unwrap_or_default();
        match inner.find('}') {
            Some(end) if is_env_var_name(inner.get(..end).unwrap_or_default()) => {
                let name = inner.get(..end).unwrap_or_default();
                let value = env::var(name).map(Zeroizing::new).map_err(|e| {
                    // A value that is not UTF-8 comes back inside the error.
                    if let env::VarError::NotUnicode(raw) = e {
                        drop(Zeroizing::new(raw.into_encoded_bytes()));
                    }
                    ConfigError::EnvVarNotFound(name.to_string())
                })?;
                pieces.push(Piece::Value(value));
                rest = inner.get(end + 1..).unwrap_or_default();
            }
            _ => {
                // Not a reference: keep the `${` and continue after it.
                pieces.push(Piece::Text("${"));
                rest = inner;
            }
        }
    }
    pieces.push(Piece::Text(rest));

    let len = pieces.iter().map(|p| p.as_str().len()).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    for piece in &pieces {
        out.push_str(piece.as_str());
    }
    Ok(out)
}

/// [`expand_env_vars`] (single pass; the result is not expanded again) for
/// one secret-bearing key. An unset variable, or a non-empty value that
/// expands to an empty string, is an `Invalid` error naming the key (from
/// `key`) and, for an unset variable, its name: text from the configuration
/// file, never a value. A secret or password is never left empty by
/// expansion.
fn expand_secret_key(
    value: &str,
    key: impl Fn() -> String,
) -> Result<Zeroizing<String>, ConfigError> {
    let expanded = expand_env_vars(value).map_err(|e| match e {
        ConfigError::EnvVarNotFound(name) => {
            ConfigError::Invalid(format!("{}: environment variable {name} is not set", key()))
        }
        other => other,
    })?;
    if expanded.is_empty() && !value.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{}: ${{VAR}} expansion produced an empty value",
            key()
        )));
    }
    Ok(expanded)
}

/// A configured shared secret or user password.
///
/// Held in [`Zeroizing`] so it is wiped when the configuration is dropped.
/// `Debug` never prints it, and there is no `Display` or `Deref`: the value
/// is read only through [`SecretString::expose`], so an unwiped copy is
/// visible in review. Serialisation is transparent (a JSON string), so the
/// configuration syntax and `Config::to_file` are those of a plain string.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(Zeroizing<String>);

// The only field is `Zeroizing`, so dropping the struct wipes all of it.
impl ZeroizeOnDrop for SecretString {}

impl SecretString {
    /// The secret itself. Do not log it, and keep any copy in [`Zeroizing`].
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Whether the secret is the empty string.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The secret as octets. Moves the buffer, so no copy is left behind.
    pub(crate) fn into_bytes(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut *self.0).into_bytes())
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl From<Zeroizing<String>> for SecretString {
    fn from(value: Zeroizing<String>) -> Self {
        SecretString(value)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        SecretString(Zeroizing::new(value))
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        SecretString(Zeroizing::new(value.to_owned()))
    }
}

/// User configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub username: String,
    pub password: SecretString,
    #[serde(default)]
    pub attributes: HashMap<String, String>,
}

/// Client configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    /// Client IP address or network (supports CIDR notation)
    pub address: String,
    /// Shared secret for this client
    pub secret: SecretString,
    /// Optional client name/description
    #[serde(default)]
    pub name: Option<String>,
    /// Enable/disable this client
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Expected NAS-Identifier for this client (if specified, will be validated)
    #[serde(default)]
    pub nas_identifier: Option<String>,
    /// Discard an Access-Request from this client that has no
    /// Message-Authenticator (Blast-RADIUS, CVE-2024-3596). Omitted means
    /// `false`: only requests with EAP-Message need it (RFC 3579 §3.1).
    /// Only for `transport = "udp-insecure"`; refused with `radsec`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_message_authenticator: Option<bool>,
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
        self.secret.expose().as_bytes()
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
///
/// Load it with [`Config::from_file`] or [`Config::from_json`]. Plain serde
/// (`serde_json::from_str::<Config>`) ignores unknown keys, expands no
/// `${VAR}` and validates nothing.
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

    /// Legacy configuration field. UDP clients have explicit per-client secrets.
    #[serde(default)]
    pub secret: SecretString,

    /// List of authorized clients
    #[serde(default)]
    pub clients: Vec<Client>,

    /// List of users for authentication (`auth_backend = "users"` only).
    #[serde(default)]
    pub users: Vec<User>,

    /// The one credential backend the server authenticates against:
    /// `"users"` (the in-memory `users` list, default), `"ldap"` (the `ldap`
    /// block) or `"postgres"` (the `postgres` block). There is no chaining
    /// and no fallback: a backend error is an Access-Reject. Required
    /// whenever an `ldap` or `postgres` block is present.
    #[serde(default)]
    pub auth_backend: AuthBackend,

    /// Enable verbose logging (deprecated: use log_level instead)
    #[serde(default)]
    pub verbose: bool,

    /// Log level: "trace", "debug", "info", "warn", "error" (default: "info")
    #[serde(default)]
    pub log_level: Option<String>,

    /// Audit log file path (JSON format, optional)
    #[serde(default)]
    pub audit_log_path: Option<String>,

    /// The one durable accounting store (RFC 2866 §2): `"memory"` (the
    /// per-pod live view only, not durable; default), `"file"` (the JSON
    /// Lines file at `accounting_log_path`) or `"postgres"` (the
    /// `accounting_database` block). An Accounting-Response is sent only
    /// after the selected store has recorded the event. A store key that is
    /// set but not selected is refused at load.
    #[serde(default)]
    pub accounting_backend: AccountingBackend,

    /// Accounting log file (`accounting_backend = "file"` only): an absolute
    /// path whose parent directory exists and is not writable by group or
    /// others without the sticky bit (0700 recommended). The file is created
    /// 0600, one JSON record per line, and is refused if it is a symlink, not
    /// a regular file, hard-linked, or has group/other permission bits.
    /// Example: "/var/log/radius/accounting/accounting.jsonl"
    #[serde(default)]
    pub accounting_log_path: Option<String>,

    /// PostgreSQL database for accounting storage (`accounting_backend =
    /// "postgres"` only): a `connection` block (TLS with `ca_path`, or the
    /// `allow_cleartext` lab opt-in) plus pool bounds. Validated at load;
    /// `${VAR}` is expanded in its password.
    #[serde(default)]
    pub accounting_database: Option<crate::pg_transport::AccountingDatabaseConfig>,

    /// Removed: the URL form. Kept only so an old configuration fails to
    /// load with a migration message; never serialised or shown.
    #[serde(default, skip_serializing)]
    pub accounting_database_url: Option<crate::pg_transport::LegacyDbUrl>,

    /// Removed: retention runs in PostgreSQL. Kept only so an old
    /// configuration fails to load with a migration message; never
    /// serialised.
    #[serde(default, skip_serializing)]
    pub accounting_retention_days: Option<serde_json::Value>,

    /// Strict RFC 2865 compliance mode (default: true)
    /// When enabled, enforces strict validation of attribute values and types.
    /// Set to false for lenient mode if compatibility with non-compliant clients is needed.
    #[serde(default = "default_strict_rfc_compliance")]
    pub strict_rfc_compliance: bool,

    /// Request cache TTL in seconds (default: 60). Counts from the request; for
    /// a proxied request from its answer, and until then it is remembered.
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

/// Credential backend selector (`auth_backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthBackend {
    /// The in-memory `users` list (`SimpleAuthHandler`).
    #[default]
    Users,
    /// The `ldap` block: search, then a simple Bind as the user over TLS.
    Ldap,
    /// The `postgres` block: PBKDF2-HMAC-SHA-512 verifiers in PostgreSQL.
    Postgres,
}

impl AuthBackend {
    /// The configuration value (`"users"`, `"ldap"`, `"postgres"`).
    pub fn as_str(self) -> &'static str {
        match self {
            AuthBackend::Users => "users",
            AuthBackend::Ldap => "ldap",
            AuthBackend::Postgres => "postgres",
        }
    }
}

impl std::fmt::Display for AuthBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Durable accounting store selector (`accounting_backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountingBackend {
    /// No durable store: the per-pod in-memory live view only.
    #[default]
    Memory,
    /// The JSON Lines file at `accounting_log_path`.
    File,
    /// The `accounting_database` block (PostgreSQL through the TLS bridge).
    Postgres,
}

impl AccountingBackend {
    /// The configuration value (`"memory"`, `"file"`, `"postgres"`).
    pub fn as_str(self) -> &'static str {
        match self {
            AccountingBackend::Memory => "memory",
            AccountingBackend::File => "file",
            AccountingBackend::Postgres => "postgres",
        }
    }
}

impl std::fmt::Display for AccountingBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The only `postgres.password_hash` a configuration file may select:
/// PBKDF2-HMAC-SHA-512 PHC strings (SP 800-132; HMAC-SHA-512 is CNSA 2.0).
/// The library's `PostgresConfig` still accepts the other verifiers for
/// embedders; the binary does not.
pub const POSTGRES_PASSWORD_HASH: &str = "pbkdf2";

/// Prefix of the published placeholder credentials in the shipped
/// configurations (`deploy/base`). `Config::validate` refuses any configured
/// secret or password (shared secrets, user passwords, proxy home-server
/// secrets, `ldap.bind_password`, the PostgreSQL role passwords) that starts
/// with it.
pub const PLACEHOLDER_PREFIX: &str = "CHANGE_ME";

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

/// An explicit management listener configuration. Startup requires mTLS and
/// an IAM-style access policy.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MgmtConfig {
    /// TLS settings for the management listener.
    #[serde(default)]
    pub tls: Option<MgmtTlsConfig>,
    /// Path to the IAM-style access policy JSON.
    #[serde(default)]
    pub access_policy_file: Option<String>,
    /// Accept forwarded identity from the specifically pinned mTLS peer.
    #[serde(default)]
    pub trust_forwarded_identity: bool,
    /// SHA-256 fingerprint (64 hex digits) of the verified forwarding proxy leaf.
    #[serde(default)]
    pub forwarded_identity_proxy_fingerprint: Option<String>,
}

impl MgmtConfig {
    pub(crate) fn validate_listener(&self) -> Result<(), ConfigError> {
        #[cfg(not(all(feature = "observability", feature = "tls")))]
        return Err(ConfigError::Invalid(
            "mgmt.tls requires a build with the observability and tls features".into(),
        ));
        #[cfg(all(feature = "observability", feature = "tls"))]
        {
            if self.trust_forwarded_identity
                && self
                    .forwarded_identity_proxy_fingerprint
                    .as_deref()
                    .is_none_or(|value| {
                        value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
            {
                return Err(ConfigError::Invalid(
                    "mgmt.trust_forwarded_identity requires mgmt.forwarded_identity_proxy_fingerprint"
                        .into(),
                ));
            }
            if self.access_policy_file.as_deref().is_none_or(str::is_empty) {
                return Err(ConfigError::Invalid(
                    "mgmt.access_policy_file is required".into(),
                ));
            }
            if !self.tls.as_ref().is_some_and(|tls| {
                !tls.cert_path.is_empty()
                    && !tls.key_path.is_empty()
                    && tls
                        .client_ca_path
                        .as_deref()
                        .is_some_and(|path| !path.is_empty())
            }) {
                return Err(ConfigError::Invalid(
                    "management requires mgmt.tls cert_path, key_path and client_ca_path".into(),
                ));
            }
            Ok(())
        }
    }

    /// What the access policy can learn about a caller of this listener.
    pub fn context_sources(&self) -> crate::ContextSources {
        crate::ContextSources {
            client_certificate: self
                .tls
                .as_ref()
                .is_some_and(|t| t.client_ca_path.is_some()),
            trust_forwarded_identity: self.trust_forwarded_identity,
        }
    }
}

/// Why a build that serves the management API without the `tls` feature
/// refuses `mgmt.tls`: ignoring it would serve plain HTTP.
#[cfg(all(feature = "observability", not(feature = "tls")))]
pub(crate) const MGMT_TLS_NEEDS_FEATURE: &str = "mgmt.tls is set but this binary was built \
    without the `tls` feature: use a \
    build with the `tls` feature, or remove mgmt.tls";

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
    /// Enable EAP-TLS over TLS 1.3 with a verified OCSP staple.
    #[serde(default)]
    pub server_status: Option<EapServerStatus>,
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
    /// Let peers resume a TLS session (EAP-TLS over TLS 1.3 and 1.2, EAP-TEAP
    /// Phase 1 over TLS 1.3) after its certificate, identity and age were
    /// checked again (RFC 9190 §5.7, RFC 9427 §4). Default true. `false`: a
    /// full handshake every time, and no session is stored or offered.
    #[serde(default = "default_eap_tls_session_resumption")]
    pub tls_session_resumption: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EapServerStatus {
    /// PEM trust anchor that directly issued the EAP-TLS server leaf.
    pub issuer_path: String,
    /// DER OCSP response with nextUpdate for that leaf.
    pub response_path: String,
}

/// Name `eap.tls_session_resumption` if it is why `json` was refused.
/// [`ParseErrorInfo`] carries only a position.
///
/// Every other value is skipped in place, so no secret is copied.
fn eap_resumption_type_error(json: &str) -> Option<ConfigError> {
    #[derive(Deserialize)]
    struct Block<T> {
        #[serde(rename = "eap")]
        _eap: Switch<T>,
    }
    #[derive(Deserialize)]
    struct Switch<T> {
        #[serde(rename = "tls_session_resumption")]
        _value: T,
    }
    let present = serde_json::from_str::<Block<serde::de::IgnoredAny>>(json).is_ok();
    (present && serde_json::from_str::<Block<bool>>(json).is_err()).then(|| {
        ConfigError::Invalid("eap.tls_session_resumption must be true or false".to_string())
    })
}

fn default_eap_tls_session_resumption() -> bool {
    true
}

impl EapConfig {
    pub(crate) fn validate_tls_peer_authentication(&self) -> Result<(), ConfigError> {
        if self.enable_tls
            && (!self.tls.require_client_cert
                || self.tls.ca_path.as_deref().is_none_or(str::is_empty))
        {
            return Err(ConfigError::Invalid(
                "eap.enable_tls requires eap.tls.require_client_cert = true and eap.tls.ca_path"
                    .into(),
            ));
        }
        if self.enable_tls && self.tls.allow_anonymous_identity && self.server_status.is_none() {
            return Err(ConfigError::Invalid(
                "eap.tls.allow_anonymous_identity requires a TLS 1.3 eap.server_status profile"
                    .into(),
            ));
        }
        if let Some(status) = &self.server_status {
            if !self.enable_tls || status.issuer_path.is_empty() || status.response_path.is_empty()
            {
                return Err(ConfigError::Invalid(
                    "eap.server_status requires EAP-TLS and both status paths".into(),
                ));
            }
            if !cfg!(feature = "revocation")
                || !self.tls.revocation.as_ref().is_some_and(|revocation| {
                    revocation.on_error == RevocationFailurePolicy::FailClosed
                })
            {
                return Err(ConfigError::Invalid(
                    "eap.server_status requires the revocation feature and fail-closed eap.tls.revocation".into(),
                ));
            }
        }
        Ok(())
    }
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
    /// CA bundle (PEM) for supplicant certificates. Required with
    /// `require_client_cert`; not used, and nothing is verified, without it.
    #[serde(default)]
    pub ca_path: Option<String>,
    /// Require a supplicant certificate that chains to `ca_path` and names
    /// the user. Default false: the server asks for no certificate, and
    /// EAP-TLS accepts any supplicant under any User-Name, so EAP-TLS
    /// deployments must set it to true. For the EAP-TEAP tunnel false is
    /// usual: the tunnel then authenticates only the server, and the inner
    /// Basic-Password-Auth authenticates the user.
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
/// has been validated against the CA bundle. The handshake waits for every CRL
/// and OCSP request its chain needs, one after another. Each may take up to
/// its `fetch_timeout_secs`, so the waits add up; prefer static CRL files (or
/// short timeouts) where the RADIUS client's own timeout is tight.
///
/// Checks that need the same CRL or OCSP response at the same time share one
/// request, and its failure. Per verifier, at most 32 requests are open at
/// once and at most 64 further checks wait for one of them; one client
/// certificate takes at most 8 of these places. A check that finds no place is
/// refused and the peer rejected, also with `on_error: fail_open`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationConfig {
    /// Which sources to consult. Default `crl_only`.
    #[serde(default)]
    pub mode: RevocationMode,
    /// What to do when the status cannot be determined (CRL/OCSP unreachable,
    /// stale, unparseable, or no source covers the certificate). Default
    /// `fail_closed`: reject the client. Whatever this is set to, a positive
    /// "revoked" answer rejects, and so does a check that is refused because
    /// too many are waiting already, or that waited for a request of another
    /// check which did not end in time.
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
    /// for environments that accept the exposure. Does not apply to a check
    /// refused because too many requests are waiting: that client is rejected.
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
    /// Time limit of one CRL fetch, seconds, from connecting to the end of the
    /// body. Default 5. It must be long enough to download the largest CRL
    /// completely: a slower download gives no status, so `on_error` decides,
    /// and `fail_open` then accepts even a certificate that CRL revokes. The
    /// fetches (and OCSP queries) of one check add up.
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
    /// Time limit of one responder query, seconds, from connecting to the end
    /// of the body. Default 5. A slower response gives no status by OCSP. The
    /// queries (and CRL fetches) of one check add up.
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

pub(crate) fn usable_udp_secret(secret: &[u8]) -> bool {
    !secret.is_empty()
        && secret != b"testing123"
        && !secret.starts_with(PLACEHOLDER_PREFIX.as_bytes())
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
            secret: SecretString::default(),
            clients: vec![],
            users: vec![],
            auth_backend: AuthBackend::Users,
            verbose: false,
            log_level: None,
            audit_log_path: None,
            accounting_backend: AccountingBackend::Memory,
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
    /// Load configuration from a JSON file; see [`Config::from_json`].
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        // The file may hold literal secrets: read it into one wiped buffer,
        // sized from the file length (and wiped if it is not UTF-8, too).
        let mut contents = Zeroizing::new(String::new());
        fs::File::open(path)?.read_to_string(&mut contents)?;
        Self::from_json(&contents)
    }

    /// Load configuration from JSON text: parse, expand, validate.
    ///
    /// An unknown key is refused ([`ConfigError::UnknownKeys`]), so a
    /// misspelled setting never falls back to its default (NIST SP 800-53
    /// CM-6). A key that starts with `_` is a comment, and `$schema` is
    /// allowed at the root. `json` may hold literal secrets: keep it in
    /// [`Zeroizing`].
    ///
    /// Supports environment variable expansion using `${VAR_NAME}` syntax in
    /// every secret-bearing key: the top-level `secret`, `clients[].secret`,
    /// `users[].password`, `proxy.pools[].servers[].secret` (disabled pools
    /// included), `ldap.bind_password`, `postgres.connection.password` and
    /// `accounting_database.connection.password`. Expansion runs before
    /// `validate()`, so an expanded `CHANGE_ME` value is still refused.
    pub fn from_json(json: &str) -> Result<Self, ConfigError> {
        let mut config: Config = crate::strict_json::from_str(json).map_err(|e| match e {
            StrictJsonError::Json(e) => eap_resumption_type_error(json).unwrap_or_else(|| e.into()),
            unknown => unknown.into(),
        })?;

        // Expand environment variables in secrets
        config.secret = expand_env_vars(config.secret.expose())?.into();
        for client in &mut config.clients {
            client.secret = expand_env_vars(client.secret.expose())?.into();
        }
        // SEC-008: user passwords and proxy hop secrets (RFC 2865 §3) are
        // expanded too, so `${VAR}` there is never kept as literal text.
        for (index, user) in config.users.iter_mut().enumerate() {
            user.password = expand_secret_key(user.password.expose(), || {
                format!("users[{index}].password")
            })?
            .into();
        }
        if let Some(proxy) = &mut config.proxy {
            for (p, pool) in proxy.pools.iter_mut().enumerate() {
                for (s, server) in pool.servers.iter_mut().enumerate() {
                    server.secret = expand_secret_key(server.secret.expose(), || {
                        format!("proxy.pools[{p}].servers[{s}].secret")
                    })?
                    .into();
                }
            }
        }
        if let Some(pw) = config.ldap.as_mut().and_then(|l| l.bind_password.as_mut()) {
            pw.expand_env()?;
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

    /// Write this configuration to `path` only if no file exists there
    /// (`create_new`): an existing file, valid or not, is never truncated.
    /// Fails with `ErrorKind::AlreadyExists` in that case.
    pub fn to_new_file<P: AsRef<Path>>(&self, path: P) -> Result<(), ConfigError> {
        let contents = self.to_json()?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        // SEC-011: the operator fills real secrets into this file in place,
        // so it is created owner-only (0600) rather than umask-default.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(&contents)?;
        Ok(())
    }

    /// Save configuration to a JSON file
    pub fn to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), ConfigError> {
        fs::write(path, self.to_json()?)?;
        Ok(())
    }

    /// The configuration as pretty-printed JSON, secrets included, in one
    /// wiped buffer. Serialised twice, the first time only to count, so that
    /// the buffer never grows and frees an unwiped copy.
    fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
        struct Count(usize);
        impl Write for Count {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0 += buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut count = Count(0);
        serde_json::to_writer_pretty(&mut count, self)?;
        let mut json = Zeroizing::new(Vec::with_capacity(count.0));
        serde_json::to_writer_pretty(&mut *json, self)?;
        Ok(json)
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
            .unwrap_or_else(|| self.secret.expose().as_bytes())
    }

    /// Validate security prerequisites before opening any configured listeners.
    pub fn validate_listener_security(&self) -> Result<(), ConfigError> {
        if self.transport == Transport::UdpInsecure {
            self.validate_udp_clients()?;
        }
        if let Some(mgmt) = &self.mgmt {
            mgmt.validate_listener()?;
        }
        if let Some(eap) = &self.eap {
            eap.validate_tls_peer_authentication()?;
        }
        Ok(())
    }

    pub(crate) fn validate_udp_clients(&self) -> Result<(), ConfigError> {
        if !self.clients.iter().any(|client| client.enabled) {
            return Err(ConfigError::Invalid(
                "UDP requires at least one enabled client".into(),
            ));
        }
        for client in self.clients.iter().filter(|client| client.enabled) {
            client.parse_network()?;
            if !usable_udp_secret(client.get_secret()) {
                return Err(ConfigError::Invalid(format!(
                    "UDP client {} requires a non-placeholder secret",
                    client.address
                )));
            }
        }
        Ok(())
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

        // A zero period would panic the task that sweeps the cache.
        if self.request_cache_ttl == Some(0) {
            return Err(ConfigError::Invalid(
                "request_cache_ttl must be at least 1".to_string(),
            ));
        }

        self.validate_no_placeholder_credentials()?;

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
            // RFC 6614 §3.4: TLS protects the integrity of every packet, so
            // the RadSec path does not read the key.
            if self.transport == Transport::Radsec && client.require_message_authenticator.is_some()
            {
                return Err(ConfigError::Invalid(format!(
                    "Client {}: require_message_authenticator is only used with \
                     transport = \"udp-insecure\"",
                    client.address
                )));
            }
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
        // Refused for every accounting_backend, so an operator cannot believe
        // records are still deleted by the server (NIST SP 800-53 AU-9/AU-11).
        if self.accounting_retention_days.is_some() {
            return Err(ConfigError::Invalid(
                "accounting_retention_days is no longer supported: retention runs in PostgreSQL \
                 (set retention_days in radius_accounting_settings as the owner role and \
                 schedule SELECT * FROM radius_accounting_purge() as the retention role, for \
                 example with pg_cron); see docs/docs/backends/POSTGRES_INTEGRATION.md"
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
        self.validate_auth_backend()?;
        self.validate_accounting_backend()?;

        // Proxy: pools, realms and every home server (address, secret,
        // transport, RadSec tls block) are checked here so a bad home server
        // fails at config load rather than at `RadiusServer::new`.
        if let Some(proxy) = &self.proxy {
            proxy
                .validate()
                .map_err(|e| ConfigError::Invalid(format!("proxy: {e}")))?;
        }

        // Validate management API security config. `trust_forwarded_identity`
        // without mTLS is warned about when the listener starts
        // (`start_mgmt_server`): the binary loads the config before it sets up
        // logging, so a warning here is lost.
        if let Some(mgmt) = &self.mgmt {
            // Fail closed: never downgrade a configured TLS listener.
            #[cfg(all(feature = "observability", not(feature = "tls")))]
            if mgmt.tls.is_some() {
                return Err(ConfigError::Invalid(MGMT_TLS_NEEDS_FEATURE.to_string()));
            }
            if let Some(tls) = &mgmt.tls
                && (tls.cert_path.is_empty() || tls.key_path.is_empty())
            {
                return Err(ConfigError::Invalid(
                    "mgmt.tls requires both cert_path and key_path".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Refuse a shared secret, user password, proxy home-server secret, LDAP
    /// bind password or PostgreSQL password still set to a published
    /// placeholder (one starting with [`PLACEHOLDER_PREFIX`], as in
    /// `deploy/base`). Such a value is public, so a server that honours it
    /// accepts anyone who reads the repository (CWE-798, CWE-1188; NIST
    /// SP 800-53 IA-5(1)). Messages name the key, never the value.
    fn validate_no_placeholder_credentials(&self) -> Result<(), ConfigError> {
        let placeholder = |key: String| {
            Err(ConfigError::Invalid(format!(
                "{key} is still a {PLACEHOLDER_PREFIX} placeholder: replace it with a real \
                 value (for example from a Kubernetes Secret or ${{VAR}} expansion) before \
                 starting the server"
            )))
        };
        if self.secret.expose().starts_with(PLACEHOLDER_PREFIX) {
            return placeholder("secret".to_string());
        }
        for client in &self.clients {
            if client.secret.expose().starts_with(PLACEHOLDER_PREFIX) {
                return placeholder(format!("the secret of client {}", client.address));
            }
        }
        for (index, user) in self.users.iter().enumerate() {
            if user.password.expose().starts_with(PLACEHOLDER_PREFIX) {
                return placeholder(format!("users[{index}].password"));
            }
        }
        // Every other credential the server presents or checks: proxy hop
        // secrets (RFC 2865 §3; also used for CoA/Disconnect forwarded to a
        // home server, RFC 5176 §2.3), the LDAP service-account Bind and the
        // PostgreSQL role passwords. Disabled pools and blocks are checked
        // too, so enabling one later cannot activate a public value.
        if let Some(proxy) = &self.proxy {
            for (p, pool) in proxy.pools.iter().enumerate() {
                for (s, server) in pool.servers.iter().enumerate() {
                    if server.secret.expose().starts_with(PLACEHOLDER_PREFIX) {
                        return placeholder(format!(
                            "proxy.pools[{p}].servers[{s}].secret (home server {})",
                            server.address
                        ));
                    }
                }
            }
        }
        if let Some(ldap) = &self.ldap
            && ldap
                .bind_password
                .as_ref()
                .is_some_and(|pw| pw.expose().starts_with(PLACEHOLDER_PREFIX))
        {
            return placeholder("ldap.bind_password".to_string());
        }
        if let Some(pg) = &self.postgres
            && pg
                .connection
                .password
                .expose()
                .starts_with(PLACEHOLDER_PREFIX)
        {
            return placeholder("postgres.connection.password".to_string());
        }
        if let Some(acct) = &self.accounting_database
            && acct
                .connection
                .password
                .expose()
                .starts_with(PLACEHOLDER_PREFIX)
        {
            return placeholder("accounting_database.connection.password".to_string());
        }
        Ok(())
    }

    /// `auth_backend` and the backend blocks (NIST SP 800-53 CM-6/CM-7):
    /// exactly one backend authenticates, and a configuration in which an
    /// operator could believe a directory or database is consulted when it
    /// is not is refused. Messages name keys, never values.
    fn validate_auth_backend(&self) -> Result<(), ConfigError> {
        self.validate_backend_blocks()?;
        self.validate_backend_eap()?;
        if let Some(ldap) = &self.ldap {
            ldap.validate()
                .map_err(|e| ConfigError::Invalid(format!("ldap: {e}")))?;
        }
        if let Some(pg) = &self.postgres {
            validate_postgres_password_hash(pg)?;
        }
        Ok(())
    }

    /// The selected backend has its block, no other backend block is
    /// present, and `users` is only given to the `users` backend.
    fn validate_backend_blocks(&self) -> Result<(), ConfigError> {
        let selected = self.auth_backend;
        for (backend, present) in [
            (AuthBackend::Ldap, self.ldap.is_some()),
            (AuthBackend::Postgres, self.postgres.is_some()),
        ] {
            if selected == backend && !present {
                return Err(ConfigError::Invalid(format!(
                    "auth_backend is \"{backend}\" but no {backend} block is configured: add \
                     the {backend} block or set auth_backend = \"users\""
                )));
            }
            if selected != backend && present {
                let article = if backend == AuthBackend::Ldap {
                    "an"
                } else {
                    "a"
                };
                return Err(ConfigError::Invalid(format!(
                    "{article} {backend} block is set but auth_backend is \"{selected}\": set \
                     auth_backend = \"{backend}\" or remove the {backend} block"
                )));
            }
        }
        if selected != AuthBackend::Users && !self.users.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "users is ignored when auth_backend is \"{selected}\": remove the users list \
                 or set auth_backend = \"users\""
            )));
        }
        Ok(())
    }

    /// `accounting_backend` and the accounting keys (RFC 2866 §2; NIST
    /// SP 800-53 CM-6/CM-7, AU-11): exactly one durable store is selected,
    /// and a store key that is set but not used is refused, so an operator
    /// cannot believe records persist when they do not. Messages name keys,
    /// never values.
    fn validate_accounting_backend(&self) -> Result<(), ConfigError> {
        self.validate_accounting_blocks()?;
        self.validate_accounting_log_path()
    }

    /// The selected store has its key, and no other store key is present.
    fn validate_accounting_blocks(&self) -> Result<(), ConfigError> {
        let selected = self.accounting_backend;
        if selected == AccountingBackend::File && self.accounting_log_path.is_none() {
            return Err(ConfigError::Invalid(
                "accounting_backend is \"file\" but accounting_log_path is not set: set \
                 accounting_log_path to an absolute file path or set accounting_backend = \
                 \"memory\""
                    .to_string(),
            ));
        }
        if selected == AccountingBackend::Postgres && self.accounting_database.is_none() {
            return Err(ConfigError::Invalid(
                "accounting_backend is \"postgres\" but no accounting_database block is \
                 configured: add the accounting_database block or set accounting_backend = \
                 \"memory\""
                    .to_string(),
            ));
        }
        if selected != AccountingBackend::File && self.accounting_log_path.is_some() {
            return Err(ConfigError::Invalid(format!(
                "accounting_log_path is set but accounting_backend is \"{selected}\": set \
                 accounting_backend = \"file\" or remove accounting_log_path"
            )));
        }
        if selected != AccountingBackend::Postgres && self.accounting_database.is_some() {
            return Err(ConfigError::Invalid(format!(
                "an accounting_database block is set but accounting_backend is \"{selected}\": \
                 set accounting_backend = \"postgres\" or remove the accounting_database block"
            )));
        }
        Ok(())
    }

    /// `accounting_log_path` names a file by an absolute path, distinct from
    /// the audit log. The filesystem checks (parent mode, symlinks, file
    /// type and mode) run when the store opens the file at startup.
    fn validate_accounting_log_path(&self) -> Result<(), ConfigError> {
        let Some(path) = &self.accounting_log_path else {
            return Ok(());
        };
        let p = std::path::Path::new(path);
        if !p.is_absolute() || p.file_name().is_none() {
            return Err(ConfigError::Invalid(
                "accounting_log_path must be an absolute path to a file".to_string(),
            ));
        }
        if self.audit_log_path.as_deref() == Some(path.as_str()) {
            return Err(ConfigError::Invalid(
                "accounting_log_path must differ from audit_log_path".to_string(),
            ));
        }
        #[cfg(not(unix))]
        if self.accounting_backend == AccountingBackend::File {
            return Err(ConfigError::Invalid(
                "accounting_backend = \"file\" needs a Unix platform (O_NOFOLLOW)".to_string(),
            ));
        }
        Ok(())
    }

    /// EAP methods the selected backend cannot serve are refused here
    /// rather than failing every conversation at run time.
    fn validate_backend_eap(&self) -> Result<(), ConfigError> {
        let Some(eap) = &self.eap else {
            return Ok(());
        };
        let selected = self.auth_backend;
        // RFC 9930 §3.6.3: Basic-Password-Auth is verified against a stored
        // cleartext password, looked up under the TEAP session lock where no
        // I/O is allowed. A directory (bind only) or a database of PBKDF2
        // verifiers cannot supply one.
        if eap.enable_teap && selected != AuthBackend::Users {
            return Err(ConfigError::Invalid(format!(
                "eap.enable_teap needs auth_backend = \"users\": EAP-TEAP Basic-Password-Auth \
                 needs a stored cleartext password, which the {selected} backend cannot \
                 provide; set eap.enable_teap = false or auth_backend = \"users\""
            )));
        }
        // With an eap block every Access-Request becomes an EAP conversation
        // (no PAP), and EAP-TLS authenticates by certificate without a
        // directory query, so LDAP would never be consulted.
        if selected == AuthBackend::Ldap {
            return Err(ConfigError::Invalid(
                "eap with auth_backend = \"ldap\" is not supported: with an eap block the \
                 server answers every Access-Request with an EAP conversation and never \
                 consults LDAP (EAP-TLS does not query the directory), so LDAP authorization \
                 would be silently absent; remove the eap block, or set auth_backend = \
                 \"users\""
                    .to_string(),
            ));
        }
        // NIST SP 800-53 AC-3, CM-6: EAP-TLS (RFC 5216 §5.3) decides access
        // by the client certificate alone; PostgreSQL would supply attributes
        // only, so a user disabled or removed in the users table would still
        // be accepted. Refused until certificate identities are checked
        // against the table.
        // TODO(gap): EAP-TLS certificate identities are not checked against
        // the PostgreSQL users table (ROADMAP); EAP with postgres is refused.
        if selected == AuthBackend::Postgres {
            return Err(ConfigError::Invalid(
                "eap with auth_backend = \"postgres\" is not supported: with an eap block \
                 EAP-TLS access is decided by the client certificate and PostgreSQL is not \
                 consulted for it, so a user disabled or removed in the PostgreSQL users \
                 table would still be accepted; remove the eap block or set auth_backend = \
                 \"users\" (lifted by the ROADMAP item \"check EAP-TLS certificate \
                 identities against the PostgreSQL users table\")"
                    .to_string(),
            ));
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

    /// Warnings about `require_message_authenticator` (Blast-RADIUS,
    /// CVE-2024-3596): the UDP clients that may send an Access-Request without
    /// a Message-Authenticator, and each `true` that an earlier entry makes
    /// ineffective. `main` shows them: `validate()` runs before tracing is
    /// initialised.
    pub fn message_authenticator_warnings(&self) -> Vec<String> {
        if self.transport == Transport::Radsec {
            return Vec::new();
        }
        // EAP-Message is named because its removal also ends the requirement
        // of RFC 3579 §3.1. Only the request side: every Access reply of this
        // server carries the attribute.
        const EXPOSURE: &str = "A man in the middle can remove the attribute, and EAP-Message \
             with it, and the server still processes the altered request (the request side of \
             Blast-RADIUS, CVE-2024-3596)";
        if self.clients.is_empty() {
            return vec![format!(
                "clients is empty, so no client is required to send a Message-Authenticator. \
                 {EXPOSURE}. List the clients and set \"require_message_authenticator\": true on \
                 each one that sends it in every Access-Request"
            )];
        }
        // `name` is free text from the configuration file (CWE-117).
        let label = |c: &Client| match &c.name {
            Some(name) => format!("{} ({})", LogEscaped(name), c.address),
            None => c.address.clone(),
        };
        let required = |c: &Client| c.require_message_authenticator == Some(true);
        let enabled: Vec<&Client> = self.clients.iter().filter(|c| c.enabled).collect();

        let mut warnings = Vec::new();
        let not_required: Vec<String> = enabled
            .iter()
            .filter(|c| !required(c))
            .map(|c| label(c))
            .collect();
        if !not_required.is_empty() {
            warnings.push(format!(
                "Clients not required to send a Message-Authenticator: {}. {EXPOSURE}. Set \
                 \"require_message_authenticator\": true on each client that sends it in every \
                 Access-Request",
                not_required.join(", ")
            ));
        }
        // `find_client` takes the first match, so an entry inside an earlier
        // one is never used. As there, IPv4 and IPv6 never match each other
        // and an address that does not parse matches nothing.
        let networks: Vec<(&Client, IpNetwork)> = enabled
            .iter()
            .filter_map(|c| Some((*c, c.parse_network().ok()?)))
            .collect();
        for (i, (client, network)) in networks.iter().enumerate() {
            if !required(client) {
                continue;
            }
            let first = networks[..i].iter().find(|(_, earlier)| {
                earlier.prefix() <= network.prefix() && earlier.contains(network.network())
            });
            if let Some((earlier, _)) = first
                && !required(earlier)
            {
                let (client, earlier) = (label(client), label(earlier));
                warnings.push(format!(
                    "\"require_message_authenticator\": true on client {client} has no effect: \
                     the earlier client {earlier} matches all of its addresses and does not \
                     require the attribute. Set the key on {earlier}, or put {client} before it \
                     with a secret of its own"
                ));
            }
        }
        warnings
    }

    /// Create an example configuration file.
    ///
    /// Every shared secret and password is a [`PLACEHOLDER_PREFIX`] value,
    /// so a generated file is refused by `validate()` until the operator
    /// replaces them (SEC-009; CWE-1188, CWE-798; NIST SP 800-53 IA-5(1)):
    /// it can never start a server on published credentials.
    pub fn example() -> Self {
        Config {
            listen_address: "::".to_string(),
            listen_port: 1812,
            accounting_port: AccountingPort::default(),
            secret: format!("{PLACEHOLDER_PREFIX}_shared_secret").into(),
            clients: vec![
                Client {
                    address: "192.168.1.0/24".to_string(),
                    secret: format!("{PLACEHOLDER_PREFIX}_client_secret_1").into(),
                    name: Some("Internal Network".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
                Client {
                    address: "10.0.0.1".to_string(),
                    secret: format!("{PLACEHOLDER_PREFIX}_client_secret_2").into(),
                    name: Some("VPN Gateway".to_string()),
                    enabled: true,
                    nas_identifier: Some("vpn-gateway.example.com".to_string()),
                    require_message_authenticator: None,
                },
                Client {
                    address: "2001:db8::/32".to_string(),
                    secret: format!("{PLACEHOLDER_PREFIX}_client_secret_3").into(),
                    name: Some("IPv6 Network".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
                Client {
                    address: "::1".to_string(),
                    secret: format!("{PLACEHOLDER_PREFIX}_client_secret_4").into(),
                    name: Some("IPv6 Localhost".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
            ],
            users: vec![
                User {
                    username: "admin".to_string(),
                    password: format!("{PLACEHOLDER_PREFIX}_admin_password").into(),
                    attributes: HashMap::new(),
                },
                User {
                    username: "user1".to_string(),
                    password: format!("{PLACEHOLDER_PREFIX}_user1_password").into(),
                    attributes: HashMap::new(),
                },
            ],
            auth_backend: AuthBackend::Users,
            verbose: false,
            log_level: Some("info".to_string()),
            audit_log_path: Some("/var/log/radius/audit.log".to_string()),
            // File accounting: the parent directory is the operator's 0700
            // directory (the deploy's initContainer makes it). PostgreSQL
            // needs a reachable server, a CA bundle and `${VAR}` password
            // expansion, so a generated example would no longer load as-is;
            // see config.example.json.
            accounting_backend: AccountingBackend::File,
            accounting_log_path: Some("/var/log/radius/accounting/accounting.jsonl".to_string()),
            accounting_database: None,
            accounting_database_url: None,
            accounting_retention_days: None,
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

/// Stored-password policy for `auth_backend = "postgres"` loaded from a
/// file: PBKDF2 only (the PHC id and iteration floor are enforced at
/// verify time). bcrypt (Blowfish) and Argon2 (BLAKE2b) are not
/// NIST-approved, PBKDF2-HMAC-SHA-1/-SHA-256 are not CNSA 2.0, and `plain`
/// stores cleartext (SP 800-53 IA-5(1)). The value is not echoed: a
/// mis-pasted verifier could sit in it.
fn validate_postgres_password_hash(
    pg: &crate::postgres_auth::PostgresConfig,
) -> Result<(), ConfigError> {
    if pg.password_hash == POSTGRES_PASSWORD_HASH {
        return Ok(());
    }
    Err(ConfigError::Invalid(
        "postgres.password_hash must be \"pbkdf2\" (PBKDF2-HMAC-SHA-512 PHC strings, \
         $pbkdf2-sha512$i=210000 or more); bcrypt, argon2, plain and the bcrypt default are \
         not accepted"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where [`config_with_random_secrets`] holds each value, in order.
    const SECRET_KEYS: [&str; 7] = [
        "/secret",
        "/clients/0/secret",
        "/users/0/password",
        "/proxy/pools/0/servers/0/secret",
        "/ldap/bind_password",
        "/postgres/connection/password",
        "/accounting_database/connection/password",
    ];

    /// A configuration with a distinct random value in every secret-bearing
    /// key, and those values.
    fn config_with_random_secrets() -> (Config, Vec<String>) {
        use crate::proxy::{HomeServerConfig, HomeServerPoolConfig, ProxyConfig};
        let secrets: Vec<String> = (0..7)
            .map(|_| hex::encode(rand::random::<[u8; 16]>()))
            .collect();
        let config = Config {
            secret: secrets[0].as_str().into(),
            clients: vec![Client {
                address: "192.0.2.1".to_string(),
                secret: secrets[1].as_str().into(),
                name: None,
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
            }],
            users: vec![User {
                username: "u".to_string(),
                password: secrets[2].as_str().into(),
                attributes: HashMap::new(),
            }],
            proxy: Some(ProxyConfig {
                pools: vec![HomeServerPoolConfig {
                    name: "p".to_string(),
                    strategy: Default::default(),
                    servers: vec![HomeServerConfig::udp("192.0.2.9:1812", secrets[3].as_str())],
                }],
                ..Default::default()
            }),
            ldap: Some(crate::ldap_auth::LdapConfig {
                bind_password: Some(secrets[4].as_str().into()),
                ..Default::default()
            }),
            postgres: Some(crate::postgres_auth::PostgresConfig {
                connection: cleartext_pg(&secrets[5]),
                ..Default::default()
            }),
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: cleartext_pg(&secrets[6]),
                max_connections: 1,
                acquire_timeout_secs: 1,
                allow_privileged_role: false,
            }),
            ..Config::default()
        };
        (config, secrets)
    }

    /// No secret of any key appears in the `Debug` form of the
    /// configuration or of a type that holds one.
    #[test]
    fn debug_redacts_every_configured_secret() {
        let (config, secrets) = config_with_random_secrets();
        let server = &config.proxy.as_ref().unwrap().pools[0].servers[0];
        for shown in [
            format!("{config:?}"),
            format!("{config:#?}"),
            format!("{:?}", config.clients[0]),
            format!("{:?}", config.users[0]),
            format!("{server:?}"),
            format!("{:?}", config.secret),
        ] {
            assert!(
                !secrets.iter().any(|s| shown.contains(s.as_str())),
                "Debug printed a secret"
            );
            assert!(shown.contains("<redacted>"), "Debug hides the field");
        }
    }

    /// Every secret is still a plain JSON string under the same key, and
    /// `to_file` / `to_new_file` write what serde_json's pretty printer does.
    #[test]
    fn secrets_serialize_as_plain_strings() {
        let (config, secrets) = config_with_random_secrets();
        let value = serde_json::to_value(&config).unwrap();
        for (key, secret) in SECRET_KEYS.iter().zip(&secrets) {
            let written = value.pointer(key).and_then(|v| v.as_str());
            assert!(written == Some(secret.as_str()), "{key} is not the string");
        }
        let back: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(
            serde_json::to_value(&back).unwrap() == value,
            "a round trip changes the configuration"
        );

        let expected = serde_json::to_string_pretty(&config).unwrap();
        let dir = tempfile::tempdir().unwrap();
        config.to_file(dir.path().join("a.json")).unwrap();
        config.to_new_file(dir.path().join("b.json")).unwrap();
        for name in ["a.json", "b.json"] {
            let written = fs::read_to_string(dir.path().join(name)).unwrap();
            assert!(written == expected, "{name} differs from the JSON form");
        }
    }

    /// Compile-time: every type that holds a configured secret, and every
    /// runtime copy the server keeps of one, wipes on drop.
    #[test]
    fn configured_secrets_zeroize_on_drop() {
        fn assert_zod<T: ZeroizeOnDrop>() {}
        fn zod<T: ZeroizeOnDrop>(_: &T) {}
        assert_zod::<SecretString>();
        assert_zod::<crate::ldap_auth::BindPassword>();
        assert_zod::<crate::pg_transport::DbPassword>();
        assert_zod::<crate::pg_transport::LegacyDbUrl>();

        let (config, secrets) = config_with_random_secrets();
        zod(&expand_env_vars(&secrets[0]).unwrap());
        zod(&config.secret.clone().into_bytes());
        assert!(
            config.secret.clone().into_bytes().as_slice() == secrets[0].as_bytes(),
            "into_bytes changed the secret"
        );
        let server = config.proxy.as_ref().unwrap().pools[0].servers[0].clone();
        zod(&crate::proxy::home_server::HomeServer::new(server)
            .unwrap()
            .secret);
        let runtime = crate::server::ServerConfig::from_config(
            Config {
                secret: secrets[0].as_str().into(),
                ..Config::default()
            },
            std::sync::Arc::new(crate::server::SimpleAuthHandler::new()),
        )
        .unwrap();
        zod(&runtime.secret);
    }

    /// Several references and literals in one value expand in place, in
    /// order; a value that is not UTF-8 counts as unset, as before.
    #[test]
    fn expansion_joins_references_and_literals() {
        let pid = std::process::id();
        let (a, b) = (format!("USG_ZOD_A_{pid}"), format!("USG_ZOD_B_{pid}"));
        let value_a = hex::encode(rand::random::<[u8; 40]>());
        let value_b = hex::encode(rand::random::<[u8; 3]>());
        // SAFETY: variable names unique to this test and process.
        unsafe {
            env::set_var(&a, &value_a);
            env::set_var(&b, &value_b);
        }
        let expanded = expand_env_vars(&format!("x${{{a}}}-${{{b}}}${{{a}}}$${{1}}${{")).unwrap();
        assert!(
            *expanded == format!("x{value_a}-{value_b}{value_a}$${{1}}${{"),
            "expansion differs"
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: as above.
            unsafe { env::set_var(&b, std::ffi::OsStr::from_bytes(&[0xFF, 0xFE])) };
            assert!(matches!(
                expand_env_vars(&format!("${{{b}}}")),
                Err(ConfigError::EnvVarNotFound(name)) if name == b
            ));
        }
        // SAFETY: as above.
        unsafe {
            env::remove_var(&a);
            env::remove_var(&b);
        }
    }

    /// Loads files that between them have every secret key (one per
    /// authentication backend, as `validate` wants), with `value` at
    /// every one of `keys` and a random literal at the others. Returns what
    /// was read at each of `keys`.
    fn load_with_secrets(
        keys: &[&'static str],
        value: &str,
    ) -> Result<Vec<(&'static str, String)>, ConfigError> {
        let shared = config_with_random_secrets().0;
        let literal = hex::encode(rand::random::<[u8; 16]>());
        let mut users = shared.clone();
        (users.ldap, users.postgres, users.accounting_database) = (None, None, None);
        let ldap = with_backend(AuthBackend::Ldap, Some(lab_ldap(&literal)), None);
        let postgres = Config {
            accounting_backend: AccountingBackend::Postgres,
            accounting_database: shared.accounting_database.clone(),
            ..with_backend(
                AuthBackend::Postgres,
                None,
                Some(pbkdf2_pg(cleartext_pg(&literal))),
            )
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.json");
        let mut read = Vec::new();
        for config in [users, ldap, postgres] {
            let mut json = serde_json::to_value(&config).unwrap();
            for &key in keys {
                if let Some(secret) = json.pointer_mut(key).filter(|v| v.is_string()) {
                    *secret = value.into();
                }
            }
            fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
            let loaded = Config::from_file(&path)?;
            loaded.to_file(&path).unwrap();
            let json: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            for &key in keys {
                if let Some(secret) = json.pointer(key).and_then(|v| v.as_str()) {
                    read.push((key, secret.to_string()));
                }
            }
        }
        for &key in keys {
            assert!(read.iter().any(|(k, _)| *k == key), "{key} not covered");
        }
        Ok(read)
    }

    /// A secret with characters that JSON escapes, or that are not ASCII, or
    /// that only look like a reference, is loaded and saved unchanged at every
    /// key.
    #[test]
    fn unusual_secrets_survive_a_load_at_every_key() {
        let random = hex::encode(rand::random::<[u8; 16]>());
        for shape in [
            "\"\\/\u{8}\u{c}\n\r\t\0",
            "\u{e9}\u{4e2d}\u{1f511}",
            "${",
            "${}",
            "${1A}",
            "${A B}",
            "${UNCLOSED",
            "$PLAIN $$ }",
            " ",
        ] {
            let secret = format!("{shape}{random}{shape}");
            for (_, read) in load_with_secrets(&SECRET_KEYS, &secret).unwrap() {
                assert!(read == secret, "a secret changed on load or save");
            }
        }
    }

    /// `${VAR}` in every secret key, with two variables and text between them;
    /// then with one variable unset, and with one that is not UTF-8. Both are
    /// refused, naming the variable only.
    #[test]
    fn references_expand_or_fail_closed_at_every_key() {
        let pid = std::process::id();
        let (a, b) = (format!("USG_QA_ZA_{pid}"), format!("USG_QA_ZB_{pid}"));
        let value_a = hex::encode(rand::random::<[u8; 16]>());
        let value_b = hex::encode(rand::random::<[u8; 16]>());
        let reference = format!("<${{{a}}}|${{{b}}}>");
        // SAFETY: variable names unique to this test and process.
        unsafe {
            env::set_var(&a, &value_a);
            env::set_var(&b, &value_b);
        }
        for (_, read) in load_with_secrets(&SECRET_KEYS, &reference).unwrap() {
            assert!(
                read == format!("<{value_a}|{value_b}>"),
                "a reference was not expanded"
            );
        }

        // One key at a time, so that no key hides behind the first refusal.
        let refused = |case: &str| {
            for key in SECRET_KEYS {
                let Err(error) = load_with_secrets(&[key], &reference) else {
                    panic!("{case}: {key} was accepted");
                };
                let shown = format!("{error} {error:?}");
                assert!(shown.contains(&b), "{case}: {key}: variable not named");
                assert!(
                    !shown.contains(&value_a) && !shown.contains(&value_b),
                    "{case}: {key}: a value is shown"
                );
            }
        };
        // SAFETY: as above.
        unsafe { env::remove_var(&b) };
        refused("unset variable");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = [value_b.as_bytes(), &[0xFF]].concat();
            // SAFETY: as above.
            unsafe { env::set_var(&b, std::ffi::OsStr::from_bytes(&raw)) };
            refused("variable that is not UTF-8");
        }
        // SAFETY: as above.
        unsafe {
            env::remove_var(&a);
            env::remove_var(&b);
        }
    }

    /// A file that is not UTF-8 is still an I/O error, without its contents.
    #[test]
    fn config_file_that_is_not_utf8_is_an_io_error() {
        let secret = hex::encode(rand::random::<[u8; 16]>());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.json");
        let raw = [b"{\"secret\": \"", secret.as_bytes(), b"\xff\"}"].concat();
        fs::write(&path, raw).unwrap();
        let error = Config::from_file(&path).expect_err("not UTF-8");
        assert!(
            matches!(&error, ConfigError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData)
        );
        assert!(
            !format!("{error} {error:?}").contains(&secret),
            "contents shown"
        );
    }

    /// CRYPTO-009: a mistyped secret never reaches the error text.
    #[test]
    fn parse_error_does_not_quote_the_secret_value() {
        let dir = tempfile::tempdir().unwrap();
        let digits = format!("{}{}", 123_456, std::process::id());
        let word = format!("parse-secret-{}", std::process::id());
        let cases = [
            // An unquoted digits-only secret: serde quotes the integer.
            format!("{{\"secret\": {digits}}}"),
            // A string secret in a key that expects a different type.
            format!("{{\"secret\": \"x\", \"listen_port\": \"{word}\"}}"),
            // A string secret where serde reports an unknown enum variant.
            format!("{{\"secret\": \"x\", \"auth_backend\": \"{word}\"}}"),
        ];
        for (i, contents) in cases.iter().enumerate() {
            let path = dir.path().join(format!("c{i}.json"));
            std::fs::write(&path, contents).unwrap();
            let err = Config::from_file(&path).expect_err("must not parse");
            let ConfigError::Parse(info) = &err else {
                panic!("case {i}: expected a parse error, got {err}");
            };
            assert_eq!(info.category(), serde_json::error::Category::Data);
            assert_eq!(info.line(), 1, "case {i}");
            assert!(info.column() > 0, "case {i}");
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains(&digits), "case {i}: {shown}");
            assert!(!shown.contains(&word), "case {i}: {shown}");
            assert!(shown.contains("line 1, column"), "case {i}: {shown}");
        }
    }

    /// SEC-011: the generated example is created owner-only.
    #[cfg(unix)]
    #[test]
    fn to_new_file_creates_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("example.json");
        Config::example().to_new_file(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // create_new: a second write fails and leaves the file alone.
        assert!(Config::example().to_new_file(&path).is_err());
    }

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.listen_port, 1812);
        assert!(config.secret.is_empty());
    }

    #[test]
    fn test_config_validation() {
        let config = Config::default();
        assert!(config.validate().is_ok());
        assert!(config.validate_listener_security().is_err());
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
    fn zero_request_cache_ttl_is_rejected() {
        let with = |request_cache_ttl| Config {
            request_cache_ttl,
            ..Config::default()
        };
        let accepted = with(None).validate().is_ok();
        assert_eq!(with(Some(1)).validate().is_ok(), accepted);
        match with(Some(0)).validate() {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("request_cache_ttl must be"), "{msg}")
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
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
            // validation does not need the expansion `from_file` performs
            // (`tests/shipped_configs.rs` loads the files with it).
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
            // An ldaps:// or StartTLS directory needs the `tls` feature too.
            let needs_ldap_tls = config
                .ldap
                .as_ref()
                .is_some_and(|l| !l.allow_cleartext_bind)
                && !cfg!(feature = "tls");
            if !needs_revocation_feature
                && !needs_tls_feature
                && !needs_pg_tls_bridge
                && !needs_ldap_tls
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

    /// The deploy base's Secret carries a configuration that loads and
    /// validates as shipped: an explicit transport (Config files default to
    /// RadSec, and the base has no radsec block, so without it the server
    /// exits at startup) and an explicit auth_backend.
    #[test]
    fn deploy_base_secret_config_validates() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/base/radius-config.secret.yaml"
        );
        let yaml = fs::read_to_string(path).unwrap();
        let json: String = yaml
            .lines()
            .skip_while(|l| !l.trim_end().ends_with("config.json: |"))
            .skip(1)
            .map(|l| l.strip_prefix("    ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        let raw: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(raw["transport"], "udp-insecure");
        assert_eq!(raw["auth_backend"], "users");
        assert!(raw["_comment"].as_str().unwrap().contains("RadSec"));
        // SEC-001: the base grants nothing. No user ships, so even a NAS
        // holding the shared secret gets only Access-Rejects.
        assert_eq!(raw["users"], serde_json::json!([]));

        // SEC-001: as shipped, the placeholder shared secret is refused, so
        // the pod does not start until the operator supplies a real one...
        let config: Config = serde_json::from_value(raw.clone()).unwrap();
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("placeholder"), "{msg}");
                assert!(!msg.contains(config.secret.expose()), "{msg}");
            }
            other => panic!("the placeholder secret must be refused, got {other:?}"),
        }

        // ...and once it is replaced, the rest of the base validates (Q5:
        // UDP needs no certificates, so the base is otherwise startable).
        let mut config = config;
        let secret = random_test_secret();
        config.secret = secret.clone().into();
        for client in &mut config.clients {
            client.secret = secret.clone().into();
        }
        config.validate().unwrap();
        assert_eq!(config.transport, Transport::UdpInsecure);
        assert!(config.users.is_empty());
    }

    /// Runtime-built shared secret (no credential literal in source).
    fn random_test_secret() -> String {
        ["cfg-test-secret-", &std::process::id().to_string()].concat()
    }

    /// SEC-001: a shared secret or user password that is still a published
    /// `CHANGE_ME` placeholder is refused, naming the key and not the value.
    #[test]
    fn placeholder_credentials_are_refused() {
        let placeholder = [PLACEHOLDER_PREFIX, "_", &std::process::id().to_string()].concat();
        let real = random_test_secret();
        let base = || Config {
            secret: real.clone().into(),
            ..Config::default()
        };

        let mut top = base();
        top.secret = placeholder.clone().into();
        let mut client = base();
        client.clients = vec![Client {
            address: "10.0.0.0/8".to_string(),
            secret: placeholder.clone().into(),
            name: None,
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        }];
        let mut user = base();
        user.users = vec![User {
            username: "u".to_string(),
            password: placeholder.clone().into(),
            attributes: HashMap::new(),
        }];
        for (config, key) in [
            (top, "secret"),
            (client, "client 10.0.0.0/8"),
            (user, "users[0].password"),
        ] {
            match config.validate() {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(msg.contains("placeholder"), "{msg}");
                    assert!(!msg.contains(&placeholder), "{msg}");
                }
                other => panic!("expected a placeholder refusal, got {other:?}"),
            }
        }
        // Only the prefix is refused, not the text anywhere in a value.
        let mut config = base();
        config.secret = ["x", PLACEHOLDER_PREFIX].concat().into();
        config.validate().unwrap();
    }

    /// QA gap 4: the placeholder refusal covers every other secret-bearing
    /// key: a proxy home-server secret (in a disabled proxy, too), the LDAP
    /// bind password and both PostgreSQL role passwords. Each refusal names
    /// the key and never the value; a real value passes the check.
    #[test]
    fn placeholder_refused_in_every_secret_bearing_key() {
        use crate::proxy::{HomeServerConfig, HomeServerPoolConfig, ProxyConfig};

        let placeholder = [PLACEHOLDER_PREFIX, "-", &std::process::id().to_string()].concat();
        let real = random_test_secret();
        let base = || Config {
            secret: real.clone().into(),
            ..Config::default()
        };
        let proxy_with = |secret: &str| ProxyConfig {
            enabled: false,
            pools: vec![HomeServerPoolConfig {
                name: "pool-a".to_string(),
                strategy: Default::default(),
                servers: vec![
                    HomeServerConfig::udp("192.0.2.10:1812".to_string(), real.clone()),
                    HomeServerConfig::udp("192.0.2.11:1812".to_string(), secret.to_string()),
                ],
            }],
            ..ProxyConfig::default()
        };
        let acct_with = |password: &str| crate::pg_transport::AccountingDatabaseConfig {
            connection: cleartext_pg(password),
            max_connections: 10,
            acquire_timeout_secs: 30,
            allow_privileged_role: false,
        };

        let cases: Vec<(Config, &str)> = vec![
            (
                Config {
                    proxy: Some(proxy_with(&placeholder)),
                    ..base()
                },
                "proxy.pools[0].servers[1].secret (home server 192.0.2.11:1812)",
            ),
            (
                with_backend(AuthBackend::Ldap, Some(lab_ldap(&placeholder)), None),
                "ldap.bind_password",
            ),
            (
                with_backend(
                    AuthBackend::Postgres,
                    None,
                    Some(pbkdf2_pg(cleartext_pg(&placeholder))),
                ),
                "postgres.connection.password",
            ),
            (
                Config {
                    accounting_database: Some(acct_with(&placeholder)),
                    ..base()
                },
                "accounting_database.connection.password",
            ),
        ];
        for (mut config, key) in cases {
            config.secret = real.clone().into();
            match config.validate() {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(msg.contains("placeholder"), "{msg}");
                    assert!(!msg.contains(&placeholder), "{msg}");
                }
                other => panic!("expected a placeholder refusal for {key}, got {other:?}"),
            }
        }

        // Controls: the same blocks with real values are not refused by the
        // placeholder check.
        let mut ok = base();
        ok.proxy = Some(proxy_with(&real));
        ok.accounting_database = Some(acct_with(&real));
        ok.validate_no_placeholder_credentials().unwrap();
        let mut ok = with_backend(AuthBackend::Ldap, Some(lab_ldap(&real)), None);
        ok.secret = real.clone().into();
        ok.validate_no_placeholder_credentials().unwrap();
        let mut ok = with_backend(
            AuthBackend::Postgres,
            None,
            Some(pbkdf2_pg(cleartext_pg(&real))),
        );
        ok.secret = real.clone().into();
        ok.validate_no_placeholder_credentials().unwrap();
    }

    /// SEC-008: `from_file` expands `${VAR}` in `users[].password` and
    /// `proxy.pools[].servers[].secret` (disabled pools included) with the
    /// same single-pass expander as the other secrets. An unset variable or
    /// an empty expansion is a load error naming the key and never a value,
    /// and a `CHANGE_ME` value supplied through the variable is still refused.
    #[test]
    fn sec008_user_password_and_home_secret_are_expanded() {
        use crate::proxy::{HomeServerConfig, HomeServerPoolConfig, ProxyConfig};

        let pid = std::process::id();
        let var = format!("USG_RADIUS_SEC008_{pid}");
        let inner = format!("USG_RADIUS_SEC008_INNER_{pid}");
        let reference = format!("${{{var}}}");
        let real = random_test_secret();
        let dir = tempfile::tempdir().unwrap();
        let user_cfg = || Config {
            secret: real.clone().into(),
            users: vec![User {
                username: "u".to_string(),
                password: reference.clone().into(),
                attributes: HashMap::new(),
            }],
            ..Config::default()
        };
        let proxy_cfg = || Config {
            secret: real.clone().into(),
            proxy: Some(ProxyConfig {
                enabled: false,
                pools: vec![HomeServerPoolConfig {
                    name: "pool-a".to_string(),
                    strategy: Default::default(),
                    servers: vec![
                        HomeServerConfig::udp("192.0.2.10:1812".to_string(), real.clone()),
                        HomeServerConfig::udp("192.0.2.11:1812".to_string(), reference.clone()),
                    ],
                }],
                ..ProxyConfig::default()
            }),
            ..Config::default()
        };
        // Load `config` from a file with `var` set to `value` (unset if None).
        let load = |name: &str, config: Config, value: Option<&str>| {
            let path = dir.path().join(format!("{name}.json"));
            config.to_file(&path).unwrap();
            // SAFETY: variable name unique to this test and process; removed below.
            unsafe {
                match value {
                    Some(v) => env::set_var(&var, v),
                    None => env::remove_var(&var),
                }
            }
            let loaded = Config::from_file(&path);
            // SAFETY: as above.
            unsafe { env::remove_var(&var) };
            loaded
        };
        let got = |c: &Config| c.users.first().map(|u| u.password.expose().to_owned());
        let got_home = |c: &Config| {
            c.proxy
                .as_ref()
                .and_then(|p| p.pools.first())
                .and_then(|p| p.servers.get(1))
                .map(|s| s.secret.expose().to_owned())
        };
        type Getter<'a> = &'a dyn Fn(&Config) -> Option<String>;
        let cases: [(&str, &dyn Fn() -> Config, Getter, &str); 2] = [
            ("user", &user_cfg, &got, "users[0].password"),
            (
                "home",
                &proxy_cfg,
                &got_home,
                "proxy.pools[0].servers[1].secret",
            ),
        ];
        for (name, make, get, key) in cases {
            // Expanded to the environment value.
            let loaded = load(name, make(), Some(&real)).unwrap();
            assert!(get(&loaded) == Some(real.clone()), "{key}: not expanded");

            // Single pass: a value that itself holds `${...}` is kept verbatim.
            let nested = format!("x${{{inner}}}y");
            let loaded = load(name, make(), Some(&nested)).unwrap();
            assert!(get(&loaded) == Some(nested.clone()), "{key}: re-expanded");

            // Unset variable: error names the key and variable, no value.
            match load(name, make(), None) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(msg.contains(&var), "{msg}");
                    assert!(msg.contains("not set"), "{msg}");
                }
                Err(e) => panic!("{key}: expected Invalid for an unset variable, got {e}"),
                Ok(_) => panic!("{key}: an unset variable was accepted"),
            }

            // Empty expansion: refused, never an empty secret.
            match load(name, make(), Some("")) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(msg.contains("empty"), "{msg}");
                }
                Err(e) => panic!("{key}: expected Invalid for an empty value, got {e}"),
                Ok(_) => panic!("{key}: an empty expansion was accepted"),
            }

            // CHANGE_ME supplied through the environment: still refused after
            // expansion, and the message does not carry the value.
            let placeholder = [PLACEHOLDER_PREFIX, "_sec008_", &pid.to_string()].concat();
            match load(name, make(), Some(&placeholder)) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(msg.contains("placeholder"), "{msg}");
                    assert!(
                        !msg.contains(&placeholder),
                        "{key}: message echoes the value"
                    );
                }
                Err(e) => panic!("{key}: expected Invalid for a placeholder, got {e}"),
                Ok(_) => panic!("{key}: an expanded placeholder was accepted"),
            }
        }

        // A literal value without a reference is unchanged, and a literal
        // empty user password is not turned into an expansion error.
        assert!(
            *expand_secret_key(&real, || "k".to_string()).unwrap() == real,
            "a literal value is kept"
        );
        assert!(
            expand_secret_key("", || "k".to_string())
                .unwrap()
                .is_empty()
        );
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

    /// Existing files keep loading: the proxy timers are corrected when they
    /// are used, not refused.
    #[test]
    fn extreme_proxy_timers_load() {
        let secret = format!("s-{}", std::process::id());
        let mut base: serde_json::Value = serde_json::from_str(&proxy_config_json(
            &serde_json::json!({"address": "10.0.0.1:1812", "secret": secret}).to_string(),
        ))
        .unwrap();
        base["proxy"]["retry"] = serde_json::json!({});
        let load = |pointer: &str, key: &str, value: u64| {
            let mut json = base.clone();
            json.pointer_mut(pointer).unwrap()[key] = value.into();
            Config::from_json(&json.to_string())
                .unwrap_or_else(|e| panic!("{key} {value}: {e}"))
                .proxy
                .unwrap()
        };
        for value in [0, u64::MAX] {
            assert_eq!(load("/proxy", "cache_ttl", value).cache_ttl, value);
            assert_eq!(load("/proxy", "proxy_timeout", value).proxy_timeout, value);
            let proxy = load("/proxy/retry", "retry_interval", value);
            assert_eq!(proxy.retry.retry_interval, value);
        }
        assert_eq!(load("/proxy/retry", "max_retries", 0).retry.max_retries, 0);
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

    /// A configuration file with one client, `extra` added to its entry, and
    /// `transport` when given.
    fn client_config(transport: Option<&str>, extra: serde_json::Value) -> serde_json::Value {
        let secret = hex::encode(rand::random::<[u8; 16]>());
        let mut client = serde_json::json!({"address": "192.0.2.1", "secret": secret});
        for (key, value) in extra.as_object().unwrap() {
            client[key] = value.clone();
        }
        let mut config = serde_json::json!({"secret": secret, "clients": [client]});
        if let Some(transport) = transport {
            config["transport"] = transport.into();
        }
        config
    }

    #[test]
    fn client_require_message_authenticator_is_a_udp_setting() {
        use serde_json::json;
        const KEY: &str = "require_message_authenticator";

        for (extra, expected) in [
            (json!({}), None),
            (json!({KEY: null}), None),
            (json!({KEY: true}), Some(true)),
            (json!({KEY: false}), Some(false)),
        ] {
            let config: Config =
                serde_json::from_value(client_config(Some("udp-insecure"), extra)).unwrap();
            assert!(config.validate().is_ok(), "{expected:?}");
            let client = &config.clients[0];
            assert_eq!(client.require_message_authenticator, expected);
            let written = serde_json::to_value(client).unwrap();
            assert_eq!(written.get(KEY), expected.map(|v| json!(v)).as_ref());
        }

        // An omitted `transport` is `radsec`.
        for transport in [Some("radsec"), None] {
            for (value, enabled) in [(true, true), (false, true), (true, false)] {
                let case = format!("{transport:?} {value} {enabled}");
                let config: Config = serde_json::from_value(client_config(
                    transport,
                    json!({KEY: value, "enabled": enabled}),
                ))
                .unwrap();
                let err = config.validate().unwrap_err().to_string();
                assert!(
                    err.contains("Client 192.0.2.1: require_message_authenticator is only used"),
                    "{case}"
                );
                assert!(!err.contains(config.clients[0].secret.expose()), "{case}");
            }
            let config: Config =
                serde_json::from_value(client_config(transport, json!({}))).unwrap();
            assert!(config.validate().is_ok(), "{transport:?} without the key");
        }

        for wrong in [json!("true"), json!(1)] {
            let config = client_config(Some("udp-insecure"), json!({KEY: wrong}));
            assert!(serde_json::from_value::<Config>(config).is_err(), "{wrong}");
        }
    }

    #[test]
    fn message_authenticator_warning_names_the_clients() {
        let (mut config, secrets) = config_with_random_secrets();
        config.transport = Transport::UdpInsecure;
        let client = |address: &str, name: Option<&str>, enabled, required| Client {
            address: address.to_string(),
            name: name.map(str::to_string),
            enabled,
            require_message_authenticator: required,
            ..config.clients[0].clone()
        };
        let clients = vec![
            client("192.168.1.0/24", Some("Unset"), true, None),
            client("192.0.2.7", Some("Required"), true, Some(true)),
            client("10.0.0.1", None, true, Some(false)),
            client("192.0.2.8", Some("Disabled"), false, None),
        ];
        config.clients = clients;

        let warnings = config.message_authenticator_warnings();
        assert_eq!(warnings.len(), 1);
        let warning = &warnings[0];
        assert!(warning.starts_with(
            "Clients not required to send a Message-Authenticator: \
             Unset (192.168.1.0/24), 10.0.0.1. A man in the middle"
        ));
        assert!(warning.contains("and EAP-Message with it"));
        assert!(warning.contains("Set \"require_message_authenticator\": true on each client"));
        for absent in ["Required", "192.0.2.7", "Disabled", "192.0.2.8"] {
            assert!(!warning.contains(absent), "{absent} is named");
        }
        assert!(
            !secrets.iter().any(|s| warning.contains(s.as_str())),
            "the warning holds a secret"
        );

        config.transport = Transport::Radsec;
        assert!(config.message_authenticator_warnings().is_empty(), "RadSec");
        config.transport = Transport::UdpInsecure;

        // Only the disabled client is left without the setting.
        for client in &mut config.clients[..3] {
            client.require_message_authenticator = Some(true);
        }
        assert!(
            config.message_authenticator_warnings().is_empty(),
            "all set"
        );

        config.clients.clear();
        let warnings = config.message_authenticator_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].starts_with("clients is empty, so no client is required"));
        config.transport = Transport::Radsec;
        assert!(config.message_authenticator_warnings().is_empty(), "RadSec");
    }

    /// CWE-117: a client name cannot start a line of its own.
    #[test]
    fn message_authenticator_warnings_escape_client_names() {
        let (mut config, _) = config_with_random_secrets();
        config.transport = Transport::UdpInsecure;
        let client = |address: &str, required| Client {
            address: address.to_string(),
            name: Some("a\nWARN\u{1b}[31m\u{202e}b".to_string()),
            enabled: true,
            require_message_authenticator: required,
            ..config.clients[0].clone()
        };
        config.clients = vec![client("10.0.0.0/8", None), client("10.0.0.1", Some(true))];

        // One warning names the client, the other is about the order.
        let warnings = config.message_authenticator_warnings();
        assert_eq!(warnings.len(), 2);
        for warning in warnings {
            assert!(warning.contains(r"a\nWARN\u{1b}[31m\u{202e}b (10.0.0.0/8)"));
            assert!(!warning.contains(['\n', '\u{1b}', '\u{202e}']));
        }
    }

    #[test]
    fn required_message_authenticator_behind_a_wider_client_is_reported() {
        let (mut config, _) = config_with_random_secrets();
        config.transport = Transport::UdpInsecure;
        let template = config.clients[0].clone();
        let client = |address: &str, enabled, required| Client {
            address: address.to_string(),
            name: None,
            enabled,
            require_message_authenticator: required,
            ..template.clone()
        };
        let wide = |required| client("10.0.0.0/8", true, required);
        let narrow = || client("10.0.0.1", true, Some(true));

        for (case, clients, shadowed) in [
            ("shadowed", vec![wide(None), narrow()], true),
            ("explicit false", vec![wide(Some(false)), narrow()], true),
            (
                "same network, host bits set",
                vec![
                    client("10.1.2.3/8", true, None),
                    client("10.0.0.0/8", true, Some(true)),
                ],
                true,
            ),
            ("order reversed", vec![narrow(), wide(None)], false),
            ("earlier also true", vec![wide(Some(true)), narrow()], false),
            (
                "the first match is true",
                vec![
                    wide(Some(true)),
                    client("10.0.0.0/24", true, None),
                    narrow(),
                ],
                false,
            ),
            (
                "earlier disabled",
                vec![client("10.0.0.0/8", false, None), narrow()],
                false,
            ),
            (
                "later disabled",
                vec![wide(None), client("10.0.0.1", false, Some(true))],
                false,
            ),
            (
                "later one is wider",
                vec![
                    client("10.0.0.0/24", true, None),
                    client("10.0.0.0/8", true, Some(true)),
                ],
                false,
            ),
            (
                "IPv6 does not match IPv4",
                vec![client("::/0", true, None), narrow()],
                false,
            ),
            (
                "IPv4 does not match IPv6",
                vec![
                    client("0.0.0.0/0", true, None),
                    client("2001:db8::1", true, Some(true)),
                ],
                false,
            ),
        ] {
            config.clients = clients;
            let warnings: Vec<String> = config
                .message_authenticator_warnings()
                .into_iter()
                .filter(|w| w.contains("has no effect"))
                .collect();
            assert_eq!(warnings.len(), usize::from(shadowed), "{case}");
            for warning in warnings {
                for client in &config.clients {
                    assert!(warning.contains(&client.address), "{case}");
                }
            }
        }

        config.clients = vec![wide(None), narrow()];
        assert!(
            config
                .message_authenticator_warnings()
                .iter()
                .any(|w| w.contains("Set the key on 10.0.0.0/8, or put 10.0.0.1 before it"))
        );
        config.transport = Transport::Radsec;
        assert!(config.message_authenticator_warnings().is_empty(), "RadSec");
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
            assert_eq!(
                prop["type"],
                serde_json::json!(["integer", "null"]),
                "{key}"
            );
            assert_eq!(prop["minimum"], 1, "{key}");
            assert_eq!(prop["default"], default, "{key}");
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

    /// A build that would serve `mgmt.tls` over plain HTTP refuses it; every
    /// build accepts an `mgmt` block without it.
    #[test]
    fn mgmt_tls_needs_the_tls_feature_to_be_served() {
        let validate = |mgmt: &str| {
            let secret = format!("s-{}", std::process::id());
            let json = format!(r#"{{"secret": "{secret}", "mgmt": {mgmt}}}"#);
            serde_json::from_str::<Config>(&json).unwrap().validate()
        };
        for tls in [
            r#"{"tls": {"cert_path": "c", "key_path": "k"}}"#,
            r#"{"tls": {"cert_path": "c", "key_path": "k", "client_ca_path": "ca"}}"#,
        ] {
            let result = validate(tls);
            if cfg!(all(feature = "observability", not(feature = "tls"))) {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("mgmt.tls"), "names the key");
                assert!(err.contains("`tls` feature"), "names the feature");
            } else {
                assert!(result.is_ok());
            }
        }
        assert!(validate("{}").is_ok());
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

    /// Forwarded identity headers are trusted without a client certificate
    /// only when the operator says so.
    #[test]
    fn mgmt_forwarded_identity_is_untrusted_unless_set() {
        let trusts = |mgmt: &str| {
            let json = format!(r#"{{"secret": "s3cret", "mgmt": {mgmt}}}"#);
            let config: Config = serde_json::from_str(&json).unwrap();
            config.mgmt.unwrap().trust_forwarded_identity
        };
        assert!(!trusts("{}"));
        assert!(!trusts(r#"{"access_policy_file": "/p.json"}"#));
        assert!(!trusts(
            r#"{"access_policy_file": "/p.json", "tls": {"cert_path": "c", "key_path": "k"}}"#
        ));
        assert!(!trusts(r#"{"trust_forwarded_identity": false}"#));
        assert!(trusts(r#"{"trust_forwarded_identity": true}"#));
        assert!(!MgmtConfig::default().trust_forwarded_identity);

        let sources = |mgmt: &str| {
            let sources = serde_json::from_str::<MgmtConfig>(mgmt)
                .unwrap()
                .context_sources();
            (sources.client_certificate, sources.trust_forwarded_identity)
        };
        assert_eq!(sources("{}"), (false, false));
        assert_eq!(
            sources(r#"{"tls": {"cert_path": "c", "key_path": "k"}}"#),
            (false, false)
        );
        assert_eq!(
            sources(r#"{"tls": {"cert_path": "c", "key_path": "k", "client_ca_path": "ca"}}"#),
            (true, false)
        );
        assert_eq!(
            sources(r#"{"trust_forwarded_identity": true}"#),
            (false, true)
        );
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
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        };

        let network = client.parse_network().unwrap();
        assert!(network.contains("192.168.1.1".parse().unwrap()));
        assert!(!network.contains("192.168.1.2".parse().unwrap()));
    }

    #[test]
    fn test_client_parse_network_cidr() {
        let client = Client {
            address: "192.168.1.0/24".to_string(),
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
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
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        };

        assert!(client.matches("10.1.2.3".parse().unwrap()).unwrap());
        assert!(client.matches("10.255.255.255".parse().unwrap()).unwrap());
        assert!(!client.matches("11.0.0.1".parse().unwrap()).unwrap());
    }

    #[test]
    fn test_client_invalid_address() {
        let client = Client {
            address: "invalid".to_string(),
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        };

        assert!(client.parse_network().is_err());
    }

    #[test]
    fn test_config_find_client() {
        let config = Config {
            clients: vec![
                Client {
                    address: "192.168.1.0/24".to_string(),
                    secret: "secret1".into(),
                    name: Some("Network 1".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
                Client {
                    address: "10.0.0.1".to_string(),
                    secret: "secret2".into(),
                    name: Some("Single IP".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
            ],
            ..Default::default()
        };

        // Should find matching client
        let client = config.find_client("192.168.1.50".parse().unwrap());
        assert!(client.is_some());
        assert!(
            client.unwrap().secret.expose() == "secret1",
            "a different secret"
        );

        // Should find exact IP match
        let client = config.find_client("10.0.0.1".parse().unwrap());
        assert!(client.is_some());
        assert!(
            client.unwrap().secret.expose() == "secret2",
            "a different secret"
        );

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
                secret: "secret".into(),
                name: Some("v4 net".to_string()),
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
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
                secret: "secret1".into(),
                name: Some("Network 1".to_string()),
                enabled: false, // Disabled
                nas_identifier: None,
                require_message_authenticator: None,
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
            secret: "default_secret".into(),
            clients: vec![Client {
                address: "192.168.1.0/24".to_string(),
                secret: "client_secret".into(),
                name: Some("Network 1".to_string()),
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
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
                secret: "secret".into(),
                name: Some("Test".to_string()),
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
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
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        };

        let network = client.parse_network().unwrap();
        assert!(network.contains("::1".parse().unwrap()));
        assert!(!network.contains("::2".parse().unwrap()));
    }

    #[test]
    fn test_client_parse_network_ipv6_cidr() {
        let client = Client {
            address: "2001:db8::/32".to_string(),
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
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
            secret: "secret".into(),
            name: Some("Test".to_string()),
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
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
                    secret: "secret1".into(),
                    name: Some("IPv6 Network".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
                Client {
                    address: "::1".to_string(),
                    secret: "secret2".into(),
                    name: Some("IPv6 Localhost".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: None,
                },
            ],
            ..Default::default()
        };

        // Should find matching IPv6 client
        let client = config.find_client("2001:db8::50".parse().unwrap());
        assert!(client.is_some());
        assert!(
            client.unwrap().secret.expose() == "secret1",
            "a different secret"
        );

        // Should find exact IPv6 match
        let client = config.find_client("::1".parse().unwrap());
        assert!(client.is_some());
        assert!(
            client.unwrap().secret.expose() == "secret2",
            "a different secret"
        );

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
        assert_eq!(result.as_str(), "my_secret_value");

        let result = expand_env_vars("prefix_${TEST_SECRET}_suffix").unwrap();
        assert_eq!(result.as_str(), "prefix_my_secret_value_suffix");

        let result = expand_env_vars("port=${TEST_PORT}").unwrap();
        assert_eq!(result.as_str(), "port=1234");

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
        assert_eq!(result.as_str(), "plain_text");

        let result = expand_env_vars("no_vars_here").unwrap();
        assert_eq!(result.as_str(), "no_vars_here");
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

    /// A postgres auth block with the only verifier a config file accepts.
    fn pbkdf2_pg(
        connection: crate::pg_transport::PgConnectionConfig,
    ) -> crate::postgres_auth::PostgresConfig {
        crate::postgres_auth::PostgresConfig {
            connection,
            password_hash: POSTGRES_PASSWORD_HASH.to_string(),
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
            auth_backend: AuthBackend::Postgres,
            postgres: Some(pbkdf2_pg(cleartext_pg(&pw))),
            accounting_backend: AccountingBackend::Postgres,
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: cleartext_pg(&pw),
                max_connections: 10,
                acquire_timeout_secs: 30,
                allow_privileged_role: false,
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
            auth_backend: AuthBackend::Postgres,
            postgres: Some(pbkdf2_pg(cleartext_pg(&format!("${{{auth_var}}}")))),
            accounting_backend: AccountingBackend::Postgres,
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: cleartext_pg(&format!("${{{acct_var}}}")),
                max_connections: 10,
                acquire_timeout_secs: 30,
                allow_privileged_role: false,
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
        assert!(
            pg.connection.password.expose() == auth_pw,
            "a different secret"
        );
        let acct = loaded.accounting_database.as_ref().unwrap();
        assert!(
            acct.connection.password.expose() == acct_pw,
            "a different secret"
        );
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
                    allow_privileged_role: false,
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
            auth_backend: AuthBackend::Postgres,
            postgres: Some(pbkdf2_pg(tls.clone())),
            ..Config::default()
        };
        let acct = Config {
            accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                connection: tls,
                max_connections: 10,
                acquire_timeout_secs: 30,
                allow_privileged_role: false,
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
            Ok(()) => assert!(pw.expose() == value, "a different secret"),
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
            assert!(pw.expose() == literal, "a different secret");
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
        assert_eq!(*r1.unwrap(), format!("${{{selfref}}}"));
        assert_eq!(*r2.unwrap(), format!("a${{{grow}}}-a${{{grow}}}"));
        assert_eq!(r3.unwrap().as_str(), "pv$1${}xv$1${}xs");
        // `$NAME` without braces was never a reference.
        assert_eq!(expand_env_vars("$HOME").unwrap().as_str(), "$HOME");
        // Identifier rules.
        assert!(is_env_var_name("_A1"));
        assert!(is_env_var_name("a"));
        assert!(!is_env_var_name(""));
        assert!(!is_env_var_name("1A"));
        assert!(!is_env_var_name("A-B"));
        assert!(!is_env_var_name("A B"));
        assert!(!is_env_var_name("\u{e9}"));
    }

    // ---------------------------------------------------------------------
    // auth_backend selection and the backend refusal rules (plan §3.2).
    // ---------------------------------------------------------------------

    /// Runtime-built secret so no credential literal appears in source.
    fn backend_sentinel(tag: &str) -> String {
        ["cfg-backend-", tag, "-", &std::process::id().to_string()].concat()
    }

    /// A lab LDAP block (cleartext opt-in, so it validates in every build)
    /// whose service password is `bind_password`.
    fn lab_ldap(bind_password: &str) -> crate::ldap_auth::LdapConfig {
        crate::ldap_auth::LdapConfig {
            url: "ldap://127.0.0.1:389".to_string(),
            bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
            bind_password: Some(bind_password.into()),
            allow_cleartext_bind: true,
            ..Default::default()
        }
    }

    fn eap_block(enable_teap: bool) -> EapConfig {
        serde_json::from_str(&format!(
            r#"{{"enable_tls": true, "enable_teap": {enable_teap},
                "tls": {{"cert_path": "/certs/s.crt", "key_path": "/certs/s.key"}}}}"#
        ))
        .unwrap()
    }

    /// `base` with the given backend and blocks; everything else default.
    fn with_backend(
        backend: AuthBackend,
        ldap: Option<crate::ldap_auth::LdapConfig>,
        postgres: Option<crate::postgres_auth::PostgresConfig>,
    ) -> Config {
        Config {
            auth_backend: backend,
            ldap,
            postgres,
            ..Config::default()
        }
    }

    fn invalid(config: &Config) -> String {
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => msg,
            Err(e) => panic!("expected Invalid, got {e}"),
            Ok(()) => panic!("configuration was accepted"),
        }
    }

    #[test]
    fn auth_backend_defaults_to_users() {
        let config: Config = serde_json::from_str(r#"{"secret": "s3cret"}"#).unwrap();
        assert_eq!(config.auth_backend, AuthBackend::Users);
        assert_eq!(Config::default().auth_backend, AuthBackend::Users);
        assert_eq!(Config::example().auth_backend, AuthBackend::Users);
    }

    /// SEC-009: the generated example carries only CHANGE_ME placeholders,
    /// so it is refused until edited; with them replaced it validates.
    /// `to_new_file` never overwrites an existing file.
    #[test]
    fn example_is_refused_until_placeholders_are_replaced() {
        let example = Config::example();
        assert!(example.secret.expose().starts_with(PLACEHOLDER_PREFIX));
        assert!(
            example
                .clients
                .iter()
                .all(|c| c.secret.expose().starts_with(PLACEHOLDER_PREFIX))
        );
        assert!(
            example
                .users
                .iter()
                .all(|u| u.password.expose().starts_with(PLACEHOLDER_PREFIX))
        );
        match example.validate() {
            Err(ConfigError::Invalid(msg)) => assert!(msg.contains("placeholder"), "{msg}"),
            other => panic!("the example must be refused, got {other:?}"),
        }

        let mut edited = Config::example();
        edited.secret = random_test_secret().into();
        for client in &mut edited.clients {
            client.secret = random_test_secret().into();
        }
        for user in &mut edited.users {
            user.password = random_test_secret().into();
        }
        edited.validate().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let original = b"{ not json".to_vec();
        fs::write(&path, &original).unwrap();
        match Config::example().to_new_file(&path) {
            Err(ConfigError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists)
            }
            other => panic!("expected AlreadyExists, got {other:?}"),
        }
        assert_eq!(fs::read(&path).unwrap(), original);

        let missing = dir.path().join("missing.json");
        assert!(Config::from_file(&missing).unwrap_err().is_not_found());
        assert!(!Config::from_file(&path).unwrap_err().is_not_found());
        Config::example().to_new_file(&missing).unwrap();
        assert!(matches!(
            Config::from_file(&missing),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn auth_backend_parses_each_value() {
        for (value, want) in [
            ("users", AuthBackend::Users),
            ("ldap", AuthBackend::Ldap),
            ("postgres", AuthBackend::Postgres),
        ] {
            let config: Config =
                serde_json::from_str(&format!(r#"{{"secret": "s", "auth_backend": "{value}"}}"#))
                    .unwrap();
            assert_eq!(config.auth_backend, want);
            assert_eq!(want.to_string(), value);
            assert_eq!(
                serde_json::to_value(want).unwrap(),
                serde_json::json!(value)
            );
        }
    }

    #[test]
    fn auth_backend_unknown_value_is_refused() {
        for value in ["LDAP", "file", "", "users,ldap"] {
            let r = serde_json::from_str::<Config>(&format!(
                r#"{{"secret": "s", "auth_backend": "{value}"}}"#
            ));
            assert!(r.is_err(), "{value:?} was accepted");
        }
    }

    #[test]
    fn auth_backend_without_its_block_is_refused() {
        for backend in [AuthBackend::Ldap, AuthBackend::Postgres] {
            let msg = invalid(&with_backend(backend, None, None));
            assert!(
                msg.contains(&format!(
                    "auth_backend is \"{backend}\" but no {backend} block is configured"
                )),
                "{msg}"
            );
            assert!(msg.contains("auth_backend = \"users\""), "{msg}");
        }
    }

    #[test]
    fn backend_block_without_selection_is_refused() {
        let pw = backend_sentinel("unselected");
        let ldap_only = with_backend(AuthBackend::Users, Some(lab_ldap(&pw)), None);
        let msg = invalid(&ldap_only);
        assert!(
            msg.contains("an ldap block is set but auth_backend is \"users\""),
            "{msg}"
        );
        assert!(msg.contains("set auth_backend = \"ldap\""), "{msg}");

        let pg_only = with_backend(
            AuthBackend::Ldap,
            Some(lab_ldap(&pw)),
            Some(pbkdf2_pg(cleartext_pg(&pw))),
        );
        let msg = invalid(&pg_only);
        assert!(
            msg.contains("a postgres block is set but auth_backend is \"ldap\""),
            "{msg}"
        );
        assert!(msg.contains("set auth_backend = \"postgres\""), "{msg}");
    }

    #[test]
    fn users_with_directory_backend_is_refused() {
        let pw = backend_sentinel("users");
        let user = User {
            username: "alice".to_string(),
            password: pw.clone().into(),
            attributes: HashMap::new(),
        };
        for config in [
            with_backend(AuthBackend::Ldap, Some(lab_ldap(&pw)), None),
            with_backend(
                AuthBackend::Postgres,
                None,
                Some(pbkdf2_pg(cleartext_pg(&pw))),
            ),
        ] {
            assert!(config.validate().is_ok(), "control: valid without users");
            let config = Config {
                users: vec![user.clone()],
                ..config
            };
            let msg = invalid(&config);
            assert!(
                msg.contains("users is ignored when auth_backend is"),
                "{msg}"
            );
            assert!(msg.contains("remove the users list"), "{msg}");
        }
    }

    #[test]
    fn teap_with_ldap_or_postgres_is_refused() {
        let pw = backend_sentinel("teap");
        for (config, backend) in [
            (
                with_backend(AuthBackend::Ldap, Some(lab_ldap(&pw)), None),
                "ldap",
            ),
            (
                with_backend(
                    AuthBackend::Postgres,
                    None,
                    Some(pbkdf2_pg(cleartext_pg(&pw))),
                ),
                "postgres",
            ),
        ] {
            let config = Config {
                eap: Some(eap_block(true)),
                ..config
            };
            let msg = invalid(&config);
            assert!(
                msg.contains("eap.enable_teap needs auth_backend = \"users\""),
                "{msg}"
            );
            assert!(msg.contains(&format!("the {backend} backend")), "{msg}");
            assert!(msg.contains("set eap.enable_teap = false"), "{msg}");
        }
        // Control: TEAP with the users backend.
        let config = Config {
            eap: Some(eap_block(true)),
            ..Config::default()
        };
        assert!(config.validate().is_ok());
    }

    /// Q3 (orchestrator ruling): with an eap block the server never consults
    /// LDAP, so the combination is refused and the message says why.
    #[test]
    fn eap_with_ldap_is_refused() {
        let pw = backend_sentinel("eap-ldap");
        let config = Config {
            eap: Some(eap_block(false)),
            ..with_backend(AuthBackend::Ldap, Some(lab_ldap(&pw)), None)
        };
        let msg = invalid(&config);
        assert!(
            msg.contains("eap with auth_backend = \"ldap\" is not supported"),
            "{msg}"
        );
        assert!(msg.contains("never consults LDAP"), "{msg}");
        assert!(
            msg.contains("EAP-TLS does not query the directory"),
            "{msg}"
        );
        assert!(msg.contains("silently absent"), "{msg}");
        assert!(msg.contains("remove the eap block"), "{msg}");
        assert!(!msg.contains(&pw));
    }

    /// Round 4 (user decision): EAP-TLS with postgres is refused, since the
    /// database would not authorize certificate identities; the message names
    /// the keys, says why and points to the ROADMAP item that lifts it.
    #[test]
    fn eap_tls_with_postgres_is_refused() {
        let pw = backend_sentinel("eap-pg");
        let config = Config {
            eap: Some(eap_block(false)),
            ..with_backend(
                AuthBackend::Postgres,
                None,
                Some(pbkdf2_pg(cleartext_pg(&pw))),
            )
        };
        let msg = invalid(&config);
        assert!(
            msg.contains("eap with auth_backend = \"postgres\" is not supported"),
            "{msg}"
        );
        assert!(msg.contains("decided by the client certificate"), "{msg}");
        assert!(msg.contains("disabled or removed"), "{msg}");
        assert!(msg.contains("remove the eap block"), "{msg}");
        assert!(
            msg.contains("check EAP-TLS certificate identities against the PostgreSQL users table"),
            "{msg}"
        );
        assert!(!msg.contains(&pw));
    }

    /// Q2: a configuration file accepts only `password_hash = "pbkdf2"`; the
    /// implicit default (bcrypt) and every other value are refused, naming
    /// the key and never the value.
    #[test]
    fn postgres_password_hash_policy() {
        let pw = backend_sentinel("hash");
        let mut pg = pbkdf2_pg(cleartext_pg(&pw));
        let ok = with_backend(AuthBackend::Postgres, None, Some(pg.clone()));
        assert!(ok.validate().is_ok());

        let pasted = ["$pbkdf2-sha256$i=1000$", pw.as_str()].concat();
        for value in [
            "bcrypt".to_string(),
            "argon2".to_string(),
            "plain".to_string(),
            "PBKDF2".to_string(),
            "pbkdf2-sha512".to_string(),
            String::new(),
            pasted.clone(),
        ] {
            pg.password_hash = value;
            let msg = invalid(&with_backend(AuthBackend::Postgres, None, Some(pg.clone())));
            assert!(
                msg.contains("postgres.password_hash must be \"pbkdf2\""),
                "{msg}"
            );
            assert!(!msg.contains(&pw), "{msg}");
        }

        // The block without the key: the library default (bcrypt) is refused.
        let json = format!(
            r#"{{"secret": "s", "auth_backend": "postgres", "postgres": {{"connection":
                {{"host": "db.example.test", "database": "radius", "username": "radius",
                  "password": "{pw}", "allow_cleartext": true}}}}}}"#
        );
        let config: Config = serde_json::from_str(&json).unwrap();
        assert!(invalid(&config).contains("postgres.password_hash"));
    }

    #[test]
    fn ldap_bind_password_expands_env() {
        let pid = std::process::id();
        let var = format!("USG_RADIUS_CFG_LDAP_BIND_{pid}");
        let pw = backend_sentinel("ldap-env");
        let config = with_backend(
            AuthBackend::Ldap,
            Some(lab_ldap(&format!("${{{var}}}"))),
            None,
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        config.to_file(&path).unwrap();

        // SAFETY: variable name unique to this test and process; removed below.
        unsafe { env::set_var(&var, &pw) };
        let loaded = Config::from_file(&path);
        // SAFETY: as above.
        unsafe { env::remove_var(&var) };
        let loaded = loaded.unwrap();
        let ldap = loaded.ldap.as_ref().unwrap();
        assert!(
            ldap.bind_password.as_ref().unwrap().expose() == pw,
            "a different secret"
        );
        assert!(!format!("{loaded:?}").contains(&pw));
    }

    #[test]
    fn ldap_bind_password_missing_var_names_variable_only() {
        let pid = std::process::id();
        let var = format!("USG_RADIUS_CFG_LDAP_UNSET_{pid}");
        let before = backend_sentinel("before");
        let config = with_backend(
            AuthBackend::Ldap,
            Some(lab_ldap(&format!("{before}${{{var}}}"))),
            None,
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        config.to_file(&path).unwrap();
        let err = Config::from_file(&path).unwrap_err();
        assert!(
            matches!(&err, ConfigError::EnvVarNotFound(v) if *v == var),
            "{err}"
        );
        assert!(!err.to_string().contains(&before), "{err}");
        assert!(!format!("{err:?}").contains(&before), "{err:?}");
    }

    /// Every backend refusal names keys only: the bind and database
    /// passwords (runtime sentinels) never appear in a message.
    #[test]
    fn backend_errors_never_echo_secrets() {
        let pw = backend_sentinel("echo");
        let ldap = || Some(lab_ldap(&pw));
        let pg = || Some(pbkdf2_pg(cleartext_pg(&pw)));
        let user = User {
            username: "alice".to_string(),
            password: pw.clone().into(),
            attributes: HashMap::new(),
        };
        let mut bad_hash = pbkdf2_pg(cleartext_pg(&pw));
        bad_hash.password_hash = "plain".to_string();
        let mut bad_ldap = lab_ldap(&pw);
        bad_ldap.timeout = 0;
        let refused = [
            with_backend(AuthBackend::Ldap, None, None),
            with_backend(AuthBackend::Postgres, None, None),
            with_backend(AuthBackend::Users, ldap(), None),
            with_backend(AuthBackend::Users, None, pg()),
            Config {
                users: vec![user],
                ..with_backend(AuthBackend::Ldap, ldap(), None)
            },
            Config {
                eap: Some(eap_block(true)),
                ..with_backend(AuthBackend::Postgres, None, pg())
            },
            Config {
                eap: Some(eap_block(false)),
                ..with_backend(AuthBackend::Ldap, ldap(), None)
            },
            with_backend(AuthBackend::Postgres, None, Some(bad_hash)),
            with_backend(AuthBackend::Ldap, Some(bad_ldap), None),
        ];
        for config in refused {
            let err = config.validate().unwrap_err();
            assert!(!err.to_string().contains(&pw), "{err}");
            assert!(!format!("{err:?}").contains(&pw), "{err:?}");
        }
    }

    // ---------------------------------------------------------------------
    // QA additions: the remaining refused combinations and boundaries.
    // ---------------------------------------------------------------------

    /// Both backend blocks present: refused whichever backend is selected,
    /// naming the block that would be silently ignored.
    #[test]
    fn qa_both_backend_blocks_are_refused_for_every_selection() {
        let pw = backend_sentinel("both");
        for (selected, ignored) in [
            (
                AuthBackend::Users,
                "an ldap block is set but auth_backend is \"users\"",
            ),
            (
                AuthBackend::Ldap,
                "a postgres block is set but auth_backend is \"ldap\"",
            ),
            (
                AuthBackend::Postgres,
                "an ldap block is set but auth_backend is \"postgres\"",
            ),
        ] {
            let config = with_backend(
                selected,
                Some(lab_ldap(&pw)),
                Some(pbkdf2_pg(cleartext_pg(&pw))),
            );
            let msg = invalid(&config);
            assert!(msg.contains(ignored), "{msg}");
            assert!(!msg.contains(&pw));
        }
    }

    /// A postgres block under the default backend (the upgrade case: a file
    /// that loaded before auth_backend existed) is refused, not ignored.
    #[test]
    fn qa_postgres_block_with_default_backend_is_refused() {
        let pw = backend_sentinel("pg-default");
        let json = format!(
            r#"{{"secret": "s", "postgres": {{"password_hash": "pbkdf2", "connection":
                {{"host": "db.example.test", "database": "radius", "username": "radius",
                  "password": "{pw}", "allow_cleartext": true}}}}}}"#
        );
        let config: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(config.auth_backend, AuthBackend::Users);
        let msg = invalid(&config);
        assert!(
            msg.contains("a postgres block is set but auth_backend is \"users\""),
            "{msg}"
        );
        assert!(msg.contains("set auth_backend = \"postgres\""), "{msg}");
        assert!(!msg.contains(&pw));
    }

    /// Controls for the EAP rules: an EAP-TLS-only block is fine with the
    /// users backend, and an empty users list with ldap/postgres is fine.
    #[test]
    fn qa_eap_and_users_controls_are_accepted() {
        let config = Config {
            eap: Some(eap_block(false)),
            ..Config::default()
        };
        assert!(config.validate().is_ok());
        let pw = backend_sentinel("ctl");
        let config = Config {
            users: vec![],
            ..with_backend(AuthBackend::Ldap, Some(lab_ldap(&pw)), None)
        };
        assert!(config.validate().is_ok());
    }

    /// LdapConfig::validate runs inside Config::validate: its refusals are
    /// prefixed "ldap: " and name no secret.
    #[test]
    fn qa_ldap_block_errors_surface_through_config_validate() {
        let pw = backend_sentinel("ldap-rules");
        let mut no_dn = lab_ldap(&pw);
        no_dn.bind_dn = None;
        let mut empty_pw = lab_ldap("");
        empty_pw.bind_dn = Some("cn=svc,dc=example,dc=com".to_string());
        let mut no_tls_verify = lab_ldap(&pw);
        no_tls_verify.verify_tls = false;
        for (ldap, want) in [
            (no_dn, "bind_password is set without bind_dn"),
            (empty_pw, "bind_password is empty"),
            (no_tls_verify, "verify_tls = false is not supported"),
        ] {
            let msg = invalid(&with_backend(AuthBackend::Ldap, Some(ldap), None));
            assert!(msg.starts_with("ldap: "), "{msg}");
            assert!(msg.contains(want), "{msg}");
            assert!(!msg.contains(&pw));
        }
    }

    /// `${VAR}` that expands to an empty string must not become an empty
    /// simple-bind password (RFC 4513 §5.1.2 unauthenticated bind): the
    /// file is refused at load.
    #[test]
    fn qa_ldap_bind_password_env_expanding_to_empty_is_refused() {
        let var = format!("USG_RADIUS_QA_LDAP_EMPTY_{}", std::process::id());
        let config = with_backend(
            AuthBackend::Ldap,
            Some(lab_ldap(&format!("${{{var}}}"))),
            None,
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        config.to_file(&path).unwrap();
        // SAFETY: variable name unique to this test and process; removed below.
        unsafe { env::set_var(&var, "") };
        let loaded = Config::from_file(&path);
        // SAFETY: as above.
        unsafe { env::remove_var(&var) };
        match loaded {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("bind_password is empty"), "{msg}")
            }
            Err(e) => panic!("expected Invalid, got {e}"),
            Ok(_) => panic!("an empty bind password was accepted"),
        }
    }

    /// QA, SEC-001: the placeholder check runs after `${VAR}` expansion, on
    /// the binary's load path. A secret delivered as `${RADIUS_SECRET}` whose
    /// environment value is still a `CHANGE_ME` placeholder is refused, and
    /// so is the deploy base's own config.json loaded from a file. The
    /// message never carries the value.
    #[test]
    fn qa_placeholder_refused_after_env_expansion_and_from_file() {
        let var = format!("USG_RADIUS_QA_PLACEHOLDER_{}", std::process::id());
        let placeholder = [PLACEHOLDER_PREFIX, "_qa_", &std::process::id().to_string()].concat();
        let real = random_test_secret();
        let dir = tempfile::tempdir().unwrap();
        for target in ["secret", "client"] {
            let mut config = Config {
                secret: real.clone().into(),
                ..Config::default()
            };
            let reference = format!("${{{var}}}");
            if target == "secret" {
                config.secret = reference.into();
            } else {
                config.clients = vec![
                    Client {
                        address: "192.0.2.0/24".to_string(),
                        secret: real.clone().into(),
                        name: None,
                        enabled: true,
                        nas_identifier: None,
                        require_message_authenticator: None,
                    },
                    Client {
                        address: "198.51.100.0/24".to_string(),
                        secret: reference.into(),
                        name: None,
                        enabled: false,
                        nas_identifier: None,
                        require_message_authenticator: None,
                    },
                ];
            }
            let path = dir.path().join(format!("{target}.json"));
            config.to_file(&path).unwrap();
            // SAFETY: variable name unique to this test and process; removed below.
            unsafe { env::set_var(&var, &placeholder) };
            let loaded = Config::from_file(&path);
            // SAFETY: as above.
            unsafe { env::remove_var(&var) };
            match loaded {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains("placeholder"), "{msg}");
                    assert!(!msg.contains(&placeholder), "{msg}");
                    if target == "client" {
                        // The second (and disabled) client is checked too.
                        assert!(msg.contains("198.51.100.0/24"), "{msg}");
                    }
                }
                Err(e) => panic!("expected Invalid, got {e}"),
                Ok(_) => {
                    panic!("a placeholder {target} expanded from the environment was accepted")
                }
            }
        }

        // The deploy base as shipped, through `from_file` (`--validate`).
        let yaml = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/base/radius-config.secret.yaml"
        ))
        .unwrap();
        let json: String = yaml
            .lines()
            .skip_while(|l| !l.trim_end().ends_with("config.json: |"))
            .skip(1)
            .map(|l| l.strip_prefix("    ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        let shipped: serde_json::Value = serde_json::from_str(&json).unwrap();
        let shipped_secret = shipped["secret"].as_str().unwrap().to_string();
        assert!(shipped_secret.starts_with(PLACEHOLDER_PREFIX));
        let path = dir.path().join("deploy-base.json");
        fs::write(&path, json).unwrap();
        match Config::from_file(&path) {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains("placeholder"), "{msg}");
                assert!(!msg.contains(&shipped_secret), "{msg}");
            }
            Err(e) => panic!("expected Invalid, got {e}"),
            Ok(_) => panic!("the deploy base loaded with its placeholder secret"),
        }
    }

    // ---------------------------------------------------------------------
    // QA, final run (fix rounds 2-4): boundary and negative cases.
    // ---------------------------------------------------------------------

    /// Load `config` from a fresh file with each `(name, value)` set
    /// (`None` = unset) only for the duration of the load.
    fn qa_load_with_env(
        dir: &tempfile::TempDir,
        file: &str,
        config: &Config,
        vars: &[(&str, Option<&str>)],
    ) -> Result<Config, ConfigError> {
        let path = dir.path().join(format!("{file}.json"));
        config.to_file(&path).unwrap();
        // SAFETY: variable names are unique to the calling test and process;
        // every one is removed again below.
        unsafe {
            for (name, value) in vars {
                match value {
                    Some(v) => env::set_var(name, v),
                    None => env::remove_var(name),
                }
            }
        }
        let loaded = Config::from_file(&path);
        // SAFETY: as above.
        unsafe {
            for (name, _) in vars {
                env::remove_var(name);
            }
        }
        loaded
    }

    /// SEC-008 boundaries: an expansion error names the *right* index (a
    /// later user, a later pool), a value made only of references that all
    /// expand to "" is refused as empty, and text that is not a `${NAME}`
    /// reference (non-identifier, unterminated) stays literal and loads.
    #[test]
    fn qa_final_expansion_names_the_right_index_and_keeps_literals() {
        use crate::proxy::{HomeServerConfig, HomeServerPoolConfig, ProxyConfig};

        let pid = std::process::id();
        let var_a = format!("USG_RADIUS_QAF_A_{pid}");
        let var_b = format!("USG_RADIUS_QAF_B_{pid}");
        let real = random_test_secret();
        let dir = tempfile::tempdir().unwrap();
        let user = |username: &str, password: String| User {
            username: username.to_string(),
            password: password.into(),
            attributes: HashMap::new(),
        };
        let users_cfg = |third: String| Config {
            secret: real.clone().into(),
            users: vec![
                user("u0", real.clone()),
                user("u1", real.clone()),
                user("u2", third),
            ],
            ..Config::default()
        };
        let pools_cfg = |second_pool_secret: String| Config {
            secret: real.clone().into(),
            proxy: Some(ProxyConfig {
                enabled: false,
                pools: vec![
                    HomeServerPoolConfig {
                        name: "pool-a".to_string(),
                        strategy: Default::default(),
                        servers: vec![HomeServerConfig::udp("192.0.2.10:1812", real.clone())],
                    },
                    HomeServerPoolConfig {
                        name: "pool-b".to_string(),
                        strategy: Default::default(),
                        servers: vec![
                            HomeServerConfig::udp("192.0.2.20:1812", real.clone()),
                            HomeServerConfig::udp("192.0.2.21:1812", second_pool_secret),
                        ],
                    },
                ],
                ..ProxyConfig::default()
            }),
            ..Config::default()
        };
        let reference = format!("${{{var_a}}}");
        let both = format!("${{{var_a}}}${{{var_b}}}");

        // Unset variable in users[2] / pools[1].servers[1]: the key names
        // that index, not an earlier one.
        for (file, config, key, wrong) in [
            (
                "u-unset",
                users_cfg(reference.clone()),
                "users[2].password",
                "users[0]",
            ),
            (
                "p-unset",
                pools_cfg(reference.clone()),
                "proxy.pools[1].servers[1].secret",
                "pools[0]",
            ),
        ] {
            match qa_load_with_env(&dir, file, &config, &[(&var_a, None)]) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(!msg.contains(wrong), "{msg}");
                    assert!(msg.contains(&var_a) && msg.contains("not set"), "{msg}");
                }
                other => panic!("{key}: expected Invalid, got {:?}", other.map(|_| ())),
            }
        }

        // Two references, both set to "": the whole value expands to "" and
        // is refused (never an empty secret or password).
        for (file, config, key) in [
            ("u-empty2", users_cfg(both.clone()), "users[2].password"),
            (
                "p-empty2",
                pools_cfg(both.clone()),
                "proxy.pools[1].servers[1].secret",
            ),
        ] {
            match qa_load_with_env(
                &dir,
                file,
                &config,
                &[(&var_a, Some("")), (&var_b, Some(""))],
            ) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key) && msg.contains("empty"), "{msg}");
                }
                other => panic!("{key}: expected Invalid, got {:?}", other.map(|_| ())),
            }
        }

        // A CHANGE_ME placeholder delivered through the environment into the
        // second pool is refused naming that pool and server, not the value.
        let placeholder = [PLACEHOLDER_PREFIX, "_qaf_", &pid.to_string()].concat();
        match qa_load_with_env(
            &dir,
            "p-placeholder",
            &pools_cfg(reference.clone()),
            &[(&var_a, Some(&placeholder))],
        ) {
            Err(ConfigError::Invalid(msg)) => {
                assert!(
                    msg.contains("proxy.pools[1].servers[1].secret (home server 192.0.2.21:1812)"),
                    "{msg}"
                );
                assert!(!msg.contains(&placeholder), "{msg}");
            }
            other => panic!(
                "expected a placeholder refusal, got {:?}",
                other.map(|_| ())
            ),
        }

        // Not a reference: `${1X}` (not an identifier) and an unterminated
        // `${NAME` are literal text and load unchanged, with no variable set.
        for literal in [
            format!("{real}${{1X}}"),
            format!("{real}${{{var_a}"),
            format!("{real}$${{}}"),
        ] {
            let loaded = qa_load_with_env(
                &dir,
                "u-literal",
                &users_cfg(literal.clone()),
                &[(&var_a, None)],
            )
            .unwrap_or_else(|e| panic!("literal password refused: {e}"));
            assert!(
                loaded.users[2].password.expose() == literal,
                "literal password kept"
            );
            let loaded = qa_load_with_env(
                &dir,
                "p-literal",
                &pools_cfg(literal.clone()),
                &[(&var_a, None)],
            )
            .unwrap_or_else(|e| panic!("literal home secret refused: {e}"));
            assert!(
                loaded.proxy.as_ref().unwrap().pools[1].servers[1]
                    .secret
                    .expose()
                    == literal,
                "literal home secret kept"
            );
        }
    }

    /// CHANGE_ME in every secret-bearing key, through the binary's load path:
    /// `ldap.bind_password`, `postgres.connection.password` and
    /// `accounting_database.connection.password` set to `${VAR}` whose
    /// environment value is a placeholder are refused after expansion, the
    /// message naming the key and never the value.
    #[test]
    fn qa_final_placeholder_through_env_in_backend_passwords() {
        let pid = std::process::id();
        let var = format!("USG_RADIUS_QAF_BACKEND_{pid}");
        let reference = format!("${{{var}}}");
        let placeholder = [PLACEHOLDER_PREFIX, "_qaf_backend_", &pid.to_string()].concat();
        let real = random_test_secret();
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                "ldap",
                Config {
                    secret: real.clone().into(),
                    ..with_backend(AuthBackend::Ldap, Some(lab_ldap(&reference)), None)
                },
                "ldap.bind_password",
            ),
            (
                "pg",
                Config {
                    secret: real.clone().into(),
                    ..with_backend(
                        AuthBackend::Postgres,
                        None,
                        Some(pbkdf2_pg(cleartext_pg(&reference))),
                    )
                },
                "postgres.connection.password",
            ),
            (
                "acct",
                Config {
                    secret: real.clone().into(),
                    accounting_backend: AccountingBackend::Postgres,
                    accounting_database: Some(crate::pg_transport::AccountingDatabaseConfig {
                        connection: cleartext_pg(&reference),
                        max_connections: 10,
                        acquire_timeout_secs: 30,
                        allow_privileged_role: false,
                    }),
                    ..Config::default()
                },
                "accounting_database.connection.password",
            ),
        ];
        for (file, config, key) in cases {
            match qa_load_with_env(&dir, file, &config, &[(&var, Some(&placeholder))]) {
                Err(ConfigError::Invalid(msg)) => {
                    assert!(msg.contains(key), "{msg}");
                    assert!(msg.contains("placeholder"), "{msg}");
                    assert!(
                        !msg.contains(&placeholder),
                        "{key}: message echoes the value"
                    );
                }
                other => panic!("{key}: expected Invalid, got {:?}", other.map(|_| ())),
            }
            // Control: a real value through the same reference loads.
            qa_load_with_env(&dir, file, &config, &[(&var, Some(&real))])
                .unwrap_or_else(|e| panic!("{key}: a real value was refused: {e}"));
        }
    }

    /// Round 4: EAP with postgres is refused for every eap block that
    /// validates on its own (TLS only, TEAP only, both); with TEAP on, the
    /// TEAP rule fires first. A method-less block is refused earlier by its
    /// own rule. The users backend and postgres without eap are controls.
    #[test]
    fn qa_final_eap_with_postgres_refused_for_any_eap_block() {
        let pw = backend_sentinel("qaf-eap-pg");
        let block = |tls: bool, teap: bool| -> EapConfig {
            serde_json::from_str(&format!(
                r#"{{"enable_tls": {tls}, "enable_teap": {teap},
                    "tls": {{"cert_path": "/certs/s.crt", "key_path": "/certs/s.key"}}}}"#
            ))
            .unwrap()
        };
        let pg = || {
            with_backend(
                AuthBackend::Postgres,
                None,
                Some(pbkdf2_pg(cleartext_pg(&pw))),
            )
        };
        for (tls, teap, want) in [
            (
                true,
                false,
                "eap with auth_backend = \"postgres\" is not supported",
            ),
            (
                false,
                true,
                "eap.enable_teap needs auth_backend = \"users\"",
            ),
            (true, true, "eap.enable_teap needs auth_backend = \"users\""),
        ] {
            let msg = invalid(&Config {
                eap: Some(block(tls, teap)),
                ..pg()
            });
            assert!(msg.contains(want), "tls={tls} teap={teap}: {msg}");
            assert!(!msg.contains(&pw));
            // Control: the same block with the users backend validates.
            let users = Config {
                eap: Some(block(tls, teap)),
                ..Config::default()
            };
            assert!(users.validate().is_ok(), "tls={tls} teap={teap}");
        }
        // A method-less block is refused by its own rule before the backend.
        let msg = invalid(&Config {
            eap: Some(block(false, false)),
            ..pg()
        });
        assert!(msg.contains("enable at least one EAP method"), "{msg}");
        // Postgres without an eap block is accepted.
        assert!(pg().validate().is_ok());
    }

    /// QA (round 5): CRYPTO-009 holds for nested secret keys, for non-string
    /// scalar types and for the Syntax and Eof categories, and the error
    /// keeps the line of the offending value (multi-line file).
    #[test]
    fn qa_r5_parse_error_value_free_for_nested_keys_and_all_categories() {
        use serde_json::error::Category;
        let dir = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        let int = format!("{}{}", 987_654, pid);
        let float = format!("{}{}.25", 4_321, pid);
        let word = format!("qa-r5-secret-{pid}");
        let cases: Vec<(&str, String, String, Category, usize)> = vec![
            // clients[0].secret as an unquoted integer, on line 3.
            (
                "client-int",
                format!(
                    "{{\n\"secret\": \"x\",\n\"clients\": [{{\"address\": \"192.0.2.1\", \"secret\": {int}}}]\n}}"
                ),
                int.clone(),
                Category::Data,
                3,
            ),
            // users[0].password as a float, on line 2.
            (
                "user-float",
                format!(
                    "{{\"secret\": \"x\",\n\"users\": [{{\"username\": \"u\", \"password\": {float}}}]}}"
                ),
                float.clone(),
                Category::Data,
                2,
            ),
            // A syntax error right after a string secret (missing comma).
            (
                "syntax",
                format!("{{\"secret\": \"{word}\" \"listen_port\": 1812}}"),
                word.clone(),
                Category::Syntax,
                1,
            ),
            // Truncated file in the middle of the secret string.
            (
                "eof",
                format!("{{\"secret\": \"{word}"),
                word.clone(),
                Category::Eof,
                1,
            ),
        ];
        for (name, contents, value, category, line) in cases {
            let path = dir.path().join(format!("{name}.json"));
            std::fs::write(&path, &contents).unwrap();
            let err = Config::from_file(&path).expect_err(name);
            let ConfigError::Parse(info) = &err else {
                panic!("{name}: expected a parse error, got {err}");
            };
            assert_eq!(info.category(), category, "{name}");
            assert_eq!(info.line(), line, "{name}");
            let shown = format!("{err} {err:?} {info} {info:?}");
            assert!(!shown.contains(&value), "{name}: {shown}");
            // Not even a prefix of the value (serde could truncate).
            assert!(!shown.contains(&value[..6]), "{name}: {shown}");
            assert!(
                shown.contains(&format!("at line {line}, column")),
                "{name}: {shown}"
            );
        }
        // Control: the same nested integer secret quoted as a string parses.
        let ok = dir.path().join("ok.json");
        std::fs::write(
            &ok,
            format!(
                "{{\"secret\": \"{word}\", \"clients\": [{{\"address\": \"192.0.2.1\", \"secret\": \"{int}\"}}]}}"
            ),
        )
        .unwrap();
        assert!(Config::from_file(&ok).is_ok());
        // A position-less error prints the category text only.
        let bare = ParseErrorInfo {
            category: Category::Data,
            line: 0,
            column: 0,
        };
        assert_eq!(
            bare.to_string(),
            "a value has the wrong type or is not allowed for its key"
        );
    }

    // --- accounting_backend (RFC 2866 §2; plan §3.2) ---

    fn acct_config(backend: AccountingBackend, log_path: Option<&str>, database: bool) -> Config {
        Config {
            secret: random_test_secret().into(),
            accounting_backend: backend,
            accounting_log_path: log_path.map(str::to_string),
            accounting_database: database.then(|| crate::pg_transport::AccountingDatabaseConfig {
                connection: cleartext_pg(&pg_sentinel()),
                max_connections: 4,
                acquire_timeout_secs: 3,
                allow_privileged_role: false,
            }),
            ..Config::default()
        }
    }

    fn acct_refusal(config: &Config) -> String {
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => msg,
            Err(_) => panic!("expected Invalid, got another error"),
            Ok(()) => panic!("expected a refusal"),
        }
    }

    const ACCT_FILE: &str = "/var/log/radius/accounting/accounting.jsonl";

    #[test]
    fn accounting_backend_defaults_to_memory() {
        assert_eq!(
            Config::default().accounting_backend,
            AccountingBackend::Memory
        );
        let parsed: Config = serde_json::from_str(r#"{"secret":"s"}"#).unwrap();
        assert_eq!(parsed.accounting_backend, AccountingBackend::Memory);
    }

    #[test]
    fn accounting_backend_parses_each_value() {
        for (value, want) in [
            ("memory", AccountingBackend::Memory),
            ("file", AccountingBackend::File),
            ("postgres", AccountingBackend::Postgres),
        ] {
            let json = format!(r#"{{"secret":"s","accounting_backend":"{value}"}}"#);
            let parsed: Config = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.accounting_backend, want);
            assert_eq!(want.as_str(), value);
            assert_eq!(want.to_string(), value);
            assert_eq!(serde_json::to_value(want).unwrap(), value);
        }
    }

    #[test]
    fn accounting_backend_unknown_value_is_refused() {
        for value in ["sql", "File", "ldap", ""] {
            let json = format!(r#"{{"secret":"s","accounting_backend":"{value}"}}"#);
            assert!(serde_json::from_str::<Config>(&json).is_err(), "{value}");
        }
    }

    #[test]
    fn accounting_file_without_log_path_is_refused() {
        let msg = acct_refusal(&acct_config(AccountingBackend::File, None, false));
        assert!(
            msg.contains("accounting_backend is \"file\" but accounting_log_path is not set"),
            "unexpected refusal text"
        );
    }

    #[test]
    fn accounting_postgres_without_database_is_refused() {
        let msg = acct_refusal(&acct_config(AccountingBackend::Postgres, None, false));
        assert!(
            msg.contains("accounting_backend is \"postgres\" but no accounting_database block"),
            "unexpected refusal text"
        );
    }

    #[test]
    fn accounting_log_path_without_file_backend_is_refused() {
        for backend in [AccountingBackend::Memory, AccountingBackend::Postgres] {
            let config = acct_config(
                backend,
                Some(ACCT_FILE),
                backend == AccountingBackend::Postgres,
            );
            let msg = acct_refusal(&config);
            assert!(
                msg.contains(&format!(
                    "accounting_log_path is set but accounting_backend is \"{backend}\""
                )),
                "unexpected refusal text"
            );
        }
    }

    #[test]
    fn accounting_database_without_postgres_backend_is_refused() {
        for (backend, path) in [
            (AccountingBackend::Memory, None),
            (AccountingBackend::File, Some(ACCT_FILE)),
        ] {
            let msg = acct_refusal(&acct_config(backend, path, true));
            assert!(
                msg.contains(&format!(
                    "an accounting_database block is set but accounting_backend is \"{backend}\""
                )),
                "unexpected refusal text"
            );
        }
    }

    /// The removed key is refused with the migration message whatever the
    /// backend and value; the value is not echoed.
    #[test]
    fn accounting_retention_days_is_refused_for_every_backend() {
        let days = 7_654_321;
        for (backend, path, database) in [
            (AccountingBackend::Memory, None, false),
            (AccountingBackend::File, Some(ACCT_FILE), false),
            (AccountingBackend::Postgres, None, true),
        ] {
            let mut config = acct_config(backend, path, database);
            config.accounting_retention_days = Some(serde_json::json!(days));
            let msg = acct_refusal(&config);
            for want in [
                "accounting_retention_days is no longer supported",
                "radius_accounting_purge()",
                "POSTGRES_INTEGRATION.md",
            ] {
                assert!(msg.contains(want), "unexpected refusal text");
            }
            assert!(!msg.contains(&days.to_string()), "the value is echoed");
            // Never written back out by `to_file`.
            let out = serde_json::to_value(&config).unwrap();
            assert!(out.get("accounting_retention_days").is_none());
        }
        // A value of another type reaches the same message; null is unset.
        for (value, refused) in [("\"90\"", true), ("0", true), ("null", false)] {
            let json = format!(r#"{{"secret":"s","accounting_retention_days":{value}}}"#);
            let parsed: Config = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.accounting_retention_days.is_some(), refused);
        }
    }

    #[test]
    fn allow_privileged_role_defaults_to_false_and_round_trips() {
        let config = acct_config(AccountingBackend::Postgres, None, true);
        let mut json = serde_json::to_value(config.accounting_database).unwrap();
        let key = "allow_privileged_role";
        json.as_object_mut().unwrap().remove(key);
        let parse = |json: &serde_json::Value| -> crate::pg_transport::AccountingDatabaseConfig {
            serde_json::from_value(json.clone()).unwrap()
        };
        assert!(!parse(&json).allow_privileged_role);
        json[key] = true.into();
        let on = parse(&json);
        assert!(on.allow_privileged_role);
        let out = serde_json::to_value(&on).unwrap();
        assert_eq!(out[key], true);
    }

    #[test]
    fn accounting_file_backend_with_path_is_accepted() {
        let config = acct_config(AccountingBackend::File, Some(ACCT_FILE), false);
        if cfg!(unix) {
            assert!(config.validate().is_ok());
        } else {
            assert!(acct_refusal(&config).contains("needs a Unix platform"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn accounting_log_path_must_be_absolute() {
        for path in ["accounting.jsonl", "./a/b.jsonl", "", "/"] {
            let msg = acct_refusal(&acct_config(AccountingBackend::File, Some(path), false));
            assert!(
                msg.contains("accounting_log_path must be an absolute path to a file"),
                "refusal text for an invalid path"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn accounting_log_path_must_differ_from_audit_log_path() {
        let mut config = acct_config(AccountingBackend::File, Some(ACCT_FILE), false);
        config.audit_log_path = Some(ACCT_FILE.to_string());
        let msg = acct_refusal(&config);
        assert!(
            msg.contains("accounting_log_path must differ from audit_log_path"),
            "unexpected refusal text"
        );
    }

    /// Rules 2-6 name keys, never the configured `accounting_database`
    /// password (built at runtime).
    #[test]
    fn accounting_errors_never_echo_secrets() {
        let sentinel = pg_sentinel();
        let mut retention = acct_config(AccountingBackend::Postgres, None, true);
        retention.accounting_retention_days = Some(serde_json::json!(7));
        let cases = [
            acct_config(AccountingBackend::Postgres, None, false),
            acct_config(AccountingBackend::Postgres, Some(ACCT_FILE), true),
            acct_config(AccountingBackend::Memory, None, true),
            acct_config(AccountingBackend::File, Some(ACCT_FILE), true),
            retention,
        ];
        for config in &cases {
            let msg = acct_refusal(config);
            assert!(!msg.contains(&sentinel));
            assert!(!msg.contains(config.secret.expose()));
        }
    }

    /// `Config::example()` selects file accounting and no retention; with
    /// its placeholders replaced it validates.
    #[test]
    fn config_example_validates() {
        let mut config = Config::example();
        assert_eq!(config.accounting_backend, AccountingBackend::File);
        assert_eq!(config.accounting_log_path.as_deref(), Some(ACCT_FILE));
        assert!(config.accounting_retention_days.is_none());
        let real = random_test_secret();
        config.secret = real.clone().into();
        for client in &mut config.clients {
            client.secret = real.clone().into();
        }
        for user in &mut config.users {
            user.password = real.clone().into();
        }
        if cfg!(unix) {
            assert!(config.validate().is_ok());
        }
    }

    /// `config.schema.json` mirrors the serde enum and its default, no longer
    /// has the removed retention key, and documents the opt-out as off.
    #[test]
    fn schema_matches_accounting_backend() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config.schema.json");
        let schema: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let props = &schema["properties"];
        let values: Vec<serde_json::Value> = [
            AccountingBackend::Memory,
            AccountingBackend::File,
            AccountingBackend::Postgres,
        ]
        .into_iter()
        .map(|b| serde_json::to_value(b).unwrap())
        .collect();
        assert_eq!(
            props["accounting_backend"]["enum"],
            serde_json::json!(values)
        );
        assert_eq!(
            props["accounting_backend"]["default"],
            serde_json::to_value(AccountingBackend::default()).unwrap()
        );
        assert!(props.get("accounting_retention_days").is_none());
        let opt_out = &props["accounting_database"]["properties"]["allow_privileged_role"];
        assert_eq!(opt_out["type"], "boolean");
        assert_eq!(opt_out["default"], false);
    }
}
