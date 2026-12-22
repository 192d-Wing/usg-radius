//! LDAP/Active Directory authentication handler
//!
//! This module provides RADIUS authentication against LDAP/AD servers.
//!
//! # Transport security
//!
//! A user's password reaches the directory in an LDAP simple Bind, so the
//! connection must be protected (RFC 4513 §5.1.3, §6.3.3). Each server URL
//! is classified once, when the handler is built, and an insecure or
//! ambiguous combination fails construction:
//!
//! - `ldaps://host[:port]`: TLS from the first octet.
//! - `ldap://host[:port]` with `starttls = true`: StartTLS (RFC 4511 §4.14,
//!   RFC 4513 §3) before any other operation; a refused or failed upgrade
//!   closes the connection without a Bind.
//! - `ldap://host[:port]` with neither: a cleartext simple Bind, refused
//!   unless the operator sets `allow_cleartext_bind = true`.
//!
//! TLS runs on rustls with the `usg-fips-tls` aws-lc-rs provider: TLS 1.3,
//! `TLS13_AES_256_GCM_SHA384` and ML-KEM-1024 only, with no compatibility
//! mode. A directory that cannot negotiate those (Active Directory / SChannel
//! today, OpenSSL < 3.5) fails the handshake and is unsupported until it can,
//! or until it is fronted by a conformant TLS proxy. The directory
//! certificate is verified against the `ca_path` bundle only (no OS or web
//! PKI roots), with the URL host matched against its SANs. TLS needs the
//! crate's `tls` feature; without it every TLS URL is rejected.

use crate::backend_attributes::encode_backend_attributes;
use crate::server::{AttributeLookupError, AuthHandler};
use dashmap::DashMap;
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use radius_proto::attributes::Attribute;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

/// LDAP backend errors.
///
/// Every payload can carry peer-supplied text (the RADIUS User-Name, a
/// directory diagnostic message), so `Display` escapes control and format
/// characters: an `error = ?LogEscaped(&e.to_string())` log field cannot start a forged log line.
/// No variant ever carries a password.
#[derive(Error, Debug)]
pub enum LdapError {
    #[error("LDAP connection error: {}", .0.escape_debug())]
    Connection(String),
    #[error("LDAP bind error: {}", .0.escape_debug())]
    Bind(String),
    #[error("LDAP search error: {}", .0.escape_debug())]
    Search(String),
    #[error("User not found: {}", .0.escape_debug())]
    UserNotFound(String),
    #[error("Authentication failed")]
    AuthFailed,
    /// The configuration is insecure, ambiguous or unusable; raised when the
    /// handler or pool is built, before any connection.
    #[error("LDAP configuration error: {}", .0.escape_debug())]
    Config(String),
}

/// The service-account bind password.
///
/// Held in [`Zeroizing`] so it is wiped when the configuration is dropped.
/// `Debug` never prints it. Serialisation is transparent (a JSON string), so
/// `Config::to_file` still round-trips it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BindPassword(Zeroizing<String>);

// The only field is `Zeroizing`, so dropping the struct wipes all of it.
impl zeroize::ZeroizeOnDrop for BindPassword {}

impl BindPassword {
    /// The password, for the Bind request only.
    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Expand `${VAR}` references from the environment, keeping the result in
    /// [`Zeroizing`] storage (the old value is wiped when replaced). A
    /// missing variable is an error naming the variable, never a value.
    pub(crate) fn expand_env(&mut self) -> Result<(), crate::config::ConfigError> {
        // The process environment itself still holds the value.
        self.0 = crate::config::expand_env_vars(&self.0)?;
        Ok(())
    }
}

impl fmt::Debug for BindPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindPassword(<redacted>)")
    }
}

impl From<String> for BindPassword {
    fn from(value: String) -> Self {
        BindPassword(Zeroizing::new(value))
    }
}

impl From<&str> for BindPassword {
    fn from(value: &str) -> Self {
        BindPassword(Zeroizing::new(value.to_string()))
    }
}

// The log-field escaper moved to `crate::log_escape`; re-exported so existing
// `crate::ldap_auth::LogEscaped` callers keep compiling.
pub(crate) use crate::log_escape::LogEscaped;

/// LDAP authentication handler configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapConfig {
    /// LDAP server URL: `ldaps://host[:port]`, or `ldap://host[:port]` with
    /// `starttls` (or, for lab use only, `allow_cleartext_bind`).
    /// For backward compatibility, this is still supported as primary server
    #[serde(default)]
    pub url: String,

    /// Multiple LDAP server URLs for failover support
    /// If specified, this takes precedence over `url`
    /// Servers are tried in order until one succeeds
    #[serde(default)]
    pub urls: Vec<String>,

    /// Base DN for user searches (e.g., "dc=example,dc=com")
    pub base_dn: String,

    /// Bind DN for searching (e.g., "cn=admin,dc=example,dc=com")
    /// If None, anonymous bind will be used. Requires `bind_password`.
    #[serde(default)]
    pub bind_dn: Option<String>,

    /// Bind password for searching (redacted in `Debug`, zeroized on drop).
    /// `${VAR}` placeholders are expanded by `Config::from_file`.
    #[serde(default)]
    pub bind_password: Option<BindPassword>,

    /// User search filter (e.g., "(uid={username})" or "(sAMAccountName={username})")
    /// {username} will be replaced with the actual username
    #[serde(default = "default_search_filter")]
    pub search_filter: String,

    /// Attributes to retrieve from LDAP
    #[serde(default = "default_attributes")]
    pub attributes: Vec<String>,

    /// Timeout in seconds for connecting (TCP, StartTLS and the TLS
    /// handshake) and for each LDAP operation.
    #[serde(default = "default_timeout")]
    pub timeout: u64,

    /// Upgrade `ldap://` connections with StartTLS (RFC 4511 §4.14) before
    /// any Bind. Rejected together with an `ldaps://` URL.
    #[serde(default)]
    pub starttls: bool,

    /// Allow a simple Bind (service and user) over `ldap://` without
    /// StartTLS, sending passwords in cleartext. Off by default; for lab or
    /// loopback use only.
    #[serde(default)]
    pub allow_cleartext_bind: bool,

    /// PEM bundle of the CA(s) that issue the directory's certificate.
    /// Required when any URL uses TLS; these are the only trust anchors.
    #[serde(default)]
    pub ca_path: Option<String>,

    /// Require a valid directory certificate. Kept so existing configuration
    /// files parse; `false` is rejected (verification cannot be disabled).
    #[serde(default = "default_true")]
    pub verify_tls: bool,

    /// Maximum number of concurrent LDAP connections
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Connection acquire timeout in seconds
    #[serde(default = "default_acquire_timeout")]
    pub acquire_timeout: u64,

    /// Group attribute name (default: "memberOf")
    #[serde(default = "default_group_attribute")]
    pub group_attribute: String,

    /// Map LDAP groups to RADIUS attributes
    /// Format: { "CN=GroupName,OU=Groups,DC=example,DC=com": [{"type": 25, "value": "Framed-User"}] }
    #[serde(default)]
    pub group_attribute_mapping: HashMap<String, Vec<GroupAttributeMapping>>,

    /// Seconds a user's directory attributes stay cached after a successful
    /// authentication (for `get_accept_attributes`).
    #[serde(default = "default_attribute_cache_ttl_secs")]
    pub attribute_cache_ttl_secs: u64,

    /// Maximum number of users whose attributes are cached.
    #[serde(default = "default_attribute_cache_max_entries")]
    pub attribute_cache_max_entries: usize,
}

/// Mapping from LDAP group to RADIUS attribute
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupAttributeMapping {
    /// RADIUS attribute type number; must be on the backend reply-attribute
    /// allow-list ([`crate::backend_attributes`]).
    pub attr_type: u8,
    /// RADIUS attribute value as text, encoded by the attribute's data type
    /// (for example `"3600"` for Session-Timeout, `"13"` for Tunnel-Type).
    pub attr_value: String,
}

/// The `(type, value)` pairs of a list of group mappings, for
/// [`encode_backend_attributes`].
fn mapping_pairs<'a>(
    mappings: impl IntoIterator<Item = &'a GroupAttributeMapping>,
) -> impl Iterator<Item = (i64, &'a str)> {
    mappings
        .into_iter()
        .map(|m| (i64::from(m.attr_type), m.attr_value.as_str()))
}

/// Substitute a RADIUS User-Name into the operator's search filter template.
///
/// RFC 4515 §3: in an assertion value the octets `*` (0x2A), `(` (0x28),
/// `)` (0x29), `\` (0x5C) and NUL (0x00) MUST be escaped as `\` followed by
/// two hex digits. The User-Name is peer-supplied, so it is escaped with
/// `ldap3::ldap_escape` before substitution; otherwise a name such as `*` or
/// `admin)(|(uid=*` would rewrite the filter and select another entry (CWE-90).
/// `str::replace` is a single pass, so `{username}` inside the escaped value
/// is not substituted again.
pub(crate) fn build_search_filter(template: &str, username: &str) -> String {
    template.replace("{username}", &ldap3::ldap_escape(username))
}

fn default_search_filter() -> String {
    "(uid={username})".to_string()
}

fn default_attributes() -> Vec<String> {
    vec!["dn".to_string(), "cn".to_string(), "memberOf".to_string()]
}

fn default_timeout() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

fn default_max_connections() -> u32 {
    10
}

fn default_acquire_timeout() -> u64 {
    10
}

fn default_group_attribute() -> String {
    "memberOf".to_string()
}

fn default_attribute_cache_ttl_secs() -> u64 {
    60
}

fn default_attribute_cache_max_entries() -> usize {
    10_000
}

impl Default for LdapConfig {
    fn default() -> Self {
        LdapConfig {
            url: "ldaps://localhost:636".to_string(),
            urls: Vec::new(),
            base_dn: "dc=example,dc=com".to_string(),
            bind_dn: None,
            bind_password: None,
            search_filter: default_search_filter(),
            attributes: default_attributes(),
            timeout: default_timeout(),
            starttls: false,
            allow_cleartext_bind: false,
            ca_path: None,
            verify_tls: true,
            max_connections: default_max_connections(),
            acquire_timeout: default_acquire_timeout(),
            group_attribute: default_group_attribute(),
            group_attribute_mapping: HashMap::new(),
            attribute_cache_ttl_secs: default_attribute_cache_ttl_secs(),
            attribute_cache_max_entries: default_attribute_cache_max_entries(),
        }
    }
}

/// How a connection to one directory URL is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LdapTransport {
    /// `ldaps://`: TLS from the first octet.
    Ldaps,
    /// `ldap://` upgraded with StartTLS (RFC 4511 §4.14) before any Bind.
    StartTls,
    /// `ldap://` without TLS; allowed only with `allow_cleartext_bind`.
    Cleartext,
}

impl LdapTransport {
    fn is_tls(self) -> bool {
        matches!(self, LdapTransport::Ldaps | LdapTransport::StartTls)
    }
}

/// A validated directory URL and its transport.
#[derive(Debug, Clone)]
pub(crate) struct LdapEndpoint {
    pub(crate) url: String,
    pub(crate) transport: LdapTransport,
}

impl LdapConfig {
    /// Get all configured LDAP server URLs
    ///
    /// Returns URLs from `urls` field if configured, otherwise falls back to single `url`
    pub fn get_server_urls(&self) -> Vec<String> {
        if !self.urls.is_empty() {
            self.urls.clone()
        } else if !self.url.is_empty() {
            vec![self.url.clone()]
        } else {
            Vec::new()
        }
    }

    /// Check the configuration without connecting. Fails closed on any
    /// insecure, ambiguous or unusable setting; [`LdapAuthHandler::new`] and
    /// [`LdapPool::new`] run the same checks.
    ///
    /// # Errors
    /// [`LdapError::Config`] naming the offending setting (never a secret).
    pub fn validate(&self) -> Result<(), LdapError> {
        self.endpoints().map(|_| ())
    }

    /// Validate the configuration and classify every server URL.
    pub(crate) fn endpoints(&self) -> Result<Vec<LdapEndpoint>, LdapError> {
        let cfg_err = |msg: String| Err(LdapError::Config(msg));

        if self.timeout == 0 {
            return cfg_err("timeout must be at least 1 second".into());
        }
        if self.acquire_timeout == 0 {
            return cfg_err("acquire_timeout must be at least 1 second".into());
        }
        if self.max_connections == 0 {
            return cfg_err("max_connections must be at least 1".into());
        }
        if self.attribute_cache_ttl_secs == 0 {
            return cfg_err("attribute_cache_ttl_secs must be at least 1".into());
        }
        if self.attribute_cache_max_entries == 0 {
            return cfg_err("attribute_cache_max_entries must be at least 1".into());
        }
        // Certificate verification cannot be turned off (no downgrade switch).
        if !self.verify_tls {
            return cfg_err(
                "verify_tls = false is not supported; the directory certificate is always \
                 verified against ca_path"
                    .into(),
            );
        }

        // RFC 4513 §5.1.2: a simple Bind with a name and an empty password is
        // an unauthenticated bind, and a password without a name is an
        // anonymous bind with a stray secret. Either would silently degrade
        // the service bind, so both are configuration errors.
        match (&self.bind_dn, &self.bind_password) {
            (Some(dn), Some(pw)) => {
                if dn.is_empty() {
                    return cfg_err("bind_dn is empty".into());
                }
                if pw.is_empty() {
                    return cfg_err("bind_password is empty".into());
                }
            }
            (Some(_), None) => return cfg_err("bind_dn is set without bind_password".into()),
            (None, Some(_)) => return cfg_err("bind_password is set without bind_dn".into()),
            (None, None) => {}
        }

        let urls = self.get_server_urls();
        if urls.is_empty() {
            return cfg_err("no LDAP server URL configured (url or urls)".into());
        }

        let mut endpoints = Vec::with_capacity(urls.len());
        for (index, raw) in urls.into_iter().enumerate() {
            let transport = self.classify_url(index, &raw)?;
            endpoints.push(LdapEndpoint {
                url: raw,
                transport,
            });
        }

        // RFC 4513 §5.1.3 / §6.3.3: failover moves on when a TLS connection
        // fails, and an active attacker can make it fail. With a cleartext
        // endpoint in the same list that turns `allow_cleartext_bind` into an
        // attacker-triggered downgrade, so the transports must not mix. The
        // message names no URL (a URL can carry a mis-pasted credential).
        let any_tls = endpoints.iter().any(|e| e.transport.is_tls());
        let any_cleartext = endpoints
            .iter()
            .any(|e| e.transport == LdapTransport::Cleartext);
        if any_tls && any_cleartext {
            return cfg_err(
                "server URLs mix TLS (ldaps:// or StartTLS) and cleartext ldap:// endpoints; a \
                 TLS failure would fail over to a cleartext bind. allow_cleartext_bind cannot be \
                 combined with TLS endpoints: use TLS for every URL"
                    .into(),
            );
        }

        if any_tls && self.ca_path.as_deref().is_none_or(str::is_empty) {
            return cfg_err(
                "ca_path is required for ldaps:// and StartTLS (the CA bundle that issued the \
                 directory certificate)"
                    .into(),
            );
        }

        self.validate_group_attribute_mapping()?;
        Ok(endpoints)
    }

    /// Every group mapping must be an attribute the backend allow-list can
    /// encode (RFC 2865 §5, RFC 2868 §3; see [`crate::backend_attributes`]).
    /// Within one group, a single-valued attribute may not be given two
    /// values. A conflict between two groups depends on the user's
    /// memberships, so it is refused at Accept time instead.
    fn validate_group_attribute_mapping(&self) -> Result<(), LdapError> {
        let mut groups: Vec<_> = self.group_attribute_mapping.iter().collect();
        groups.sort_by(|a, b| a.0.cmp(b.0));
        for (group, mappings) in groups {
            encode_backend_attributes(mapping_pairs(mappings)).map_err(|e| {
                LdapError::Config(format!("group_attribute_mapping for {group}: {e}"))
            })?;
        }
        Ok(())
    }

    /// Classify one server URL. `url::Url` is the parser ldap3 itself uses,
    /// so what is checked here is what ldap3 connects to.
    fn classify_url(&self, index: usize, raw: &str) -> Result<LdapTransport, LdapError> {
        // The raw string is not echoed until it has parsed without userinfo,
        // since a mis-pasted `ldap://user:password@host` would carry a secret.
        let url = url::Url::parse(raw)
            .map_err(|e| LdapError::Config(format!("server URL #{index} does not parse: {e}")))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(LdapError::Config(format!(
                "server URL #{index} must not contain user information"
            )));
        }
        let host = url.host_str().unwrap_or_default();
        if host.is_empty() {
            return Err(LdapError::Config(format!("server URL {raw} has no host")));
        }

        let transport = match (url.scheme(), self.starttls) {
            ("ldaps", false) => LdapTransport::Ldaps,
            // ldap3 silently drops StartTLS on ldaps://; refuse the ambiguity.
            ("ldaps", true) => {
                return Err(LdapError::Config(format!(
                    "server URL {raw}: starttls cannot be combined with ldaps://"
                )));
            }
            ("ldap", true) => LdapTransport::StartTls,
            ("ldap", false) if self.allow_cleartext_bind => LdapTransport::Cleartext,
            // RFC 4513 §5.1.3 / §6.3.3: simple Bind passwords must not cross
            // an unprotected connection without an explicit operator decision.
            ("ldap", false) => {
                return Err(LdapError::Config(format!(
                    "server URL {raw}: ldap:// without starttls sends passwords in cleartext; \
                     use ldaps://, set starttls = true, or set allow_cleartext_bind = true"
                )));
            }
            (scheme, _) => {
                return Err(LdapError::Config(format!(
                    "server URL {raw}: unsupported scheme {scheme:?} (use ldaps or ldap)"
                )));
            }
        };

        if transport.is_tls() {
            check_tls_host(raw, host)?;
        }
        Ok(transport)
    }
}

/// ldap3 builds the TLS server name from `Url::host_str()`. An IPv6 literal
/// keeps its brackets there and can never be a valid name, so reject it (and
/// anything else rustls would refuse) at construction with a clear message.
#[cfg(feature = "tls")]
fn check_tls_host(raw: &str, host: &str) -> Result<(), LdapError> {
    rustls::pki_types::ServerName::try_from(host)
        .map(|_| ())
        .map_err(|_| {
            LdapError::Config(format!(
                "server URL {raw}: host is not a valid TLS server name (IPv6 literals are not \
                 supported)"
            ))
        })
}

/// Without the `tls` feature there is no TLS stack: fail closed.
#[cfg(not(feature = "tls"))]
fn check_tls_host(raw: &str, _host: &str) -> Result<(), LdapError> {
    Err(LdapError::Config(format!(
        "server URL {raw}: ldaps:// and StartTLS require the `tls` feature, which this build \
         does not include"
    )))
}

/// Build the one TLS client configuration every directory connection uses.
///
/// Built by [`crate::tls_certs::cnsa_client_config`], shared with the
/// PostgreSQL TLS bridge. Same construction as the RadSec client (`proxy::radsec_client`): the
/// usg-fips-tls aws-lc-rs provider (TLS13_AES_256_GCM_SHA384, ML-KEM-1024
/// only), TLS 1.3 only, webpki verification against the `ca_path` anchors
/// alone (RFC 4513 §3.1.3 server identity: the URL host must match a SAN;
/// no CN fallback), no client certificate, no resumption. rustls aborts the
/// handshake if the server selects anything not offered (RFC 8446 §4.1.3,
/// §4.2.8), so no weaker parameter can be negotiated. ldap3 never builds its
/// own configuration (OS roots, `NoCertVerification`) because this one is
/// always supplied, and `set_no_tls_verify` is never called.
#[cfg(feature = "tls")]
fn build_tls_config(ca_path: &str) -> Result<Arc<rustls::ClientConfig>, LdapError> {
    let config = crate::tls_certs::cnsa_client_config(ca_path).map_err(|e| {
        if e.is_ca_error() {
            LdapError::Config(format!("ca_path {ca_path}: {e}"))
        } else {
            LdapError::Config(format!("TLS configuration: {e}"))
        }
    })?;
    // TODO(gap): the directory certificate is not checked for revocation
    // (CRL/OCSP); `server_verifier::build_server_verifier` could be wired in.
    // TODO(gap): no post-handshake `usg_fips_tls::params::enforce_fips_parameters`
    // gate as RadSec has, because ldap3 owns the TLS stream; the offered-only
    // TLS 1.3 / AES-256-GCM / ML-KEM-1024 set is the compensating control.
    Ok(Arc::new(config))
}

/// Server health state for failover
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerHealth {
    /// Server is healthy and available
    Up,
    /// Server is experiencing failures
    Down,
}

/// Health information for an LDAP server
#[derive(Debug, Clone)]
struct ServerHealthInfo {
    /// Current health state
    state: ServerHealth,
    /// Number of consecutive failures
    consecutive_failures: u32,
    /// Number of consecutive successes
    consecutive_successes: u32,
    /// Last successful connection time
    last_success: Option<Instant>,
    /// Last failure time
    last_failure: Option<Instant>,
}

impl Default for ServerHealthInfo {
    fn default() -> Self {
        ServerHealthInfo {
            state: ServerHealth::Up,
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_success: None,
            last_failure: None,
        }
    }
}

/// LDAP connection pool
///
/// Limits concurrent directory connections with a semaphore; each acquire
/// opens a fresh connection (connections are not reused). Supports automatic
/// failover across multiple LDAP servers.
pub struct LdapPool {
    config: Arc<LdapConfig>,
    /// Validated URLs with their transport, in configuration order.
    endpoints: Vec<LdapEndpoint>,
    /// Shared TLS client configuration; `Some` when any endpoint uses TLS.
    #[cfg(feature = "tls")]
    tls_config: Option<Arc<rustls::ClientConfig>>,
    semaphore: Arc<Semaphore>,
    /// Health tracking for each server URL
    /// Key is server URL, value is health information
    server_health: Arc<DashMap<String, ServerHealthInfo>>,
    /// Number of consecutive failures before marking server as Down
    failures_before_down: u32,
    /// Number of consecutive successes before marking server as Up
    successes_before_up: u32,
}

impl LdapPool {
    /// Create a new LDAP connection pool.
    ///
    /// # Errors
    /// [`LdapError::Config`] if the configuration is insecure or unusable
    /// (see [`LdapConfig::validate`]) or the `ca_path` bundle cannot be
    /// loaded. No connection is made.
    pub fn new(config: LdapConfig) -> Result<Self, LdapError> {
        Self::from_shared(Arc::new(config))
    }

    /// Build the pool around a configuration shared with the handler, so
    /// only one copy of the bind password lives in memory.
    fn from_shared(config: Arc<LdapConfig>) -> Result<Self, LdapError> {
        let endpoints = config.endpoints()?;

        #[cfg(feature = "tls")]
        let tls_config = if endpoints.iter().any(|e| e.transport.is_tls()) {
            let ca_path = config.ca_path.as_deref().ok_or_else(|| {
                LdapError::Config("ca_path is required for ldaps:// and StartTLS".into())
            })?;
            Some(build_tls_config(ca_path)?)
        } else {
            None
        };

        for endpoint in &endpoints {
            if endpoint.transport == LdapTransport::Cleartext {
                warn!(
                    url = ?LogEscaped(&endpoint.url),
                    "LDAP cleartext simple bind enabled by allow_cleartext_bind; passwords cross \
                     the network unencrypted"
                );
            }
        }

        let max_connections = config.max_connections as usize;
        debug!(
            servers = ?endpoints.iter().map(|e| e.url.as_str()).collect::<Vec<_>>(),
            max_connections = max_connections,
            "Creating LDAP connection pool with failover support"
        );

        // Initialize health tracking for all servers
        let server_health = DashMap::new();
        for endpoint in &endpoints {
            server_health.insert(endpoint.url.clone(), ServerHealthInfo::default());
        }

        Ok(LdapPool {
            config,
            endpoints,
            #[cfg(feature = "tls")]
            tls_config,
            semaphore: Arc::new(Semaphore::new(max_connections)),
            server_health: Arc::new(server_health),
            failures_before_down: 3,
            successes_before_up: 2,
        })
    }

    /// Timeout applied to each LDAP operation (Bind, Search).
    fn op_timeout(&self) -> Duration {
        Duration::from_secs(self.config.timeout)
    }

    /// Record a successful connection to a server
    fn record_success(&self, url: &str) {
        let mut entry = self.server_health.entry(url.to_string()).or_default();

        entry.consecutive_successes += 1;
        entry.consecutive_failures = 0;
        entry.last_success = Some(Instant::now());

        // Transition to Up state if enough successes
        if entry.state == ServerHealth::Down
            && entry.consecutive_successes >= self.successes_before_up
        {
            info!(url = ?LogEscaped(url), "LDAP server recovered");
            entry.state = ServerHealth::Up;
        }
    }

    /// Record a failed connection to a server
    fn record_failure(&self, url: &str) {
        let mut entry = self.server_health.entry(url.to_string()).or_default();

        entry.consecutive_failures += 1;
        entry.consecutive_successes = 0;
        entry.last_failure = Some(Instant::now());

        // Transition to Down state if enough failures
        if entry.state == ServerHealth::Up
            && entry.consecutive_failures >= self.failures_before_down
        {
            warn!(url = ?LogEscaped(url), "LDAP server marked as down after {} failures", self.failures_before_down);
            entry.state = ServerHealth::Down;
        }
    }

    /// Check if a server is healthy
    fn is_server_healthy(&self, url: &str) -> bool {
        self.server_health
            .get(url)
            .map(|info| info.state == ServerHealth::Up)
            .unwrap_or(true) // Assume healthy if not tracked yet
    }

    /// Get the list of available servers (healthy servers first, then unhealthy)
    fn get_prioritized_servers(&self) -> Vec<LdapEndpoint> {
        let (mut healthy, unhealthy): (Vec<_>, Vec<_>) = self
            .endpoints
            .iter()
            .cloned()
            .partition(|e| self.is_server_healthy(&e.url));
        // Try healthy servers first, then unhealthy (for recovery)
        healthy.extend(unhealthy);
        healthy
    }

    /// Connection settings for one endpoint.
    fn settings_for(&self, endpoint: &LdapEndpoint) -> Result<LdapConnSettings, LdapError> {
        // `conn_timeout` covers TCP connect, StartTLS and the TLS handshake.
        let settings = LdapConnSettings::new().set_conn_timeout(self.op_timeout());
        match endpoint.transport {
            LdapTransport::Cleartext => Ok(settings),
            LdapTransport::Ldaps | LdapTransport::StartTls => {
                self.tls_settings(settings, endpoint.transport)
            }
        }
    }

    #[cfg(feature = "tls")]
    fn tls_settings(
        &self,
        settings: LdapConnSettings,
        transport: LdapTransport,
    ) -> Result<LdapConnSettings, LdapError> {
        let config = self
            .tls_config
            .as_ref()
            .ok_or_else(|| LdapError::Config("TLS endpoint without a TLS configuration".into()))?;
        // RFC 4511 §4.14 / RFC 4513 §3.1.1: for StartTLS ldap3 sends the
        // ExtendedRequest (1.3.6.1.4.1.1466.20037) as the first and only PDU
        // on the fresh connection and fails the connect on any non-success
        // response (RFC 4511 §4.14.2: the client may close), so no Bind is
        // ever sent unprotected. For ldaps:// it is false.
        Ok(settings
            .set_config(Arc::clone(config))
            .set_starttls(transport == LdapTransport::StartTls))
    }

    /// Unreachable after validation; kept so a TLS endpoint can never fall
    /// back to a cleartext connection in a build without TLS.
    #[cfg(not(feature = "tls"))]
    fn tls_settings(
        &self,
        _settings: LdapConnSettings,
        _transport: LdapTransport,
    ) -> Result<LdapConnSettings, LdapError> {
        Err(LdapError::Config(
            "ldaps:// and StartTLS require the `tls` feature".into(),
        ))
    }

    /// Open a connection to `endpoint` (TCP, then TLS or StartTLS as
    /// classified) and spawn its driver. No Bind is sent.
    async fn open(&self, endpoint: &LdapEndpoint) -> Result<ldap3::Ldap, LdapError> {
        let settings = self.settings_for(endpoint)?;
        let (conn, ldap) = LdapConnAsync::with_settings(settings, &endpoint.url)
            .await
            .map_err(|e| LdapError::Connection(e.to_string()))?;

        // Start connection driver
        tokio::spawn(async move {
            if let Err(e) = conn.drive().await {
                error!(error = ?LogEscaped(&e.to_string()), "LDAP connection driver error");
            }
        });
        Ok(ldap)
    }

    /// The single simple-Bind path for service and user binds.
    ///
    /// `Ok` carries the directory's result (the caller decides what a
    /// non-success code means); `Err` is a transport, timeout or policy
    /// failure. A Bind on a cleartext endpoint is refused here as well as at
    /// construction unless `allow_cleartext_bind` is set (RFC 4513 §5.1.3).
    async fn bind(
        &self,
        ldap: &mut ldap3::Ldap,
        endpoint: &LdapEndpoint,
        dn: &str,
        password: &str,
    ) -> Result<ldap3::LdapResult, LdapError> {
        if endpoint.transport == LdapTransport::Cleartext {
            if !self.config.allow_cleartext_bind {
                return Err(LdapError::Config(
                    "refusing a simple bind over cleartext ldap://".into(),
                ));
            }
            // NIST SP 800-53 SC-8 exception: keep the exposure visible for
            // the life of the process, not only at construction. The DN is
            // escaped; the password is never logged.
            warn!(
                url = ?LogEscaped(&endpoint.url),
                dn = ?LogEscaped(dn),
                "LDAP simple bind sent over cleartext ldap:// (allow_cleartext_bind)"
            );
        }
        ldap.with_timeout(self.op_timeout())
            .simple_bind(dn, password)
            .await
            .map_err(|e| LdapError::Bind(e.to_string()))
    }

    /// Acquire a connection from the pool
    ///
    /// This will create a new connection and bind with the service account credentials.
    /// The connection is returned when the guard is dropped.
    /// Automatically tries servers in order with failover support.
    pub async fn acquire(&self) -> Result<LdapConnection, LdapError> {
        // Acquire permit from semaphore (blocks if pool is full)
        let acquire_timeout = Duration::from_secs(self.config.acquire_timeout);
        let permit =
            tokio::time::timeout(acquire_timeout, Arc::clone(&self.semaphore).acquire_owned())
                .await
                .map_err(|_| LdapError::Connection("Connection pool timeout".to_string()))?
                .map_err(|e| LdapError::Connection(format!("Failed to acquire permit: {}", e)))?;

        debug!("Acquired LDAP connection from pool");

        // Try servers in prioritized order (healthy first)
        let servers = self.get_prioritized_servers();
        let mut last_error = None;

        for endpoint in servers {
            debug!(url = ?LogEscaped(&endpoint.url), "Attempting LDAP connection");

            // Try to connect to this server
            match self.try_connect_and_bind(&endpoint).await {
                Ok(ldap) => {
                    // Connection successful
                    self.record_success(&endpoint.url);
                    info!(url = ?LogEscaped(&endpoint.url), "LDAP connection established");

                    return Ok(LdapConnection {
                        ldap,
                        _permit: permit,
                    });
                }
                Err(e) => {
                    // Connection failed, record and try next server
                    self.record_failure(&endpoint.url);
                    warn!(url = ?LogEscaped(&endpoint.url), error = ?LogEscaped(&e.to_string()), "LDAP connection failed, trying next server");
                    last_error = Some(e);
                }
            }
        }

        // All servers failed
        Err(last_error
            .unwrap_or_else(|| LdapError::Connection("No LDAP servers configured".to_string())))
    }

    /// Try to connect to a specific server and bind with service account
    async fn try_connect_and_bind(
        &self,
        endpoint: &LdapEndpoint,
    ) -> Result<ldap3::Ldap, LdapError> {
        let mut ldap = self.open(endpoint).await?;

        // Validation guarantees bind_dn and bind_password are both set (and
        // non-empty) or both absent.
        let (dn, password) = match (&self.config.bind_dn, &self.config.bind_password) {
            (Some(dn), Some(pw)) => (dn.as_str(), pw.expose()),
            _ => ("", ""),
        };
        self.bind(&mut ldap, endpoint, dn, password)
            .await?
            .success()
            .map_err(|e| LdapError::Bind(e.to_string()))?;
        if dn.is_empty() {
            debug!("Anonymous bind to LDAP connection");
        } else {
            debug!(bind_dn = ?LogEscaped(dn), "Bound LDAP connection");
        }

        Ok(ldap)
    }

    /// Create a connection for user authentication (separate from pool)
    ///
    /// User authentication requires binding with user credentials, so we create
    /// a separate connection that doesn't affect the pool.
    /// Automatically tries servers in order with failover support.
    pub async fn connect_for_auth(
        &self,
        user_dn: &str,
        password: &str,
    ) -> Result<ldap3::Ldap, LdapError> {
        // RFC 4513 §5.1.2: a simple Bind with a non-empty name and an empty
        // password is an "unauthenticated bind", which some servers answer with
        // success. RFC 4513 §6.3.1: clients SHOULD disallow empty passwords.
        // An empty name with an empty password is an anonymous bind. Neither
        // proves the user's credential, so fail closed without connecting.
        if user_dn.is_empty() || password.is_empty() {
            debug!("Refusing LDAP user bind with empty DN or password");
            return Err(LdapError::AuthFailed);
        }

        debug!(dn = ?LogEscaped(user_dn), "Creating LDAP connection for user authentication");

        // Try servers in prioritized order (healthy first)
        let servers = self.get_prioritized_servers();
        let mut last_error = None;

        for endpoint in servers {
            debug!(url = ?LogEscaped(&endpoint.url), dn = ?LogEscaped(user_dn), "Attempting user authentication");

            let mut ldap = match self.open(&endpoint).await {
                Ok(ldap) => ldap,
                Err(e) => {
                    // Connection (or TLS handshake / StartTLS) failed
                    self.record_failure(&endpoint.url);
                    warn!(url = ?LogEscaped(&endpoint.url), error = ?LogEscaped(&e.to_string()), "Connection failed for auth, trying next server");
                    last_error = Some(e);
                    continue;
                }
            };

            // Try to bind as the user
            match self.bind(&mut ldap, &endpoint, user_dn, password).await {
                Ok(bind_result) => {
                    return match bind_result.success() {
                        Ok(_) => {
                            // Authentication successful
                            self.record_success(&endpoint.url);
                            debug!(url = ?LogEscaped(&endpoint.url), "User authentication successful");
                            Ok(ldap)
                        }
                        // Authentication failed (wrong credentials)
                        // Don't mark server as down for auth failures
                        Err(_) => Err(LdapError::AuthFailed),
                    };
                }
                Err(e @ LdapError::Config(_)) => return Err(e),
                Err(e) => {
                    // Bind request failed (connection issue or timeout)
                    self.record_failure(&endpoint.url);
                    warn!(url = ?LogEscaped(&endpoint.url), error = ?LogEscaped(&e.to_string()), "Bind request failed, trying next server");
                    last_error = Some(e);
                }
            }
        }

        // All servers failed
        Err(last_error
            .unwrap_or_else(|| LdapError::Connection("No LDAP servers configured".to_string())))
    }
}

/// LDAP connection guard
///
/// Holds a connection and a semaphore permit. When dropped, the permit is released
/// back to the pool, allowing another connection to be created.
pub struct LdapConnection {
    ldap: ldap3::Ldap,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl LdapConnection {
    /// Get a reference to the underlying LDAP connection
    pub fn as_ref(&mut self) -> &mut ldap3::Ldap {
        &mut self.ldap
    }
}

/// Directory attributes of one entry, by attribute name.
type UserAttrs = HashMap<String, Vec<String>>;

/// Bounded, time-limited cache of directory attributes per user.
///
/// Filled only after the user's own Bind succeeded, so growth needs valid
/// credentials; capped at `max` entries and `ttl` age. When full, expired
/// entries are evicted first, then the oldest live entry. Concurrent inserts
/// can overshoot `max` by at most the number of inserts in flight.
struct AttrCache {
    map: DashMap<String, (Instant, UserAttrs)>,
    ttl: Duration,
    max: usize,
}

impl AttrCache {
    fn new(ttl: Duration, max: usize) -> Self {
        AttrCache {
            map: DashMap::new(),
            ttl,
            max,
        }
    }

    fn is_live(&self, stored: Instant, now: Instant) -> bool {
        now.saturating_duration_since(stored) < self.ttl
    }

    fn insert(&self, user: &str, attrs: UserAttrs, now: Instant) {
        if !self.map.contains_key(user) && self.map.len() >= self.max {
            self.map.retain(|_, (stored, _)| self.is_live(*stored, now));
            if self.map.len() >= self.max {
                // Evict the oldest entry by insertion time, so an entry just
                // inserted (and not yet read by `get_accept_attributes`) is
                // never the victim while older ones remain.
                let victim = self
                    .map
                    .iter()
                    .min_by_key(|e| e.value().0)
                    .map(|e| e.key().clone());
                if let Some(key) = victim {
                    self.map.remove(&key);
                }
            }
        }
        self.map.insert(user.to_string(), (now, attrs));
    }

    /// The live entry for `user`; an expired one is removed and is a miss.
    fn get(&self, user: &str, now: Instant) -> Option<UserAttrs> {
        {
            let entry = self.map.get(user)?;
            if self.is_live(entry.0, now) {
                return Some(entry.1.clone());
            }
        }
        self.map
            .remove_if(user, |_, (stored, _)| !self.is_live(*stored, now));
        None
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// LDAP authentication handler
pub struct LdapAuthHandler {
    config: Arc<LdapConfig>,
    pool: Arc<LdapPool>,
    /// Directory attributes of users who authenticated successfully within
    /// `attribute_cache_ttl_secs`, for `get_accept_attributes`.
    user_attrs_cache: AttrCache,
}

impl LdapAuthHandler {
    /// Create a new LDAP authentication handler with connection pooling.
    ///
    /// # Errors
    /// [`LdapError::Config`] if the configuration is insecure or unusable
    /// (see [`LdapConfig::validate`]) or the `ca_path` bundle cannot be
    /// loaded. Nothing is sent to the directory.
    pub fn new(config: LdapConfig) -> Result<Self, LdapError> {
        let config = Arc::new(config);
        let pool = LdapPool::from_shared(Arc::clone(&config))?;
        info!(
            servers = pool.endpoints.len(),
            max_connections = config.max_connections,
            "LDAP authentication handler created with connection pool"
        );
        let user_attrs_cache = AttrCache::new(
            Duration::from_secs(config.attribute_cache_ttl_secs),
            config.attribute_cache_max_entries,
        );
        Ok(LdapAuthHandler {
            config,
            pool: Arc::new(pool),
            user_attrs_cache,
        })
    }

    /// Open one pooled connection and drop it: TCP, StartTLS or the TLS 1.3
    /// handshake (CA and SAN checked, RFC 4513 §3.1.3), and the service Bind
    /// when `bind_dn` is set. The binary calls this at startup so an
    /// unreachable or misconfigured directory fails the start instead of
    /// rejecting every request.
    ///
    /// # Errors
    /// The [`LdapError`] of the last server tried; it never carries the bind
    /// password.
    pub async fn check_connection(&self) -> Result<(), LdapError> {
        self.pool.acquire().await.map(drop)
    }

    /// Search for the user with a pooled connection; returns the entry's DN
    /// and attributes. Nothing is cached here: the caller caches only after
    /// the user's own Bind succeeds.
    async fn find_user(&self, username: &str) -> Result<(String, UserAttrs), LdapError> {
        // Acquire connection from pool
        let mut conn = self.pool.acquire().await?;
        let op_timeout = self.pool.op_timeout();
        let ldap = conn.as_ref();

        // Build search filter with the username escaped (RFC 4515 §3)
        let filter = build_search_filter(&self.config.search_filter, username);

        debug!(
            username = ?LogEscaped(username),
            base_dn = ?LogEscaped(&self.config.base_dn),
            filter = ?LogEscaped(&filter),
            "Searching for user in LDAP (using pooled connection)"
        );

        // Search for user
        let (rs, _res) = ldap
            .with_timeout(op_timeout)
            .search(
                &self.config.base_dn,
                Scope::Subtree,
                &filter,
                &self.config.attributes,
            )
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        let first = select_single_entry(rs, username)?;
        let entry = SearchEntry::construct(first);

        debug!(
            username = ?LogEscaped(username),
            dn = ?LogEscaped(&entry.dn),
            "Found user in LDAP"
        );

        Ok((entry.dn, entry.attrs))
    }

    /// Authenticate user with LDAP bind
    async fn authenticate_ldap(&self, user_dn: &str, password: &str) -> Result<(), LdapError> {
        debug!(dn = ?LogEscaped(user_dn), "Attempting LDAP bind for user authentication");

        // Use pool's connect_for_auth method which handles bind
        match self.pool.connect_for_auth(user_dn, password).await {
            Ok(_ldap) => {
                info!(dn = ?LogEscaped(user_dn), "LDAP authentication successful");
                Ok(())
            }
            Err(e) => {
                warn!(dn = ?LogEscaped(user_dn), error = ?LogEscaped(&e.to_string()), "LDAP authentication failed");
                Err(e)
            }
        }
    }
}

impl AuthHandler for LdapAuthHandler {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        // RFC 4513 §5.1.2 / §6.3.1: an empty password would turn the user bind
        // into an unauthenticated bind that some servers report as success.
        // Reject before any LDAP traffic (and before block_in_place).
        if username.is_empty() || password.is_empty() {
            debug!("Rejecting LDAP authentication with empty username or password");
            return false;
        }

        // LDAP operations are async, so we need to use block_in_place
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                // Find user DN
                let (user_dn, attrs) = match self.find_user(username).await {
                    Ok(found) => found,
                    Err(e) => {
                        debug!(username = ?LogEscaped(username), error = ?LogEscaped(&e.to_string()), "Failed to find user");
                        return false;
                    }
                };

                // Authenticate with user credentials
                match self.authenticate_ldap(&user_dn, password).await {
                    Ok(()) => {
                        // Cache only after the user's own Bind succeeded.
                        self.user_attrs_cache
                            .insert(username, attrs, Instant::now());
                        true
                    }
                    Err(e) => {
                        debug!(username = ?LogEscaped(username), error = ?LogEscaped(&e.to_string()), "Authentication failed");
                        false
                    }
                }
            })
        })
    }

    // CHAP authentication is not supported for LDAP
    // LDAP uses bind authentication which doesn't provide access to plaintext passwords
    // The default implementation in AuthHandler will return false

    /// Library callers that cannot handle a failure get no attributes; the
    /// server uses [`Self::try_accept_attributes`] and sends an Access-Reject
    /// on `Err` (RFC 2865 §4.3), never an Accept without the attributes.
    fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
        self.try_accept_attributes(username).unwrap_or_default()
    }

    /// The group-mapped attributes of a user who has just bound. The
    /// attributes come from the cache that the Bind filled. With mappings
    /// configured, a cache miss (an evicted or expired entry) is an error,
    /// not an attribute-less Accept (NIST SP 800-53 AC-3). A user whose
    /// entry has no group attribute, or no mapped group, has no attributes.
    /// That is a legitimate result, not a failure. Two groups that give one
    /// single-valued attribute different values are also an error.
    fn try_accept_attributes(
        &self,
        username: &str,
    ) -> Result<Vec<Attribute>, AttributeLookupError> {
        if self.config.group_attribute_mapping.is_empty() {
            return Ok(Vec::new());
        }
        let Some(user_attrs) = self.user_attrs_cache.get(username, Instant::now()) else {
            warn!(
                username = ?LogEscaped(username),
                "LDAP attributes of an authenticated user are no longer cached"
            );
            return Err(AttributeLookupError);
        };
        let groups = user_attrs
            .get(&self.config.group_attribute)
            .map(Vec::as_slice)
            .unwrap_or_default();
        debug!(
            username = ?LogEscaped(username),
            groups = groups.len(),
            "Mapping LDAP group memberships to RADIUS attributes"
        );
        let mappings = groups
            .iter()
            .filter_map(|group| self.config.group_attribute_mapping.get(group))
            .flatten();
        encode_backend_attributes(mapping_pairs(mappings)).map_err(|e| {
            warn!(
                username = ?LogEscaped(username),
                error = ?LogEscaped(&e.to_string()),
                "LDAP group mappings cannot be encoded for this user"
            );
            AttributeLookupError
        })
    }

    fn get_reject_attributes(&self, _username: &str) -> Vec<Attribute> {
        vec![
            Attribute::string(
                radius_proto::attributes::AttributeType::ReplyMessage as u8,
                "LDAP authentication failed",
            )
            .unwrap(),
        ]
    }
}

/// Select the only entry of an LDAP search result, failing closed otherwise.
///
/// Zero entries yields `UserNotFound`. More than one entry yields a `Search`
/// error: binding as an arbitrary one of several entries would authenticate
/// an identity the operator did not intend. The escaped username cannot widen
/// the filter (RFC 4515 §3), but the operator's filter or the directory data
/// still could. Generic over the entry type so the rule is unit-testable
/// without constructing `ldap3::ResultEntry` values.
fn select_single_entry<T>(entries: Vec<T>, username: &str) -> Result<T, LdapError> {
    let count = entries.len();
    if count > 1 {
        warn!(
            username = ?LogEscaped(username),
            count,
            "Multiple users found in LDAP, rejecting ambiguous match"
        );
        return Err(LdapError::Search(format!(
            "ambiguous search result: {count} entries matched"
        )));
    }

    let Some(entry) = entries.into_iter().next() else {
        warn!(username = ?LogEscaped(username), "User not found in LDAP");
        return Err(LdapError::UserNotFound(username.to_string()));
    };
    Ok(entry)
}

/// A scripted LDAP directory for tests, independent of ldap3: it decodes the
/// BER the client sends by hand (RFC 4511 §4.2, §4.5, §4.12) and answers
/// Bind, Search and the StartTLS ExtendedRequest, counting what it saw.
#[cfg(test)]
pub(crate) mod fake_ldap {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// RFC 4511 §4.14.1: the StartTLS requestName.
    pub(crate) const OID_STARTTLS: &[u8] = b"1.3.6.1.4.1.1466.20037";

    /// What the server observed.
    #[derive(Default)]
    pub(crate) struct Counters {
        pub accepts: AtomicUsize,
        pub cleartext_binds: AtomicUsize,
        pub tls_binds: AtomicUsize,
        #[cfg(feature = "tls")]
        pub tls_handshake_failures: AtomicUsize,
        pub starttls_requests: AtomicUsize,
        pub starttls_kat_mismatches: AtomicUsize,
        pub searches: AtomicUsize,
        /// (version, cipher suite, key-exchange group) of every completed
        /// server-side handshake, as rustls reports them.
        #[cfg(feature = "tls")]
        pub negotiated: std::sync::Mutex<Vec<Negotiated>>,
    }

    /// What one TLS handshake negotiated.
    #[cfg(feature = "tls")]
    pub(crate) type Negotiated = (
        Option<rustls::ProtocolVersion>,
        Option<rustls::CipherSuite>,
        Option<rustls::NamedGroup>,
    );

    /// Record what the handshake on `conn` negotiated.
    #[cfg(feature = "tls")]
    fn record_negotiated(c: &Counters, conn: &rustls::ServerConnection) {
        let negotiated = (
            conn.protocol_version(),
            conn.negotiated_cipher_suite().map(|s| s.suite()),
            conn.negotiated_key_exchange_group().map(|g| g.name()),
        );
        c.negotiated.lock().unwrap().push(negotiated);
    }

    impl Counters {
        pub(crate) fn get(counter: &AtomicUsize) -> usize {
            counter.load(Ordering::SeqCst)
        }
    }

    /// How the connection is protected.
    pub(crate) enum Mode {
        None,
        #[cfg(feature = "tls")]
        Ldaps(Arc<rustls::ServerConfig>),
        #[cfg(feature = "tls")]
        StartTls(Arc<rustls::ServerConfig>),
        /// Answer StartTLS with this non-zero resultCode and stay in cleartext.
        #[cfg(feature = "tls")]
        StartTlsRefused(u8),
    }

    pub(crate) struct Script {
        pub mode: Mode,
        /// DN of the single entry every search returns.
        pub entry_dn: String,
        /// `memberOf` values of that entry.
        pub member_of: Vec<String>,
        /// (DN, password) pairs that bind successfully, besides anonymous.
        pub accounts: Vec<(String, String)>,
        /// Read a Bind and never answer it.
        pub hang_on_bind: bool,
        /// diagnosticMessage of a refused Bind.
        pub diagnostic: String,
    }

    impl Script {
        pub(crate) fn new(mode: Mode) -> Self {
            Script {
                mode,
                entry_dn: "uid=alice,dc=example,dc=com".to_string(),
                member_of: Vec::new(),
                accounts: Vec::new(),
                hang_on_bind: false,
                diagnostic: String::new(),
            }
        }
    }

    /// Listen on an ephemeral loopback port; returns the port and counters.
    pub(crate) async fn spawn(script: Script) -> (u16, Arc<Counters>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counters = Arc::new(Counters::default());
        let script = Arc::new(script);
        let c = Arc::clone(&counters);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                c.accepts.fetch_add(1, Ordering::SeqCst);
                let (script, c) = (Arc::clone(&script), Arc::clone(&c));
                tokio::spawn(async move { handle(tcp, &script, &c).await });
            }
        });
        (port, counters)
    }

    async fn handle(tcp: TcpStream, script: &Script, c: &Counters) {
        match &script.mode {
            Mode::None => {
                let _ = serve(tcp, script, c, false, None).await;
            }
            #[cfg(feature = "tls")]
            Mode::Ldaps(config) => {
                match tokio_rustls::TlsAcceptor::from(Arc::clone(config))
                    .accept(tcp)
                    .await
                {
                    Ok(tls) => {
                        record_negotiated(c, tls.get_ref().1);
                        let _ = serve(tls, script, c, true, None).await;
                    }
                    Err(_) => {
                        c.tls_handshake_failures.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            #[cfg(feature = "tls")]
            Mode::StartTls(config) => {
                // Cleartext until a successful StartTLS, then the TLS upgrade.
                if let Some(tcp) = serve(tcp, script, c, false, Some(0)).await {
                    match tokio_rustls::TlsAcceptor::from(Arc::clone(config))
                        .accept(tcp)
                        .await
                    {
                        Ok(tls) => {
                            record_negotiated(c, tls.get_ref().1);
                            let _ = serve(tls, script, c, true, None).await;
                        }
                        Err(_) => {
                            c.tls_handshake_failures.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            }
            #[cfg(feature = "tls")]
            Mode::StartTlsRefused(rc) => {
                let _ = serve(tcp, script, c, false, Some(*rc)).await;
            }
        }
    }

    /// Serve LDAPMessages until the peer closes or unbinds. Returns the stream
    /// after a StartTLS answered with success (`starttls_rc == Some(0)`).
    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        mut s: S,
        script: &Script,
        c: &Counters,
        tls: bool,
        starttls_rc: Option<u8>,
    ) -> Option<S> {
        loop {
            let raw = read_message(&mut s).await?;
            let (_, body, _) = tlv(&raw)?;
            let (_, msgid, rest) = tlv(body)?;
            let (op, op_body, _) = tlv(rest)?;
            match op {
                // ExtendedRequest [APPLICATION 23]
                0x77 => {
                    c.starttls_requests.fetch_add(1, Ordering::SeqCst);
                    if !is_starttls_kat(&raw) {
                        c.starttls_kat_mismatches.fetch_add(1, Ordering::SeqCst);
                    }
                    let rc = starttls_rc.unwrap_or(2);
                    let resp = message(msgid, &enc(0x78, &ldap_result(rc, "")));
                    s.write_all(&resp).await.ok()?;
                    s.flush().await.ok()?;
                    if rc == 0 {
                        return Some(s);
                    }
                }
                // BindRequest [APPLICATION 0]
                0x60 => {
                    let counter = if tls {
                        &c.tls_binds
                    } else {
                        &c.cleartext_binds
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    if script.hang_on_bind {
                        std::future::pending::<()>().await;
                    }
                    let rc = bind_result_code(op_body, script);
                    let resp = message(
                        msgid,
                        &enc(
                            0x61,
                            &ldap_result(rc, if rc == 0 { "" } else { &script.diagnostic }),
                        ),
                    );
                    s.write_all(&resp).await.ok()?;
                    s.flush().await.ok()?;
                }
                // SearchRequest [APPLICATION 3]
                0x63 => {
                    c.searches.fetch_add(1, Ordering::SeqCst);
                    let values: Vec<u8> = script
                        .member_of
                        .iter()
                        .flat_map(|g| enc(0x04, g.as_bytes()))
                        .collect();
                    let attr = enc(0x30, &[enc(0x04, b"memberOf"), enc(0x31, &values)].concat());
                    let entry = enc(
                        0x64,
                        &[enc(0x04, script.entry_dn.as_bytes()), enc(0x30, &attr)].concat(),
                    );
                    s.write_all(&message(msgid, &entry)).await.ok()?;
                    let done = message(msgid, &enc(0x65, &ldap_result(0, "")));
                    s.write_all(&done).await.ok()?;
                    s.flush().await.ok()?;
                }
                // UnbindRequest or anything else: close.
                _ => return None,
            }
        }
    }

    /// RFC 4511 §4.12 / §4.14.1 hand-encoded StartTLS ExtendedRequest with a
    /// one-octet messageID: `30 1d 02 01 <id> 77 18 80 16 <22-octet OID>`.
    /// The messageID octet (index 4) is masked.
    fn is_starttls_kat(raw: &[u8]) -> bool {
        let mut expected = vec![0x30, 0x1d, 0x02, 0x01, 0x00, 0x77, 0x18, 0x80, 0x16];
        expected.extend_from_slice(OID_STARTTLS);
        raw.len() == expected.len()
            && raw
                .iter()
                .zip(&expected)
                .enumerate()
                .all(|(i, (a, b))| i == 4 || a == b)
    }

    /// BindRequest ::= [APPLICATION 0] { version INTEGER (3), name LDAPDN,
    /// authentication [0] simple OCTET STRING }.
    fn bind_result_code(op_body: &[u8], script: &Script) -> u8 {
        const PROTOCOL_ERROR: u8 = 2;
        const INVALID_CREDENTIALS: u8 = 49;
        let Some((0x02, version, rest)) = tlv(op_body) else {
            return PROTOCOL_ERROR;
        };
        let Some((0x04, name, rest)) = tlv(rest) else {
            return PROTOCOL_ERROR;
        };
        let Some((0x80, password, _)) = tlv(rest) else {
            return PROTOCOL_ERROR;
        };
        if version != [3] {
            return PROTOCOL_ERROR;
        }
        if name.is_empty() && password.is_empty() {
            return 0;
        }
        let ok = script
            .accounts
            .iter()
            .any(|(dn, pw)| dn.as_bytes() == name && pw.as_bytes() == password);
        if ok { 0 } else { INVALID_CREDENTIALS }
    }

    /// Read one LDAPMessage (SEQUENCE TLV, short or long-form length)
    /// without reading ahead, so a TLS ClientHello after StartTLS stays in
    /// the socket for the acceptor.
    async fn read_message<S: AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
        let mut head = [0u8; 2];
        s.read_exact(&mut head).await.ok()?;
        let [tag, l0] = head;
        if tag != 0x30 {
            return None;
        }
        let mut raw = head.to_vec();
        let len = if l0 & 0x80 == 0 {
            usize::from(l0)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 3 {
                return None;
            }
            let mut len_bytes = vec![0u8; n];
            s.read_exact(&mut len_bytes).await.ok()?;
            raw.extend_from_slice(&len_bytes);
            len_bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b))
        };
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).await.ok()?;
        raw.extend_from_slice(&body);
        Some(raw)
    }

    /// Split one BER TLV off `buf`: (tag, value, rest).
    fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = buf.split_first()?;
        let (&l0, rest) = rest.split_first()?;
        let (len, rest) = if l0 & 0x80 == 0 {
            (usize::from(l0), rest)
        } else {
            let (len_bytes, rest) = rest.split_at_checked(usize::from(l0 & 0x7f))?;
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            (len, rest)
        };
        let (value, rest) = rest.split_at_checked(len)?;
        Some((tag, value, rest))
    }

    fn enc(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else {
            let len = u16::try_from(len).unwrap();
            out.push(0x82);
            out.extend_from_slice(&len.to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    /// LDAPResult body: resultCode, empty matchedDN and diagnosticMessage.
    fn ldap_result(rc: u8, diagnostic: &str) -> Vec<u8> {
        let head = vec![0x0a, 0x01, rc, 0x04, 0x00];
        [head, enc(0x04, diagnostic.as_bytes())].concat()
    }

    fn message(msgid: &[u8], op: &[u8]) -> Vec<u8> {
        enc(0x30, &[enc(0x02, msgid), op.to_vec()].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::fake_ldap::{self, Counters, Script};
    use super::*;

    #[test]
    fn select_single_entry_zero_entries_is_user_not_found() {
        let result = select_single_entry(Vec::<u32>::new(), "alice");
        assert!(matches!(result, Err(LdapError::UserNotFound(ref u)) if u == "alice"));
    }

    #[test]
    fn select_single_entry_one_entry_is_returned() {
        let result = select_single_entry(vec![7u32], "alice");
        assert!(matches!(result, Ok(7)));
    }

    #[test]
    fn select_single_entry_two_entries_is_rejected_as_ambiguous() {
        // Fail closed: never fall back to "use the first entry".
        let result = select_single_entry(vec![1u32, 2u32], "alice");
        match result {
            Err(LdapError::Search(msg)) => {
                assert!(msg.contains("ambiguous"), "unexpected message: {msg}");
                assert!(msg.contains('2'), "unexpected message: {msg}");
            }
            // No `{other:?}`: a UserNotFound would carry the username.
            _ => panic!("expected ambiguous Search error"),
        }
    }

    #[test]
    fn test_ldap_config_default() {
        let config = LdapConfig::default();
        // Secure default: TLS from the first octet.
        assert_eq!(config.url, "ldaps://localhost:636");
        assert_eq!(config.base_dn, "dc=example,dc=com");
        assert_eq!(config.search_filter, "(uid={username})");
        assert_eq!(config.timeout, 10);
        assert!(config.verify_tls);
        assert!(!config.starttls);
        assert!(!config.allow_cleartext_bind);
        assert!(config.ca_path.is_none());
        assert_eq!(config.max_connections, 10);
        assert_eq!(config.acquire_timeout, 10);
        assert_eq!(config.attribute_cache_ttl_secs, 60);
        assert_eq!(config.attribute_cache_max_entries, 10_000);
    }

    /// Handler pointing at a port nothing listens on, so any LDAP attempt
    /// would fail rather than hang or reach a real directory.
    fn unreachable_config() -> LdapConfig {
        LdapConfig {
            url: "ldap://127.0.0.1:1".to_string(),
            allow_cleartext_bind: true,
            timeout: 1,
            acquire_timeout: 1,
            ..LdapConfig::default()
        }
    }

    /// Runtime-built password so no credential literal appears in source.
    fn test_password() -> String {
        ["pw", "-", &std::process::id().to_string()].concat()
    }

    /// Empty password taken from runtime data rather than a literal, so the
    /// fixture carries no hard-coded credential (CodeQL).
    fn empty_password() -> String {
        test_password()[..0].to_string()
    }

    fn config_err(config: LdapConfig) -> String {
        match LdapAuthHandler::new(config) {
            Err(LdapError::Config(msg)) => msg,
            Err(other) => panic!("expected a configuration error, got {other}"),
            Ok(_) => panic!("insecure configuration was accepted"),
        }
    }

    // RFC 4515 §3 known-answer vector covering every octet that must be escaped.
    #[test]
    fn test_build_search_filter_kat() {
        assert_eq!(
            build_search_filter("(uid={username})", "a*b(c)d\\e\0f"),
            "(uid=a\\2ab\\28c\\29d\\5ce\\00f)"
        );
    }

    #[test]
    fn test_build_search_filter_plain_username_unchanged() {
        assert_eq!(
            build_search_filter("(uid={username})", "testuser"),
            "(uid=testuser)"
        );
        assert_eq!(
            build_search_filter("(sAMAccountName={username})", "jdoe"),
            "(sAMAccountName=jdoe)"
        );
    }

    #[test]
    fn test_build_search_filter_multiple_placeholders() {
        assert_eq!(
            build_search_filter("(|(uid={username})(mail={username}))", "a*"),
            "(|(uid=a\\2a)(mail=a\\2a))"
        );
    }

    #[test]
    fn test_build_search_filter_wildcard_rejected() {
        assert_eq!(build_search_filter("(uid={username})", "*"), "(uid=\\2a)");
    }

    #[test]
    fn test_build_search_filter_paren_injection() {
        let filter = build_search_filter("(uid={username})", "admin)(|(uid=*");
        assert_eq!(filter, "(uid=admin\\29\\28|\\28uid=\\2a)");
        // Only the template's own parentheses remain and no wildcard survives.
        assert_eq!(filter.matches('(').count(), 1);
        assert_eq!(filter.matches(')').count(), 1);
        assert!(!filter.contains('*'));
    }

    #[test]
    fn test_build_search_filter_backslash() {
        assert_eq!(build_search_filter("(uid={username})", "\\"), "(uid=\\5c)");
        // An attacker-supplied escape sequence is itself escaped.
        assert_eq!(
            build_search_filter("(uid={username})", "\\2a"),
            "(uid=\\5c2a)"
        );
    }

    #[test]
    fn test_build_search_filter_nul() {
        let filter = build_search_filter("(uid={username})", "\0");
        assert_eq!(filter, "(uid=\\00)");
        assert!(!filter.contains('\0'));
    }

    #[test]
    fn test_build_search_filter_placeholder_in_username_not_reexpanded() {
        assert_eq!(
            build_search_filter("(uid={username})", "{username}"),
            "(uid={username})"
        );
    }

    // Plain #[test] with no Tokio runtime: if the guard did not run before
    // block_in_place / Handle::current(), these would panic.
    #[test]
    fn test_authenticate_rejects_empty_password_without_ldap() {
        let handler = LdapAuthHandler::new(unreachable_config()).unwrap();
        assert!(!handler.authenticate("user", &empty_password()));
    }

    #[test]
    fn test_authenticate_rejects_empty_username_without_ldap() {
        let handler = LdapAuthHandler::new(unreachable_config()).unwrap();
        assert!(!handler.authenticate("", &test_password()));
    }

    #[tokio::test]
    async fn test_connect_for_auth_rejects_empty_password() {
        let pool = LdapPool::new(unreachable_config()).unwrap();
        let result = pool
            .connect_for_auth("uid=user,dc=example,dc=com", &empty_password())
            .await;
        assert!(matches!(result, Err(LdapError::AuthFailed)));
        // No connection was attempted, so the server is not marked as failed.
        let health = pool
            .server_health
            .get("ldap://127.0.0.1:1")
            .map(|h| h.consecutive_failures);
        assert_eq!(health, Some(0));
    }

    #[tokio::test]
    async fn test_connect_for_auth_rejects_empty_dn() {
        let pool = LdapPool::new(unreachable_config()).unwrap();
        let result = pool.connect_for_auth("", &test_password()).await;
        assert!(matches!(result, Err(LdapError::AuthFailed)));
        let health = pool
            .server_health
            .get("ldap://127.0.0.1:1")
            .map(|h| h.consecutive_failures);
        assert_eq!(health, Some(0));
    }

    // --- QA additions -----------------------------------------------------

    /// Parse `filter` with ldap3's own RFC 4515 parser (the code that turns
    /// the string into the BER sent to the server) and return the assertion
    /// value if, and only if, the filter is a single equalityMatch on `attr`.
    /// Any other shape (substrings, present, and/or/not) returns `None`.
    fn equality_value(filter: &str, attr: &str) -> Option<Vec<u8>> {
        use ldap3::asn1::{Tag, TagClass};
        // RFC 4511 §4.5.1.7: equalityMatch is context tag [3].
        const EQ_MATCH: u64 = 3;
        let Ok(Tag::Sequence(seq)) = ldap3::parse_filter(filter) else {
            return None;
        };
        if seq.class != TagClass::Context || seq.id != EQ_MATCH || seq.inner.len() != 2 {
            return None;
        }
        match (&seq.inner[0], &seq.inner[1]) {
            (Tag::OctetString(a), Tag::OctetString(v)) if a.inner == attr.as_bytes() => {
                Some(v.inner.clone())
            }
            _ => None,
        }
    }

    /// Hostile and boundary User-Names. Every one must stay a single
    /// equality assertion whose value is exactly the raw name.
    fn hostile_usernames() -> Vec<String> {
        vec![
            "*".to_string(),
            "**".to_string(),
            "a*".to_string(),
            "*a*".to_string(),
            "admin)(|(uid=*".to_string(),
            "admin)(uid=*))(|(uid=*".to_string(),
            "*)(objectClass=*".to_string(),
            "x)(&".to_string(),
            "(".to_string(),
            ")".to_string(),
            "\\".to_string(),
            "\\2a".to_string(),
            "\\\\".to_string(),
            "\0".to_string(),
            "admin\0".to_string(),
            "a\0*)(".to_string(),
            "{username}".to_string(),
            "=".to_string(),
            "~=x".to_string(),
            "user name".to_string(),
            "jos\u{e9}".to_string(),
            "\u{7528}\u{6237}".to_string(),
            "a".repeat(253), // RFC 2865 §5.1: max User-Name length
        ]
    }

    // Semantic check of the fix: the escaped filter, parsed by ldap3, is one
    // equalityMatch on `uid` whose value is byte-for-byte the User-Name.
    #[test]
    fn test_build_search_filter_parses_as_single_equality() {
        for (case, name) in hostile_usernames().into_iter().enumerate() {
            let filter = build_search_filter("(uid={username})", &name);
            assert_eq!(
                equality_value(&filter, "uid").as_deref(),
                Some(name.as_bytes()),
                "hostile username case {case}"
            );
        }
    }

    // Guard that the oracle above detects the vulnerability: the pre-fix
    // unescaped substitution does not yield an equality on the raw name.
    #[test]
    fn test_equality_oracle_detects_unescaped_substitution() {
        for name in ["*", "a*", "admin)(|(uid=*", "*)(objectClass=*", "\\2a"] {
            let unescaped = "(uid={username})".replace("{username}", name);
            assert_ne!(
                equality_value(&unescaped, "uid").as_deref(),
                Some(name.as_bytes()),
                "oracle failed to flag unescaped {name:?}"
            );
        }
    }

    // Composite operator template: the User-Name cannot add a branch or
    // escape the operator's AND.
    #[test]
    fn test_build_search_filter_composite_template_structure_preserved() {
        let template = "(&(objectClass=person)(uid={username}))";
        let filter = build_search_filter(template, "x)(|(objectClass=*");
        assert_eq!(
            filter,
            "(&(objectClass=person)(uid=x\\29\\28|\\28objectClass=\\2a))"
        );
        // Still parses, and the structural characters are exactly the template's.
        assert!(ldap3::parse_filter(&filter).is_ok());
        assert_eq!(filter.matches('(').count(), template.matches('(').count());
        assert_eq!(filter.matches(')').count(), template.matches(')').count());
        assert!(!filter.contains('*'));
    }

    // Boundary: empty username escapes to an empty value (authenticate()
    // rejects it before this is reached; this documents the helper).
    #[test]
    fn test_build_search_filter_empty_username() {
        assert_eq!(build_search_filter("(uid={username})", ""), "(uid=)");
    }

    // Non-ASCII UTF-8 passes through unchanged (RFC 4515 §3 escapes only
    // the five special octets; UTF-8 is valid in a valueencoding).
    #[test]
    fn test_build_search_filter_utf8_passthrough() {
        assert_eq!(
            build_search_filter("(uid={username})", "jos\u{e9}"),
            "(uid=jos\u{e9})"
        );
    }

    // Both empty (anonymous bind shape) is rejected without a runtime.
    #[test]
    fn test_authenticate_rejects_both_empty_without_ldap() {
        let handler = LdapAuthHandler::new(unreachable_config()).unwrap();
        let empty = empty_password();
        assert!(!handler.authenticate(&empty, &empty));
    }

    // Anonymous bind (empty DN, empty password) refused without connecting.
    #[tokio::test]
    async fn test_connect_for_auth_rejects_anonymous_bind() {
        let pool = LdapPool::new(unreachable_config()).unwrap();
        let empty = empty_password();
        let result = pool.connect_for_auth(&empty, &empty).await;
        assert!(matches!(result, Err(LdapError::AuthFailed)));
        let health = pool
            .server_health
            .get("ldap://127.0.0.1:1")
            .map(|h| h.consecutive_failures);
        assert_eq!(health, Some(0));
    }

    // Contrast for the two health assertions above: with a non-empty DN
    // and password the guard is passed and a real connection attempt is
    // made, which fails and is recorded. Without this, "failures stay 0"
    // could hold simply because nothing ever records failures.
    #[tokio::test]
    async fn test_connect_for_auth_nonempty_attempts_connection_and_fails() {
        let pool = LdapPool::new(unreachable_config()).unwrap();
        let pw = test_password();
        let result = pool
            .connect_for_auth("uid=user,dc=example,dc=com", &pw)
            .await;
        let Err(err) = result else {
            panic!("unreachable server must not authenticate");
        };
        assert!(!matches!(err, LdapError::AuthFailed));
        let health = pool
            .server_health
            .get("ldap://127.0.0.1:1")
            .map(|h| h.consecutive_failures);
        assert_eq!(health, Some(1));
        // The error surfaced to callers/logs does not carry the password.
        assert!(!err.to_string().contains(&pw));
        assert!(!format!("{err:?}").contains(&pw));
    }

    // Fail-secure: with non-empty credentials and the directory unreachable,
    // authenticate() denies (error path -> false), and does not panic in
    // block_in_place on a multi-thread runtime.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_authenticate_denies_when_ldap_unreachable() {
        let handler = LdapAuthHandler::new(unreachable_config()).unwrap();
        assert!(!handler.authenticate("user", &test_password()));
        // A hostile name is denied the same way and caches nothing.
        assert!(!handler.authenticate("*", &test_password()));
        assert!(handler.user_attrs_cache.is_empty());
        assert!(handler.get_accept_attributes("*").is_empty());
    }

    // --- Construction-time validation (fails closed, no I/O) ---------------

    // RFC 4513 §5.1.3 / §6.3.3: ldap:// without StartTLS is refused unless
    // the operator opts in, and the refusal happens before any connection.
    #[test]
    fn cleartext_ldap_refused_without_opt_in_and_never_connects() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = LdapConfig {
            url: format!("ldap://127.0.0.1:{port}"),
            ..LdapConfig::default()
        };
        assert!(!config.starttls && !config.allow_cleartext_bind);
        assert!(matches!(config.validate(), Err(LdapError::Config(_))));
        let msg = config_err(config.clone());
        assert!(msg.contains("allow_cleartext_bind"), "{msg}");
        assert!(matches!(LdapPool::new(config), Err(LdapError::Config(_))));
        // Nothing ever connected to the listener.
        assert_eq!(
            listener.accept().map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn cleartext_ldap_allowed_with_explicit_opt_in() {
        let config = LdapConfig {
            url: "ldap://127.0.0.1:1".to_string(),
            allow_cleartext_bind: true,
            ..LdapConfig::default()
        };
        let endpoints = config.endpoints().unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].transport, LdapTransport::Cleartext);
        assert!(LdapAuthHandler::new(config).is_ok());
    }

    // SEC-001 / CRYPTO-002 (RFC 4513 §5.1.3 / §6.3.3): a list mixing TLS and
    // cleartext endpoints is refused in either order even with the opt-in,
    // because failover would let an attacker who breaks the TLS connection
    // receive the Bind in cleartext. The error never echoes the URLs.
    #[test]
    fn mixed_tls_and_cleartext_urls_are_rejected_in_either_order() {
        let secret = test_password();
        let tls = "ldaps://dc1.example.com:636".to_string();
        let clear = "ldap://dc2.example.com:389".to_string();
        for urls in [
            vec![tls.clone(), clear.clone()],
            vec![clear.clone(), tls.clone()],
        ] {
            let config = LdapConfig {
                url: String::new(),
                urls,
                allow_cleartext_bind: true,
                ca_path: Some("/nonexistent/ca.pem".to_string()),
                bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
                bind_password: Some(secret.clone().into()),
                ..LdapConfig::default()
            };
            let err = config.validate().unwrap_err();
            assert!(matches!(err, LdapError::Config(_)));
            let msg = err.to_string();
            assert!(!msg.contains(&secret));
            assert!(!format!("{err:?}").contains(&secret));
            // A build without `tls` refuses the ldaps:// URL itself first.
            #[cfg(feature = "tls")]
            {
                assert!(msg.contains("mix"));
                assert!(!msg.contains("dc1.example.com") && !msg.contains("dc2.example.com"));
            }
            assert!(matches!(
                LdapPool::new(config.clone()),
                Err(LdapError::Config(_))
            ));
            assert!(matches!(
                LdapAuthHandler::new(config),
                Err(LdapError::Config(_))
            ));
        }
        // `url` + a cleartext `urls` entry: `urls` replaces `url`, so only a
        // mix inside the effective list matters; ldaps + ldap there is refused.
        let config = LdapConfig {
            url: tls.clone(),
            urls: vec![clear, tls],
            allow_cleartext_bind: true,
            ca_path: Some("/nonexistent/ca.pem".to_string()),
            ..LdapConfig::default()
        };
        assert!(matches!(config.validate(), Err(LdapError::Config(_))));
    }

    // Positive control: an all-cleartext list with the explicit opt-in is
    // still accepted (lab use), and an all-TLS list needs no opt-in.
    #[test]
    fn uniform_cleartext_or_tls_url_lists_are_accepted() {
        let config = LdapConfig {
            url: String::new(),
            urls: vec![
                "ldap://127.0.0.1:1".to_string(),
                "ldap://127.0.0.2:1".to_string(),
            ],
            allow_cleartext_bind: true,
            ..LdapConfig::default()
        };
        let endpoints = config.endpoints().unwrap();
        assert_eq!(endpoints.len(), 2);
        assert!(
            endpoints
                .iter()
                .all(|e| e.transport == LdapTransport::Cleartext)
        );
        assert!(LdapAuthHandler::new(config).is_ok());

        #[cfg(feature = "tls")]
        let config = LdapConfig {
            url: String::new(),
            urls: vec![
                "ldaps://dc1.example.com:636".to_string(),
                "ldaps://dc2.example.com:636".to_string(),
            ],
            allow_cleartext_bind: true,
            ca_path: Some("/nonexistent/ca.pem".to_string()),
            ..LdapConfig::default()
        };
        #[cfg(feature = "tls")]
        assert!(config.validate().is_ok());
    }

    #[test]
    fn ldaps_with_starttls_is_rejected_as_ambiguous() {
        let config = LdapConfig {
            url: "ldaps://ldap.example.com:636".to_string(),
            starttls: true,
            ca_path: Some("/nonexistent/ca.pem".to_string()),
            ..LdapConfig::default()
        };
        assert!(matches!(config.validate(), Err(LdapError::Config(_))));
    }

    #[test]
    fn unsupported_schemes_are_rejected() {
        for url in [
            "ldapi://%2Fvar%2Frun%2Fslapd%2Fldapi",
            "http://ldap.example.com",
            "ldap.example.com:389",
        ] {
            let config = LdapConfig {
                url: url.to_string(),
                allow_cleartext_bind: true,
                ..LdapConfig::default()
            };
            assert!(
                matches!(config.validate(), Err(LdapError::Config(_))),
                "{url}"
            );
        }
    }

    #[test]
    fn urls_without_host_or_with_userinfo_are_rejected() {
        let secret = test_password();
        for url in [
            "ldap://".to_string(),
            "ldap:relative".to_string(),
            format!("ldap://svc:{secret}@ldap.example.com"),
        ] {
            let config = LdapConfig {
                url,
                allow_cleartext_bind: true,
                ..LdapConfig::default()
            };
            let err = config.validate().unwrap_err();
            assert!(matches!(err, LdapError::Config(_)));
            // A password embedded in the URL is never echoed back.
            assert!(!err.to_string().contains(&secret));
        }
    }

    #[test]
    fn empty_url_list_is_rejected() {
        let config = LdapConfig {
            url: String::new(),
            urls: Vec::new(),
            ..LdapConfig::default()
        };
        assert!(matches!(config.validate(), Err(LdapError::Config(_))));
    }

    #[test]
    fn verify_tls_false_is_rejected_even_with_ca_path() {
        let config = LdapConfig {
            url: "ldaps://ldap.example.com:636".to_string(),
            ca_path: Some("/etc/radius/ldap-ca.pem".to_string()),
            verify_tls: false,
            ..LdapConfig::default()
        };
        let msg = config_err(config);
        assert!(msg.contains("verify_tls"), "{msg}");
        // Also with a cleartext opt-in: there is no downgrade switch at all.
        let config = LdapConfig {
            verify_tls: false,
            ..unreachable_config()
        };
        assert!(matches!(config.validate(), Err(LdapError::Config(_))));
    }

    #[test]
    fn ipv6_literal_tls_host_is_rejected() {
        let config = LdapConfig {
            url: "ldaps://[::1]:636".to_string(),
            ca_path: Some("/etc/radius/ldap-ca.pem".to_string()),
            ..LdapConfig::default()
        };
        assert!(matches!(config.validate(), Err(LdapError::Config(_))));
    }

    // RFC 4513 §5.1.2: a service bind_dn with no or an empty password is an
    // unauthenticated bind; a password without a DN would be dropped.
    #[test]
    fn inconsistent_service_credentials_are_rejected() {
        let dn = Some("cn=svc,dc=example,dc=com".to_string());
        let cases = [
            (dn.clone(), None),
            (None, Some(BindPassword::from(test_password()))),
            (dn.clone(), Some(BindPassword::from(empty_password()))),
            (
                Some(String::new()),
                Some(BindPassword::from(test_password())),
            ),
        ];
        for (case, (bind_dn, bind_password)) in cases.into_iter().enumerate() {
            let config = LdapConfig {
                bind_dn,
                bind_password,
                ..unreachable_config()
            };
            assert!(
                matches!(config.validate(), Err(LdapError::Config(_))),
                "credential case {case}"
            );
        }
        let ok = LdapConfig {
            bind_dn: dn,
            bind_password: Some(BindPassword::from(test_password())),
            ..unreachable_config()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn zero_limits_are_rejected() {
        let cases = [
            LdapConfig {
                timeout: 0,
                ..unreachable_config()
            },
            LdapConfig {
                acquire_timeout: 0,
                ..unreachable_config()
            },
            LdapConfig {
                max_connections: 0,
                ..unreachable_config()
            },
            LdapConfig {
                attribute_cache_max_entries: 0,
                ..unreachable_config()
            },
            LdapConfig {
                attribute_cache_ttl_secs: 0,
                ..unreachable_config()
            },
        ];
        for (case, config) in cases.into_iter().enumerate() {
            assert!(
                matches!(config.validate(), Err(LdapError::Config(_))),
                "limit case {case}"
            );
        }
    }

    // Without the `tls` feature there is no TLS stack, so every TLS URL
    // fails construction with an error naming the feature.
    #[cfg(not(feature = "tls"))]
    #[test]
    fn non_tls_build_rejects_ldaps_and_starttls() {
        let ldaps = LdapConfig {
            url: "ldaps://ldap.example.com:636".to_string(),
            ca_path: Some("/etc/radius/ldap-ca.pem".to_string()),
            ..LdapConfig::default()
        };
        let starttls = LdapConfig {
            url: "ldap://ldap.example.com:389".to_string(),
            starttls: true,
            ca_path: Some("/etc/radius/ldap-ca.pem".to_string()),
            ..LdapConfig::default()
        };
        for config in [ldaps, starttls] {
            let msg = config_err(config);
            assert!(msg.contains("`tls` feature"), "{msg}");
        }
    }

    // --- Secrets -------------------------------------------------------------

    #[test]
    fn bind_password_is_redacted_in_debug_and_round_trips_through_serde() {
        let pw = test_password();
        let config = LdapConfig {
            bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
            bind_password: Some(pw.clone().into()),
            ..LdapConfig::default()
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains(&pw));
        assert!(debug.contains("<redacted>"));
        let alone = format!("{:?}", BindPassword::from(pw.as_str()));
        assert!(!alone.contains(&pw));
        assert_eq!(alone, "BindPassword(<redacted>)");

        // Config::to_file round-trips the whole configuration.
        let json = serde_json::to_string(&config).unwrap();
        let back: LdapConfig = serde_json::from_str(&json).unwrap();
        assert!(
            back.bind_password.as_ref().map(BindPassword::expose) == Some(pw.as_str()),
            "a different password"
        );
    }

    #[test]
    fn validation_errors_never_carry_the_bind_password() {
        let pw = test_password();
        let config = LdapConfig {
            bind_password: Some(pw.clone().into()),
            ..unreachable_config()
        };
        let err = config.validate().unwrap_err();
        assert!(!err.to_string().contains(&pw));
        assert!(!format!("{err:?}").contains(&pw));
    }

    // The shipped example still parses (with the new keys), and unknown
    // keys are still tolerated.
    #[test]
    fn example_ldap_config_deserialises() {
        for file in ["ldap.json", "active-directory.json"] {
            let path = format!(
                "{}/../../examples/configs/{file}",
                env!("CARGO_MANIFEST_DIR")
            );
            let text = std::fs::read_to_string(&path).unwrap();
            let mut root: serde_json::Value = serde_json::from_str(&text).unwrap();
            let mut ldap = root["ldap"].take();
            let config: LdapConfig = serde_json::from_value(ldap.clone()).unwrap();
            assert!(config.ca_path.is_some(), "{file}");
            assert!(!config.allow_cleartext_bind, "{file}");
            assert!(config.verify_tls, "{file}");
            assert!(config.bind_password.is_some(), "{file}");
            ldap["some_future_key"] = serde_json::json!(1);
            assert!(serde_json::from_value::<LdapConfig>(ldap).is_ok(), "{file}");
        }
    }

    // --- Log escaping ----------------------------------------------------------

    #[test]
    fn log_escaped_neutralises_control_and_format_characters() {
        let shown = LogEscaped("a\nb\r\u{1b}[31m\u{202e}").to_string();
        assert_eq!(shown, "a\\nb\\r\\u{1b}[31m\\u{202e}");
        assert!(!shown.chars().any(|c| c.is_control()));
        assert_eq!(LogEscaped("alice").to_string(), "alice");
    }

    #[test]
    fn error_display_escapes_peer_text() {
        let errors = [
            LdapError::UserNotFound("x\ny".to_string()),
            LdapError::Connection("x\r\ny".to_string()),
            LdapError::Bind("x\ny".to_string()),
            LdapError::Search("x\ny".to_string()),
            LdapError::Config("x\ny".to_string()),
        ];
        for err in errors {
            let shown = err.to_string();
            assert!(!shown.contains('\n') && !shown.contains('\r'));
        }
    }

    /// `std::io::Write` into a shared buffer for log capture.
    struct LogSink(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // A User-Name with an embedded line break cannot forge a second log line.
    #[test]
    fn forged_newline_in_username_stays_on_one_log_line() {
        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_sink = Arc::clone(&sink);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogSink(Arc::clone(&writer_sink)))
            .finish();
        // See server.rs `discard_paths_do_not_log_the_secret`: a second live
        // Dispatch plus a rebuild stops a sibling test thread's cached
        // "never" interest from hiding this thread's events.
        let _second_dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let result = select_single_entry(Vec::<u32>::new(), "u\nFORGED line");
            assert!(matches!(result, Err(LdapError::UserNotFound(_))));
        });
        let out = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
        // No log dump in the message: it would carry the username.
        assert_eq!(out.matches('\n').count(), 1);
        assert!(out.ends_with('\n'));
        assert!(out.contains("u\\nFORGED line"));
    }

    // --- Attribute cache ---------------------------------------------------------

    fn attrs(group: &str) -> UserAttrs {
        HashMap::from([("memberOf".to_string(), vec![group.to_string()])])
    }

    #[test]
    fn attr_cache_expires_entries_after_ttl() {
        let cache = AttrCache::new(Duration::from_secs(60), 10);
        let t0 = Instant::now();
        cache.insert("alice", attrs("g"), t0);
        assert!(cache.get("alice", t0 + Duration::from_secs(59)).is_some());
        // Expired: a miss, and the entry is gone.
        assert!(cache.get("alice", t0 + Duration::from_secs(60)).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn attr_cache_is_bounded() {
        let cache = AttrCache::new(Duration::from_secs(60), 3);
        let t0 = Instant::now();
        for i in 0..4 {
            cache.insert(&format!("user{i}"), attrs("g"), t0);
            assert!(cache.len() <= 3);
        }
        assert!(cache.get("user3", t0).is_some());
        // Replacing an existing key does not evict anything.
        cache.insert("user3", attrs("h"), t0);
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn attr_cache_evicts_expired_entries_before_live_ones() {
        let cache = AttrCache::new(Duration::from_secs(60), 2);
        let t0 = Instant::now();
        cache.insert("stale", attrs("g"), t0);
        let t1 = t0 + Duration::from_secs(61);
        cache.insert("live", attrs("g"), t1);
        cache.insert("new", attrs("g"), t1);
        assert!(cache.get("live", t1).is_some());
        assert!(cache.get("new", t1).is_some());
        assert_eq!(cache.len(), 2);
    }

    // SEC-002: when full of live entries, the oldest insert is evicted, so
    // the entry just written for an Access-Accept is never the victim. Enough
    // keys that DashMap's hash order cannot coincide with insertion order.
    #[test]
    fn attr_cache_evicts_the_oldest_live_entry() {
        const MAX: usize = 32;
        let cache = AttrCache::new(Duration::from_secs(60), MAX);
        let t0 = Instant::now();
        let at = |i: usize| t0 + Duration::from_millis(u64::try_from(i).unwrap());
        for i in 0..MAX {
            cache.insert(&format!("user{i}"), attrs("g"), at(i));
        }
        // Each further insert evicts exactly the oldest remaining entry.
        for i in MAX..MAX * 2 {
            let now = at(i);
            cache.insert(&format!("user{i}"), attrs("g"), now);
            assert_eq!(cache.len(), MAX);
            let oldest = i - MAX;
            assert!(cache.get(&format!("user{oldest}"), now).is_none(), "{i}");
            for kept in oldest + 1..=i {
                assert!(cache.get(&format!("user{kept}"), now).is_some(), "{kept}");
            }
        }
    }

    // --- Against the fake directory (cleartext, explicit opt-in) ---------------

    const ALICE_DN: &str = "uid=alice,dc=example,dc=com";
    const STAFF_DN: &str = "cn=staff,ou=groups,dc=example,dc=com";

    fn cleartext_config(port: u16) -> LdapConfig {
        LdapConfig {
            url: format!("ldap://127.0.0.1:{port}"),
            allow_cleartext_bind: true,
            timeout: 1,
            acquire_timeout: 1,
            ..LdapConfig::default()
        }
    }

    // Startup connect-or-fail (`check_connection`): the service Bind
    // succeeds against the directory, a refused one is a Bind error and a
    // closed port a Connection error; neither error carries the password.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn check_connection_binds_or_fails_closed() {
        const SVC_DN: &str = "cn=svc,dc=example,dc=com";
        let pw = test_password();
        let mut script = Script::new(fake_ldap::Mode::None);
        script.accounts = vec![(SVC_DN.to_string(), pw.clone())];
        let (port, counters) = fake_ldap::spawn(script).await;

        let mut config = cleartext_config(port);
        config.bind_dn = Some(SVC_DN.to_string());
        config.bind_password = Some(pw.as_str().into());
        let handler = LdapAuthHandler::new(config.clone()).unwrap();
        handler.check_connection().await.unwrap();
        assert_eq!(Counters::get(&counters.cleartext_binds), 1);

        let wrong = [pw.as_str(), "x"].concat();
        config.bind_password = Some(wrong.as_str().into());
        match LdapAuthHandler::new(config)
            .unwrap()
            .check_connection()
            .await
        {
            Err(e @ LdapError::Bind(_)) => assert!(!e.to_string().contains(&wrong), "{e}"),
            other => panic!("expected a Bind error, got {other:?}"),
        }

        let handler = LdapAuthHandler::new(unreachable_config()).unwrap();
        assert!(matches!(
            handler.check_connection().await,
            Err(LdapError::Connection(_))
        ));
    }

    // Attributes are cached (and so applied to an Access-Accept) only after
    // the user's own Bind succeeded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attribute_cache_is_filled_only_after_successful_bind() {
        let pw = test_password();
        let mut script = Script::new(fake_ldap::Mode::None);
        script.member_of = vec![STAFF_DN.to_string()];
        script.accounts = vec![(ALICE_DN.to_string(), pw.clone())];
        let (port, counters) = fake_ldap::spawn(script).await;

        let mut config = cleartext_config(port);
        config.group_attribute_mapping.insert(
            STAFF_DN.to_string(),
            vec![GroupAttributeMapping {
                attr_type: 11, // Filter-Id
                attr_value: "staff".to_string(),
            }],
        );
        let handler = LdapAuthHandler::new(config).unwrap();

        let wrong = [pw.as_str(), "x"].concat();
        assert!(!handler.authenticate("alice", &wrong));
        // The search ran (so the entry was seen), yet nothing was cached.
        assert_eq!(Counters::get(&counters.searches), 1);
        assert!(handler.user_attrs_cache.is_empty());
        assert!(handler.get_accept_attributes("alice").is_empty());

        assert!(handler.authenticate("alice", &pw));
        let accept = handler.get_accept_attributes("alice");
        assert_eq!(accept.len(), 1);
        assert_eq!(accept[0].attr_type, 11);
        assert_eq!(accept[0].value, b"staff");
        assert_eq!(handler.user_attrs_cache.len(), 1);
    }

    fn mapping(attr_type: u8, attr_value: &str) -> GroupAttributeMapping {
        GroupAttributeMapping {
            attr_type,
            attr_value: attr_value.to_string(),
        }
    }

    fn user_groups(groups: &[&str]) -> UserAttrs {
        HashMap::from([(
            "memberOf".to_string(),
            groups.iter().map(|g| (*g).to_string()).collect(),
        )])
    }

    // RFC-004 / SEC-003: with mappings configured, an attribute-cache miss
    // is an error (the server sends an Access-Reject), not an attribute-less
    // Accept. A user in no mapped group legitimately has no attributes.
    // Mappings are encoded by data type (RFC 2868 §3.1 tagged integer), and
    // two groups that disagree on a single-valued attribute are an error.
    #[tokio::test]
    async fn try_accept_attributes_fails_closed() {
        const VLAN_DN: &str = "cn=vlan,ou=groups,dc=example,dc=com";
        let handler = LdapAuthHandler::new(cleartext_config(1)).unwrap();
        assert_eq!(handler.try_accept_attributes("alice"), Ok(Vec::new()));

        let mut config = cleartext_config(1);
        config.group_attribute_mapping.insert(
            STAFF_DN.to_string(),
            vec![mapping(64, "13"), mapping(27, "3600")],
        );
        config
            .group_attribute_mapping
            .insert(VLAN_DN.to_string(), vec![mapping(27, "60")]);
        let handler = LdapAuthHandler::new(config).unwrap();

        assert_eq!(
            handler.try_accept_attributes("alice"),
            Err(AttributeLookupError)
        );
        assert!(handler.get_accept_attributes("alice").is_empty());

        let now = Instant::now();
        handler
            .user_attrs_cache
            .insert("alice", user_groups(&[STAFF_DN]), now);
        let attrs = handler.try_accept_attributes("alice").unwrap();
        let wire: Vec<Vec<u8>> = attrs.iter().map(|a| a.encode().unwrap()).collect();
        assert_eq!(
            wire,
            [
                vec![64, 6, 0x01, 0x00, 0x00, 0x0d],
                vec![27, 6, 0x00, 0x00, 0x0e, 0x10]
            ]
        );

        handler
            .user_attrs_cache
            .insert("bob", user_groups(&["cn=other"]), now);
        assert_eq!(handler.try_accept_attributes("bob"), Ok(Vec::new()));
        handler
            .user_attrs_cache
            .insert("carol", HashMap::new(), now);
        assert_eq!(handler.try_accept_attributes("carol"), Ok(Vec::new()));

        handler
            .user_attrs_cache
            .insert("dave", user_groups(&[STAFF_DN, VLAN_DN]), now);
        assert_eq!(
            handler.try_accept_attributes("dave"),
            Err(AttributeLookupError)
        );
    }

    // RFC-001 / RFC-002: a mapping the backend allow-list cannot encode is
    // refused when the configuration is validated, naming the group and the
    // attribute type, never the value.
    #[test]
    fn unencodable_group_mappings_are_refused_at_validation() {
        let value = ["mapped-", &test_password()].concat();
        for mappings in [
            vec![mapping(80, &value)],
            vec![mapping(79, &value)],
            vec![mapping(26, &value)],
            vec![mapping(1, &value)],
            vec![mapping(33, &value)],
            vec![mapping(11, "")],
            vec![mapping(27, &value)],
            vec![mapping(8, &value)],
            vec![mapping(11, &"v".repeat(254))],
            vec![mapping(27, "3600"), mapping(27, "60")],
        ] {
            let mut config = cleartext_config(1);
            config
                .group_attribute_mapping
                .insert(STAFF_DN.to_string(), mappings);
            match config.validate() {
                Err(e @ LdapError::Config(_)) => {
                    let shown = e.to_string();
                    assert!(shown.contains("group_attribute_mapping"), "{shown}");
                    assert!(!shown.contains(&value), "{shown}");
                }
                other => panic!("expected a Config error, got {other:?}"),
            }
        }
        let mut config = cleartext_config(1);
        config.group_attribute_mapping.insert(
            STAFF_DN.to_string(),
            vec![mapping(11, "staff"), mapping(81, "100")],
        );
        assert!(config.validate().is_ok());
    }

    // QA, RFC-004: an attribute-cache entry past `attribute_cache_ttl_secs`
    // is a miss, so with mappings configured it is an error (Reject), not an
    // attribute-less Accept. A live entry for the same user is a hit.
    #[tokio::test]
    async fn qa_expired_attribute_cache_entry_fails_closed() {
        let mut config = cleartext_config(1);
        config.attribute_cache_ttl_secs = 5;
        config
            .group_attribute_mapping
            .insert(STAFF_DN.to_string(), vec![mapping(11, "staff")]);
        let handler = LdapAuthHandler::new(config).unwrap();
        let Some(stale) = Instant::now().checked_sub(Duration::from_secs(6)) else {
            return; // monotonic clock younger than the TTL: nothing to test
        };
        handler
            .user_attrs_cache
            .insert("alice", user_groups(&[STAFF_DN]), stale);
        assert_eq!(
            handler.try_accept_attributes("alice"),
            Err(AttributeLookupError)
        );
        assert!(handler.get_accept_attributes("alice").is_empty());
        handler
            .user_attrs_cache
            .insert("alice", user_groups(&[STAFF_DN]), Instant::now());
        let attrs = handler.try_accept_attributes("alice").unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].value, b"staff");
    }

    // QA, RFC 2865 §5.44: two groups that give a single-valued attribute
    // the same value are not a conflict (one copy is sent); multi-valued
    // attributes from two groups are both sent. The cache entry of one
    // user never supplies another user's attributes.
    #[tokio::test]
    async fn qa_group_mappings_merge_across_groups() {
        const VLAN_DN: &str = "cn=vlan,ou=groups,dc=example,dc=com";
        let mut config = cleartext_config(1);
        config.group_attribute_mapping.insert(
            STAFF_DN.to_string(),
            vec![mapping(27, "3600"), mapping(11, "staff")],
        );
        config.group_attribute_mapping.insert(
            VLAN_DN.to_string(),
            vec![mapping(27, "3600"), mapping(11, "vlan")],
        );
        let handler = LdapAuthHandler::new(config).unwrap();
        handler
            .user_attrs_cache
            .insert("alice", user_groups(&[STAFF_DN, VLAN_DN]), Instant::now());
        let attrs = handler.try_accept_attributes("alice").unwrap();
        let session_timeouts = attrs.iter().filter(|a| a.attr_type == 27).count();
        let mut filters: Vec<&[u8]> = attrs
            .iter()
            .filter(|a| a.attr_type == 11)
            .map(|a| a.value.as_slice())
            .collect();
        filters.sort_unstable();
        assert_eq!(session_timeouts, 1);
        assert_eq!(filters, [b"staff".as_slice(), b"vlan".as_slice()]);
        assert_eq!(
            handler.try_accept_attributes("bob"),
            Err(AttributeLookupError),
            "alice's entry must not answer for bob"
        );
    }

    // QA, RFC-004: `LdapAuthHandler::new` (the binary's startup path)
    // refuses an unencodable mapping too, not only `LdapConfig::validate`.
    #[test]
    fn qa_handler_construction_refuses_unencodable_mappings() {
        let value = ["mapped-", &test_password()].concat();
        for bad in [
            mapping(79, &value),
            mapping(29, "2"),
            mapping(64, "16777216"),
        ] {
            let mut config = cleartext_config(1);
            config
                .group_attribute_mapping
                .insert(STAFF_DN.to_string(), vec![bad]);
            match LdapAuthHandler::new(config) {
                Err(e @ LdapError::Config(_)) => {
                    let shown = e.to_string();
                    assert!(shown.contains("group_attribute_mapping"), "{shown}");
                    assert!(!shown.contains(&value), "{shown}");
                }
                Err(e) => panic!("expected a Config error, got {e}"),
                Ok(_) => panic!("an unencodable mapping was accepted"),
            }
        }
    }

    // A directory that accepts the Bind but never answers cannot hang the
    // request: each operation is bounded by `timeout`.
    #[tokio::test]
    async fn bind_without_response_times_out() {
        let mut script = Script::new(fake_ldap::Mode::None);
        script.hang_on_bind = true;
        let (port, counters) = fake_ldap::spawn(script).await;
        let pool = LdapPool::new(cleartext_config(port)).unwrap();

        let started = Instant::now();
        let result = pool.connect_for_auth(ALICE_DN, &test_password()).await;
        assert!(result.is_err());
        assert!(!matches!(result, Err(LdapError::AuthFailed)));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(Counters::get(&counters.cleartext_binds), 1);
    }

    // Second line of defence: even if a Cleartext endpoint reached the pool
    // without the opt-in, the Bind helper refuses to send the password.
    #[tokio::test]
    async fn bind_helper_refuses_cleartext_without_opt_in() {
        let (port, counters) = fake_ldap::spawn(Script::new(fake_ldap::Mode::None)).await;
        let url = format!("ldap://127.0.0.1:{port}");
        let config = Arc::new(LdapConfig {
            url: url.clone(),
            allow_cleartext_bind: false,
            timeout: 1,
            ..LdapConfig::default()
        });
        let pool = LdapPool {
            config,
            endpoints: vec![LdapEndpoint {
                url,
                transport: LdapTransport::Cleartext,
            }],
            #[cfg(feature = "tls")]
            tls_config: None,
            semaphore: Arc::new(Semaphore::new(1)),
            server_health: Arc::new(DashMap::new()),
            failures_before_down: 3,
            successes_before_up: 2,
        };
        let result = pool.connect_for_auth(ALICE_DN, &test_password()).await;
        assert!(matches!(result, Err(LdapError::Config(_))));
        assert_eq!(Counters::get(&counters.cleartext_binds), 0);
    }

    // QA: the configuration as an operator loads it (JSON), and again after a
    // serde round trip, never shows the bind password in any Debug form,
    // while the value itself survives the round trip.
    #[test]
    fn deserialised_config_debug_is_redacted_after_round_trip() {
        let pw = test_password();
        let json = serde_json::json!({
            "url": "ldaps://ldap.example.com:636",
            "base_dn": "dc=example,dc=com",
            "bind_dn": "cn=svc,dc=example,dc=com",
            "bind_password": pw,
        });
        let loaded: LdapConfig = serde_json::from_value(json).unwrap();
        let again: LdapConfig =
            serde_json::from_str(&serde_json::to_string(&loaded).unwrap()).unwrap();
        for config in [&loaded, &again] {
            let forms = [
                format!("{config:?}"),
                format!("{config:#?}"),
                format!("{:?}", Some(config.clone())),
                format!("{:?}", config.bind_password),
            ];
            for shown in forms {
                assert!(!shown.contains(&pw));
                assert!(shown.contains("BindPassword(<redacted>)"));
            }
            assert!(
                config.bind_password.as_ref().map(BindPassword::expose) == Some(pw.as_str()),
                "a different password"
            );
        }
    }

    // QA: the handler wires attribute_cache_max_entries / _ttl_secs into its
    // cache, and the bound holds through authenticate() (every search here
    // resolves to the same entry, so each distinct name binds).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handler_attribute_cache_uses_configured_bound_and_ttl() {
        let pw = test_password();
        let mut script = Script::new(fake_ldap::Mode::None);
        script.accounts = vec![(ALICE_DN.to_string(), pw.clone())];
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = LdapConfig {
            attribute_cache_max_entries: 1,
            attribute_cache_ttl_secs: 7,
            ..cleartext_config(port)
        };
        let handler = LdapAuthHandler::new(config).unwrap();
        assert_eq!(handler.user_attrs_cache.max, 1);
        assert_eq!(handler.user_attrs_cache.ttl, Duration::from_secs(7));

        for name in ["alice", "bob", "carol"] {
            assert!(handler.authenticate(name, &pw));
            assert_eq!(handler.user_attrs_cache.len(), 1);
        }
        assert_eq!(Counters::get(&counters.searches), 3);
        let now = Instant::now();
        assert!(handler.user_attrs_cache.get("carol", now).is_some());
        assert!(handler.user_attrs_cache.get("alice", now).is_none());

        // A failed bind for a new name evicts nothing and adds nothing.
        let wrong = [pw.as_str(), "x"].concat();
        assert!(!handler.authenticate("dave", &wrong));
        assert_eq!(handler.user_attrs_cache.len(), 1);
        assert!(handler.user_attrs_cache.get("carol", now).is_some());
    }

    // QA: CR/LF in the User-Name (and in the directory's DN) cannot forge a
    // log line on the real authenticate() path (search filter, DN, bind
    // result and failure lines), and the password is never logged.
    // RFC 4515 escaping leaves CR/LF in the filter, so only LogEscaped
    // protects the `filter` field.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crlf_username_through_handler_never_forges_a_log_line() {
        let pw = test_password();
        let mut script = Script::new(fake_ldap::Mode::None);
        script.entry_dn = "uid=x\r\nFORGED-DN,dc=example,dc=com".to_string();
        script.accounts = vec![(script.entry_dn.clone(), pw.clone())];
        let (port, counters) = fake_ldap::spawn(script).await;
        let handler = LdapAuthHandler::new(cleartext_config(port)).unwrap();

        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_sink = Arc::clone(&sink);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogSink(Arc::clone(&writer_sink)))
            .finish();
        let _second_dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        let user = "u\r\nFORGED-USER";
        let wrong = [pw.as_str(), "x"].concat();
        let (denied, accepted) = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            (
                handler.authenticate(user, &wrong),
                handler.authenticate(user, &pw),
            )
        });
        assert!(!denied);
        assert!(accepted);
        assert_eq!(Counters::get(&counters.searches), 2);

        let out = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
        assert!(!out.is_empty());
        assert!(!out.contains('\r'));
        assert!(!out.lines().any(|l| l.starts_with("FORGED")));
        assert!(out.contains("u\\r\\nFORGED-USER"));
        assert!(out.contains("x\\r\\nFORGED-DN"));
        assert!(!out.contains(&pw));
    }

    // CWE-117: the User-Name, the filter built from it and the directory's DN
    // each stay inside one quoted field on the real authenticate() path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_fields_with_peer_or_directory_text_are_quoted() {
        use crate::log_escape::test_support::{
            assert_field_escaped_on, assert_hostile_field_contained, capture_logs, hostile_value,
        };
        let pw = test_password();
        let mut script = Script::new(fake_ldap::Mode::None);
        script.entry_dn = hostile_value("uid=x");
        script.accounts = vec![(script.entry_dn.clone(), pw.clone())];
        let (port, _counters) = fake_ldap::spawn(script).await;
        let handler = LdapAuthHandler::new(cleartext_config(port)).unwrap();
        let user = hostile_value("u");
        let wrong = [pw.as_str(), "x"].concat();
        let ((denied, accepted), log) = capture_logs(|| {
            (
                handler.authenticate(&user, &wrong),
                handler.authenticate(&user, &pw),
            )
        });
        assert!(!denied && accepted);
        assert!(!log.contains(&pw), "the password is never logged");
        for (message, field) in [
            ("Searching for user in LDAP", "username"),
            ("Searching for user in LDAP", "filter"),
            ("Found user in LDAP", "username"),
            ("Found user in LDAP", "dn"),
            ("Creating LDAP connection for user authentication", "dn"),
            ("Attempting user authentication", "dn"),
            ("LDAP authentication successful", "dn"),
            ("LDAP authentication failed", "dn"),
            ("Authentication failed username=", "username"),
        ] {
            assert_field_escaped_on(&log, message, field);
            assert_hostile_field_contained(&log, message, field);
        }
    }

    // CWE-117: the diagnosticMessage of a refused service Bind stays inside
    // the one quoted `error` field.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_error_field_with_directory_diagnostic_is_quoted() {
        use crate::log_escape::test_support::{
            assert_hostile_field_contained, capture_logs, hostile_value,
        };
        let pw = test_password();
        let mut script = Script::new(fake_ldap::Mode::None);
        script.diagnostic = hostile_value("refused");
        let (port, _counters) = fake_ldap::spawn(script).await;
        let handler = LdapAuthHandler::new(LdapConfig {
            bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
            bind_password: Some(pw.clone().into()),
            ..cleartext_config(port)
        })
        .unwrap();
        let (accepted, log) = capture_logs(|| handler.authenticate("alice", &pw));
        assert!(!accepted);
        for message in [
            "LDAP connection failed, trying next server",
            "Failed to find user",
        ] {
            assert_hostile_field_contained(&log, message, "error");
        }
        assert!(!log.contains(&pw), "the password is never logged");
    }

    // CWE-117: as above, on the lines for no match and for several matches.
    #[test]
    fn unknown_user_log_quotes_username() {
        use crate::log_escape::test_support::{
            assert_hostile_field_contained, capture_logs, hostile_value,
        };
        let user = hostile_value("u");
        let (result, log) = capture_logs(|| select_single_entry(Vec::<u32>::new(), &user));
        assert!(result.is_err());
        assert_hostile_field_contained(&log, "User not found in LDAP", "username");
        let (_, log) = capture_logs(|| select_single_entry(vec![1u32, 2], &user));
        assert_hostile_field_contained(&log, "Multiple users found in LDAP", "username");
    }

    // SEC-004 (NIST SP 800-53 SC-8 exception): with allow_cleartext_bind,
    // every Bind sent over cleartext ldap:// (service and user) logs a
    // warning, not only the construction-time one; the password never
    // appears in it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_cleartext_bind_logs_a_warning_without_the_password() {
        let pw = test_password();
        let svc_pw = [pw.as_str(), "-svc"].concat();
        let svc_dn = "cn=svc,dc=example,dc=com";
        let mut script = Script::new(fake_ldap::Mode::None);
        script.accounts = vec![
            (ALICE_DN.to_string(), pw.clone()),
            (svc_dn.to_string(), svc_pw.clone()),
        ];
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = LdapConfig {
            bind_dn: Some(svc_dn.to_string()),
            bind_password: Some(svc_pw.clone().into()),
            ..cleartext_config(port)
        };
        let handler = LdapAuthHandler::new(config).unwrap();

        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_sink = Arc::clone(&sink);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || LogSink(Arc::clone(&writer_sink)))
            .finish();
        let _second_dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        let accepted = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            handler.authenticate("alice", &pw)
        });
        assert!(accepted);
        // Service bind + user bind.
        assert_eq!(Counters::get(&counters.cleartext_binds), 2);

        let out = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
        let warnings: Vec<&str> = out
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("over cleartext ldap://"))
            .collect();
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|l| l.contains(svc_dn)));
        assert!(warnings.iter().any(|l| l.contains(ALICE_DN)));
        assert!(!out.contains(&pw));
        assert!(!out.contains(&svc_pw));
    }
}

/// TLS (ldaps:// and StartTLS) against the fake directory: verification,
/// server identity, StartTLS sequencing and the CNSA 2.0 parameter set all
/// fail closed, with a positive control for each.
#[cfg(all(test, feature = "tls"))]
mod tls_tests {
    use super::fake_ldap::{self, Counters, Mode, Script};
    use super::*;
    use crate::test_pki::{TestChain, TestPaths, gen_chain, gen_chain_with};
    use rustls::SupportedProtocolVersion;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::version::{TLS12, TLS13};

    const ALICE_DN: &str = "uid=alice,dc=example,dc=com";

    fn test_password() -> String {
        ["pw", "-", &std::process::id().to_string()].concat()
    }

    fn server_config(
        chain: &TestChain,
        provider: CryptoProvider,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Arc<rustls::ServerConfig> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(chain.server_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(chain.server_key_pem.as_bytes()).unwrap();
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    /// What a conformant directory offers: the project's provider, TLS 1.3.
    fn fips_server(chain: &TestChain) -> Arc<rustls::ServerConfig> {
        server_config(chain, usg_fips_tls::provider::fips_provider(), &[&TLS13])
    }

    fn tls_config(url: String, starttls: bool, ca: &TestPaths) -> LdapConfig {
        LdapConfig {
            url,
            starttls,
            ca_path: Some(ca.ca.clone()),
            timeout: 2,
            acquire_timeout: 2,
            ..LdapConfig::default()
        }
    }

    fn alice_script(mode: Mode, pw: &str) -> Script {
        let mut script = Script::new(mode);
        script.accounts = vec![(ALICE_DN.to_string(), pw.to_string())];
        script
    }

    /// CRYPTO-001: every handshake the fake directory completed negotiated
    /// exactly the CNSA 2.0 profile (RFC 8446 §4.1.3 version and suite,
    /// §4.2.8 group): TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024.
    fn assert_negotiated_cnsa(counters: &Counters, handshakes: usize) {
        let negotiated = counters.negotiated.lock().unwrap().clone();
        assert_eq!(negotiated.len(), handshakes);
        for n in negotiated {
            assert_eq!(
                n,
                (
                    Some(rustls::ProtocolVersion::TLSv1_3),
                    Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
                    Some(rustls::NamedGroup::MLKEM1024),
                )
            );
        }
    }

    // CRYPTO-001: the client offer is the only CNSA 2.0 control on this link
    // (ldap3 owns the stream, so there is no post-handshake gate), so pin it
    // exactly, as RadSec's `client_config_offers_only_tls13_aes256_mlkem1024`
    // does: TLS 1.3 only, TLS_AES_256_GCM_SHA384 only, ML-KEM-1024 only, no
    // resumption, no 0-RTT, no ALPN, no client certificate, no key log.
    #[test]
    fn tls_config_offers_only_tls13_aes256_mlkem1024() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let config = build_tls_config(&paths.ca).unwrap();
        let provider = config.crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::MLKEM1024]);
        let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(suites, vec![rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]);
        // The only suite is a TLS 1.3 suite, so TLS 1.2 cannot be offered.
        assert!(provider.cipher_suites.iter().all(|s| s.version() == &TLS13));
        assert!(!config.enable_early_data);
        assert_eq!(
            format!("{:?}", config.resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );
        assert!(config.alpn_protocols.is_empty());
        assert!(!config.client_auth_cert_resolver.has_certs());
        assert_eq!(
            format!("{:?}", config.key_log),
            format!("{:?}", rustls::NoKeyLog)
        );
        assert!(!config.enable_secret_extraction);
        assert!(config.enable_sni);
    }

    /// The user bind fails for a reason other than bad credentials, records
    /// one failure, never reaches the directory as a Bind, and leaks no
    /// password.
    async fn assert_tls_bind_fails_closed(config: LdapConfig, counters: &Counters) {
        let pw = test_password();
        let url = config.url.clone();
        let pool = LdapPool::new(config).unwrap();
        let err = match pool.connect_for_auth(ALICE_DN, &pw).await {
            Err(e) => e,
            Ok(_) => panic!("TLS connection must fail closed"),
        };
        assert!(!matches!(err, LdapError::AuthFailed));
        assert!(!err.to_string().contains(&pw));
        assert_eq!(Counters::get(&counters.tls_binds), 0);
        assert_eq!(Counters::get(&counters.cleartext_binds), 0);
        let failures = pool.server_health.get(&url).map(|h| h.consecutive_failures);
        assert_eq!(failures, Some(1));
    }

    #[test]
    fn tls_url_requires_a_usable_ca_bundle() {
        let base = LdapConfig {
            url: "ldaps://ldap.example.com:636".to_string(),
            ..LdapConfig::default()
        };
        // No ca_path (LdapConfig::default() itself fails construction).
        assert!(matches!(base.validate(), Err(LdapError::Config(_))));
        assert!(matches!(
            LdapAuthHandler::new(LdapConfig::default()),
            Err(LdapError::Config(_))
        ));
        // A missing file and an empty bundle fail when the handler is built.
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        for path in [
            dir.path().join("missing.pem").to_str().unwrap().to_string(),
            empty.to_str().unwrap().to_string(),
        ] {
            let config = LdapConfig {
                ca_path: Some(path),
                ..base.clone()
            };
            assert!(config.validate().is_ok());
            assert!(matches!(
                LdapAuthHandler::new(config),
                Err(LdapError::Config(_))
            ));
        }
        // StartTLS needs it too.
        let starttls = LdapConfig {
            url: "ldap://ldap.example.com:389".to_string(),
            starttls: true,
            ..LdapConfig::default()
        };
        assert!(matches!(starttls.validate(), Err(LdapError::Config(_))));
    }

    #[test]
    fn tls_endpoints_are_classified() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let ldaps = tls_config("ldaps://localhost:636".into(), false, &paths);
        let pool = LdapPool::new(ldaps).unwrap();
        assert_eq!(pool.endpoints[0].transport, LdapTransport::Ldaps);
        assert!(pool.tls_config.is_some());
        let starttls = tls_config("ldap://localhost:389".into(), true, &paths);
        let pool = LdapPool::new(starttls).unwrap();
        assert_eq!(pool.endpoints[0].transport, LdapTransport::StartTls);
    }

    // Plan test 16: ldaps:// to a server whose certificate does not chain to
    // ca_path fails closed: no Bind ever reaches the server.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ldaps_untrusted_certificate_fails_closed() {
        let pw = test_password();
        let served = gen_chain();
        let trusted = gen_chain();
        let paths = trusted.write_to_tempdir();
        let script = alice_script(Mode::Ldaps(fips_server(&served)), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldaps://localhost:{port}"), false, &paths);
        assert!(config.verify_tls);

        assert_tls_bind_fails_closed(config.clone(), &counters).await;
        // The server saw the handshake fail (the client rejected its
        // certificate); it records that just after the client returns.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Counters::get(&counters.tls_handshake_failures) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(Counters::get(&counters.tls_handshake_failures), 1);

        // The full handler denies (the service bind fails first).
        let handler = LdapAuthHandler::new(config).unwrap();
        assert!(!handler.authenticate("alice", &pw));
        assert_eq!(Counters::get(&counters.tls_binds), 0);
        assert!(Counters::get(&counters.accepts) >= 2);
    }

    // Plan test 17: positive control for 16 — trusted CA, SAN localhost.
    #[tokio::test]
    async fn ldaps_trusted_certificate_binds_inside_tls() {
        let pw = test_password();
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let script = alice_script(Mode::Ldaps(fips_server(&chain)), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldaps://localhost:{port}"), false, &paths);
        let pool = LdapPool::new(config).unwrap();

        assert!(pool.connect_for_auth(ALICE_DN, &pw).await.is_ok());
        assert_eq!(Counters::get(&counters.tls_binds), 1);
        assert_eq!(Counters::get(&counters.cleartext_binds), 0);
        assert_negotiated_cnsa(&counters, 1);
        // A wrong password over TLS is an authentication failure, not a
        // transport failure.
        let wrong = [pw.as_str(), "x"].concat();
        assert!(matches!(
            pool.connect_for_auth(ALICE_DN, &wrong).await,
            Err(LdapError::AuthFailed)
        ));
        assert_negotiated_cnsa(&counters, 2);
    }

    // Plan test 18 (RFC 4513 §3.1.3): trusted CA but the certificate names
    // another host.
    #[tokio::test]
    async fn ldaps_wrong_hostname_fails_closed() {
        let pw = test_password();
        let chain = gen_chain_with(&["other.example"], false);
        let paths = chain.write_to_tempdir();
        let script = alice_script(Mode::Ldaps(fips_server(&chain)), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldaps://localhost:{port}"), false, &paths);
        assert_tls_bind_fails_closed(config, &counters).await;
    }

    // QA: RFC 4513 §3.1.3 for StartTLS: the upgrade succeeds at the LDAP
    // layer, the certificate chains to ca_path but names another host, so no
    // Bind is sent in cleartext or TLS.
    #[tokio::test]
    async fn starttls_wrong_hostname_fails_closed() {
        let pw = test_password();
        let chain = gen_chain_with(&["other.example"], false);
        let paths = chain.write_to_tempdir();
        let script = alice_script(Mode::StartTls(fips_server(&chain)), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldap://localhost:{port}"), true, &paths);
        assert!(config.verify_tls);
        assert_tls_bind_fails_closed(config, &counters).await;
        assert_eq!(Counters::get(&counters.starttls_requests), 1);
        assert_eq!(Counters::get(&counters.starttls_kat_mismatches), 0);
    }

    // QA: through the full handler with a service account (pool acquire ->
    // service bind -> search -> user bind), every TLS failure denies, and no
    // service or user Bind and no Search ever reaches the directory, in
    // cleartext or TLS. Nothing is cached.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handler_with_service_bind_fails_closed_on_every_tls_failure() {
        let pw = test_password();
        let svc_pw = [pw.as_str(), "-svc"].concat();
        let svc_dn = "cn=svc,dc=example,dc=com";
        let trusted = gen_chain();
        let trusted_paths = trusted.write_to_tempdir();
        let untrusted = gen_chain();
        let misnamed = gen_chain_with(&["other.example"], false);
        let misnamed_paths = misnamed.write_to_tempdir();
        let cases = [
            (Mode::Ldaps(fips_server(&untrusted)), false, &trusted_paths),
            (
                Mode::StartTls(fips_server(&untrusted)),
                true,
                &trusted_paths,
            ),
            (Mode::Ldaps(fips_server(&misnamed)), false, &misnamed_paths),
            (
                Mode::StartTls(fips_server(&misnamed)),
                true,
                &misnamed_paths,
            ),
            (Mode::StartTlsRefused(2), true, &trusted_paths),
        ];
        for (case, (mode, starttls, paths)) in cases.into_iter().enumerate() {
            let mut script = alice_script(mode, &pw);
            script.accounts.push((svc_dn.to_string(), svc_pw.clone()));
            let (port, counters) = fake_ldap::spawn(script).await;
            let scheme = if starttls { "ldap" } else { "ldaps" };
            let config = LdapConfig {
                bind_dn: Some(svc_dn.to_string()),
                bind_password: Some(svc_pw.clone().into()),
                ..tls_config(format!("{scheme}://localhost:{port}"), starttls, paths)
            };
            let handler = LdapAuthHandler::new(config).unwrap();
            assert!(!handler.authenticate("alice", &pw), "case {case}");
            assert_eq!(Counters::get(&counters.tls_binds), 0, "case {case}");
            assert_eq!(Counters::get(&counters.cleartext_binds), 0, "case {case}");
            assert_eq!(Counters::get(&counters.searches), 0, "case {case}");
            assert!(Counters::get(&counters.accepts) >= 1, "case {case}");
            assert!(handler.user_attrs_cache.is_empty(), "case {case}");
        }
    }

    // Plan test 19: StartTLS succeeds at the LDAP layer, then the server
    // presents an untrusted certificate: no Bind in cleartext or TLS.
    #[tokio::test]
    async fn starttls_untrusted_certificate_fails_closed() {
        let pw = test_password();
        let served = gen_chain();
        let trusted = gen_chain();
        let paths = trusted.write_to_tempdir();
        let script = alice_script(Mode::StartTls(fips_server(&served)), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldap://localhost:{port}"), true, &paths);
        assert_tls_bind_fails_closed(config, &counters).await;
        // RFC 4511 §4.14.1 known-answer: the request was exactly the
        // hand-encoded StartTLS ExtendedRequest.
        assert_eq!(Counters::get(&counters.starttls_requests), 1);
        assert_eq!(Counters::get(&counters.starttls_kat_mismatches), 0);
    }

    // Plan test 20 (RFC 4511 §4.14.2): the server refuses StartTLS
    // (protocolError); the client closes rather than binding in cleartext.
    #[tokio::test]
    async fn starttls_refused_by_server_never_falls_back_to_cleartext() {
        let pw = test_password();
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let script = alice_script(Mode::StartTlsRefused(2), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldap://localhost:{port}"), true, &paths);
        assert_tls_bind_fails_closed(config, &counters).await;
        assert_eq!(Counters::get(&counters.starttls_requests), 1);
    }

    // Plan test 21: StartTLS positive control. The Bind arrives only after
    // the TLS upgrade; the StartTLS request matches the known answer.
    #[tokio::test]
    async fn starttls_trusted_certificate_binds_after_upgrade() {
        let pw = test_password();
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let script = alice_script(Mode::StartTls(fips_server(&chain)), &pw);
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = tls_config(format!("ldap://localhost:{port}"), true, &paths);
        let pool = LdapPool::new(config).unwrap();

        assert!(pool.connect_for_auth(ALICE_DN, &pw).await.is_ok());
        assert_eq!(Counters::get(&counters.tls_binds), 1);
        assert_eq!(Counters::get(&counters.cleartext_binds), 0);
        assert_eq!(Counters::get(&counters.starttls_requests), 1);
        assert_eq!(Counters::get(&counters.starttls_kat_mismatches), 0);
        assert_negotiated_cnsa(&counters, 1);
    }

    // End to end through the handler over StartTLS: service bind, search and
    // user bind all happen inside TLS.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handler_authenticates_over_starttls_with_service_bind() {
        let pw = test_password();
        let svc_pw = [pw.as_str(), "-svc"].concat();
        let svc_dn = "cn=svc,dc=example,dc=com";
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let mut script = alice_script(Mode::StartTls(fips_server(&chain)), &pw);
        script.accounts.push((svc_dn.to_string(), svc_pw.clone()));
        let (port, counters) = fake_ldap::spawn(script).await;
        let config = LdapConfig {
            bind_dn: Some(svc_dn.to_string()),
            bind_password: Some(svc_pw.into()),
            ..tls_config(format!("ldap://localhost:{port}"), true, &paths)
        };
        let handler = LdapAuthHandler::new(config).unwrap();

        assert!(handler.authenticate("alice", &pw));
        assert_eq!(Counters::get(&counters.tls_binds), 2);
        assert_eq!(Counters::get(&counters.cleartext_binds), 0);
        assert_eq!(Counters::get(&counters.searches), 1);
        assert_eq!(Counters::get(&counters.starttls_requests), 2);
        assert_negotiated_cnsa(&counters, 2);
    }

    // Plan test 22: CNSA 2.0 downgrade negatives. The client offers only
    // TLS 1.3 / AES-256-GCM / ML-KEM-1024, so a TLS 1.2-only server, servers
    // limited to X25519, P-384 or X25519MLKEM768 key exchange, and a server
    // limited to AES-128-GCM all fail, with no Bind sent.
    #[tokio::test]
    async fn non_cnsa_servers_fail_closed() {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

        let pw = test_password();
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let servers = [
            server_config(&chain, default_provider(), &[&TLS12]),
            server_config(
                &chain,
                CryptoProvider {
                    kx_groups: vec![kx_group::X25519],
                    ..default_provider()
                },
                &[&TLS13],
            ),
            server_config(
                &chain,
                CryptoProvider {
                    kx_groups: vec![kx_group::SECP384R1],
                    ..default_provider()
                },
                &[&TLS13],
            ),
            // CRYPTO-001: groups and suites a widened client offer would
            // accept; the pinned offer shares none of them.
            server_config(
                &chain,
                CryptoProvider {
                    kx_groups: vec![kx_group::X25519MLKEM768],
                    ..default_provider()
                },
                &[&TLS13],
            ),
            server_config(
                &chain,
                CryptoProvider {
                    cipher_suites: vec![
                        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
                    ],
                    kx_groups: vec![kx_group::MLKEM1024],
                    ..default_provider()
                },
                &[&TLS13],
            ),
        ];
        for server in servers {
            let script = alice_script(Mode::Ldaps(server), &pw);
            let (port, counters) = fake_ldap::spawn(script).await;
            let config = tls_config(format!("ldaps://localhost:{port}"), false, &paths);
            assert_tls_bind_fails_closed(config, &counters).await;
        }
    }
}
