//! Verified, fail-closed transport for every PostgreSQL connection the server
//! opens (the authentication backend and the accounting store).
//!
//! # Transport security
//!
//! sqlx's own TLS cannot be pinned to the project's CNSA 2.0 profile (its
//! rustls configuration hard-codes the default provider and protocol set and
//! adds the Mozilla roots next to any configured CA), so no sqlx TLS feature
//! is enabled. Instead this module runs an in-process TLS bridge:
//!
//! - sqlx connects, with `sslmode=disable`, to a private Unix-domain socket in
//!   a fresh 0700 directory. The bridge accepts a connection only from this
//!   process (peer uid and PID checked).
//! - For each such connection the bridge opens TCP to the configured
//!   `host:port`, sends the PostgreSQL `SSLRequest`, and on `S` performs a
//!   TLS 1.3 handshake with the usg-fips-tls provider: `TLS13_AES_256_GCM_SHA384`
//!   and ML-KEM-1024 only, the `ca_path` bundle as the only trust anchors, the
//!   `host` checked against the certificate SANs, no resumption, ALPN
//!   `postgresql`. The negotiated parameters are re-checked with
//!   `usg_fips_tls::params::enforce_fips_parameters` before a byte of the
//!   PostgreSQL protocol is relayed.
//! - Until authentication completes the bridge inspects backend messages and
//!   drops the connection if the server asks for cleartext (3) or MD5 (5)
//!   password authentication, so sqlx never sends the password or its MD5
//!   hash. SCRAM-SHA-256 passes.
//!
//! The URL form of configuration is not accepted: a URL can carry `sslmode`,
//! `sslrootcert`, a Unix-socket host and the password, all of which this
//! module would otherwise have to filter. Cleartext needs the explicit
//! `allow_cleartext` opt-in, which is exclusive with `ca_path`. A build
//! without the `tls` feature, or a non-Unix build, refuses every TLS
//! configuration rather than downgrading.

#[cfg(all(feature = "tls", unix))]
mod bridge;
#[cfg(all(feature = "tls", unix))]
mod wire;

use crate::log_escape::LogEscaped;
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use std::fmt;
use std::time::Duration;
use thiserror::Error;
use tracing::warn;
use zeroize::Zeroizing;

/// Database password.
///
/// Held in [`Zeroizing`] so it is wiped when the configuration is dropped.
/// `Debug` never prints it. Serialisation is transparent (a JSON string), so
/// `Config::to_file` still round-trips it. `${VAR}` is expanded by
/// `Config::from_file`.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DbPassword(Zeroizing<String>);

// The only field is `Zeroizing`, so dropping the struct wipes all of it.
impl zeroize::ZeroizeOnDrop for DbPassword {}

impl DbPassword {
    /// The password, for the sqlx connect options only.
    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Expand `${VAR}` references from the environment, keeping the result in
    /// [`Zeroizing`] storage (the old value is wiped when replaced).
    pub(crate) fn expand_env(&mut self) -> Result<(), crate::config::ConfigError> {
        // The process environment itself still holds the value; a
        // `password_file` option would avoid that.
        self.0 = crate::config::expand_env_vars(&self.0)?;
        Ok(())
    }
}

impl fmt::Debug for DbPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DbPassword(<redacted>)")
    }
}

impl From<String> for DbPassword {
    fn from(value: String) -> Self {
        DbPassword(Zeroizing::new(value))
    }
}

impl From<&str> for DbPassword {
    fn from(value: &str) -> Self {
        DbPassword(Zeroizing::new(value.to_string()))
    }
}

/// Refusal stub for the removed URL keys (`postgres.url`,
/// `accounting_database_url`).
///
/// Deserialise only, so an old configuration fails validation with a
/// migration message instead of silently losing its database. A URL may hold
/// a password, so the value is zeroized on drop and never displayed.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct LegacyDbUrl(Zeroizing<String>);

// The only field is `Zeroizing`, so dropping the struct wipes all of it.
impl zeroize::ZeroizeOnDrop for LegacyDbUrl {}

impl fmt::Debug for LegacyDbUrl {
    /// Length only, like the other key-bearing types.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LegacyDbUrl(<redacted>, {} bytes)", self.0.len())
    }
}

/// Connection settings for one PostgreSQL server.
///
/// TLS is the default and cannot be turned off without `allow_cleartext`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgConnectionConfig {
    /// DNS name or IP literal of the server. This is also the TLS identity:
    /// it must match a SAN of the server certificate.
    pub host: String,

    /// TCP port (default 5432).
    #[serde(default = "default_port")]
    pub port: u16,

    /// Database name.
    pub database: String,

    /// Role to log in as.
    pub username: String,

    /// Role password (SCRAM-SHA-256). `${VAR}` is expanded at load.
    pub password: DbPassword,

    /// PEM bundle of the CA(s) that issue the server certificate; the only
    /// trust anchors. Required unless `allow_cleartext`.
    #[serde(default)]
    pub ca_path: Option<String>,

    /// Connect without TLS. Lab use only: credentials and query data cross
    /// the network unencrypted and the server is not authenticated. Mutually
    /// exclusive with `ca_path`.
    #[serde(default)]
    pub allow_cleartext: bool,

    /// Bound, in seconds, on each of the TCP connect, the `SSLRequest`
    /// answer and the TLS handshake (default 10).
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,

    /// Parent directory for the TLS bridge's private socket directory
    /// (default: the system temporary directory). Must be a writable
    /// directory owned by root or the server's uid, and not writable by
    /// group or others unless the sticky bit is set (as on `/tmp`); anything
    /// else is refused, because another uid could swap the socket. The path
    /// is resolved once at start-up (`canonicalize`); the checks and the
    /// socket path sqlx uses refer to the resolved directory, so a symlink
    /// repointed later has no effect.
    #[serde(default)]
    pub socket_dir: Option<String>,
}

fn default_port() -> u16 {
    5432
}

fn default_connect_timeout() -> u64 {
    10
}

impl Default for PgConnectionConfig {
    /// A template only: it has no password and no `ca_path`, so it does not
    /// validate.
    fn default() -> Self {
        PgConnectionConfig {
            host: "localhost".to_string(),
            port: default_port(),
            database: "radius".to_string(),
            username: "radius".to_string(),
            password: DbPassword::default(),
            ca_path: None,
            allow_cleartext: false,
            connect_timeout_secs: default_connect_timeout(),
            socket_dir: None,
        }
    }
}

/// Whether this build can run the TLS bridge.
const TLS_BRIDGE_AVAILABLE: bool = cfg!(all(feature = "tls", unix));

impl PgConnectionConfig {
    /// Check the configuration without touching the network or the file
    /// system (the CA bundle is read when the pool is built). `at` names the
    /// configuration key in error messages.
    ///
    /// # Errors
    /// [`PgConnectError::Config`] naming the first problem. The message never
    /// contains the password.
    pub fn validate(&self, at: &str) -> Result<(), PgConnectError> {
        let err = |msg: String| Err(PgConnectError::Config(format!("{at}.{msg}")));

        if self.host.is_empty() {
            return err("host is required".into());
        }
        if self.host.starts_with('/') {
            return err(format!(
                "host {}: Unix-socket paths are not supported; use a DNS name or IP address",
                self.host
            ));
        }
        if self
            .host
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace())
        {
            return err(format!(
                "host {}: must not contain whitespace or control characters",
                self.host
            ));
        }
        if self.port == 0 {
            return err("port must not be 0".into());
        }
        if self.database.is_empty() {
            return err("database is required".into());
        }
        if self.username.is_empty() {
            return err("username is required".into());
        }
        if self.password.is_empty() {
            return err("password is required".into());
        }
        if self.connect_timeout_secs == 0 {
            return err("connect_timeout_secs must be at least 1".into());
        }
        if self.socket_dir.as_deref() == Some("") {
            return err("socket_dir must not be empty when set".into());
        }
        let has_ca = self.ca_path.as_deref().is_some_and(|p| !p.is_empty());
        if self.allow_cleartext {
            if self.ca_path.is_some() {
                return err("ca_path and allow_cleartext are mutually exclusive".into());
            }
            return Ok(());
        }
        if !has_ca {
            return err(
                // No apostrophes or quotes: `Display` runs the message through
                // `escape_debug`, which would print them as `\'` / `\"`.
                "ca_path is required (the CA bundle that issued the PostgreSQL server \
                 certificate); set allow_cleartext = true only for lab use"
                    .into(),
            );
        }
        if !TLS_BRIDGE_AVAILABLE {
            return err(
                "host: TLS to PostgreSQL requires the `tls` feature on a Unix platform; this \
                 build has neither"
                    .into(),
            );
        }
        #[cfg(all(feature = "tls", unix))]
        if rustls::pki_types::ServerName::try_from(self.host.as_str()).is_err() {
            return err(format!(
                "host {}: not a valid TLS server name (DNS name or IP address)",
                self.host
            ));
        }
        Ok(())
    }
}

/// The accounting store's database (`accounting_database` in the server
/// configuration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountingDatabaseConfig {
    /// Server, credentials and transport.
    pub connection: PgConnectionConfig,

    /// Pool size (default 10).
    #[serde(default = "default_acct_max_connections")]
    pub max_connections: u32,

    /// Seconds to wait for a pooled connection, including opening one
    /// (default 30).
    #[serde(default = "default_acct_acquire_timeout")]
    pub acquire_timeout_secs: u64,

    /// Start even though the role can change or erase accounting records
    /// (default false: such a role is refused at startup, NIST SP 800-53
    /// AU-9). Logged as a warning at every start. A missing schema or grant
    /// is refused either way.
    #[serde(default)]
    pub allow_privileged_role: bool,
}

fn default_acct_max_connections() -> u32 {
    10
}

fn default_acct_acquire_timeout() -> u64 {
    30
}

impl AccountingDatabaseConfig {
    /// Validate the block (no I/O).
    ///
    /// # Errors
    /// [`PgConnectError::Config`] naming the first problem.
    pub fn validate(&self) -> Result<(), PgConnectError> {
        self.connection.validate("accounting_database.connection")?;
        if self.max_connections == 0 {
            return Err(PgConnectError::Config(
                "accounting_database.max_connections must be at least 1".into(),
            ));
        }
        if self.acquire_timeout_secs == 0 {
            return Err(PgConnectError::Config(
                "accounting_database.acquire_timeout_secs must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// The negotiated TLS parameters of the most recent bridged connection.
#[cfg(feature = "tls")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub version: Option<rustls::ProtocolVersion>,
    pub suite: Option<rustls::CipherSuite>,
    pub group: Option<rustls::NamedGroup>,
}

/// Human name of a PostgreSQL authentication request code.
fn auth_name(code: u32) -> &'static str {
    match code {
        3 => "cleartext password authentication",
        5 => "MD5 password authentication",
        _ => "an authentication method",
    }
}

/// Why a bridged connection failed. Holds no secret and no protocol bytes
/// from the server.
#[derive(Debug, Clone, Error)]
pub enum PgTlsFailure {
    #[error("TCP connect failed: {0:?}")]
    Connect(std::io::ErrorKind),
    /// `"TCP connect"`, `"SSLRequest"`, `"TLS handshake"` or `"TLS close"`.
    #[error("timed out during {0}")]
    Timeout(&'static str),
    #[error("server refused TLS (SSLRequest answered 'N')")]
    ServerRefusedTls,
    #[error("server sent an error instead of an SSLRequest answer (not shown)")]
    ServerErrorBeforeTls,
    #[error("unexpected SSLRequest answer 0x{0:02x}")]
    UnexpectedSslResponse(u8),
    /// The rustls error text.
    #[error("TLS handshake failed: {}", .0.escape_debug())]
    Handshake(String),
    #[error("negotiated TLS parameters outside the CNSA allow-list: {}", .0.escape_debug())]
    DisallowedParameters(String),
    #[error(
        "server requested {} (code {}); only SCRAM-SHA-256 or no password is allowed",
        auth_name(*.0),
        .0
    )]
    AuthMethodRefused(u32),
    #[error("malformed server message: {0}")]
    Malformed(&'static str),
    #[error("I/O error on the TLS connection: {0:?}")]
    Io(std::io::ErrorKind),
}

/// Error building a PostgreSQL pool. `Display` escapes control characters
/// and never includes the password.
#[derive(Debug, Error)]
pub enum PgConnectError {
    /// The configuration is insecure, incomplete or unusable.
    #[error("PostgreSQL configuration error: {}", .0.escape_debug())]
    Config(String),
    /// The TLS bridge refused or failed the connection.
    #[error("PostgreSQL TLS error: {0}")]
    Tls(PgTlsFailure),
    /// sqlx failed (authentication, database error, pool timeout).
    #[error("PostgreSQL connection error: {}", .0.escape_debug())]
    Connect(String),
}

/// A sqlx pool plus, on the TLS path, the bridge that carries it.
///
/// Fields drop in declaration order: the pool first, then the bridge (which
/// removes its socket directory). There is deliberately no `Debug` impl:
/// sqlx's `PgConnectOptions` prints the password in its derived `Debug`.
pub struct PgTransportPool {
    pool: PgPool,
    #[cfg(all(feature = "tls", unix))]
    bridge: Option<bridge::PgTlsBridge>,
}

impl PgTransportPool {
    /// The sqlx pool. A clone that outlives this value stops working: the
    /// bridge (and its socket) goes with it, so connections fail closed.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// TLS parameters of the most recent bridged connection (`None` on the
    /// cleartext path).
    #[cfg(feature = "tls")]
    pub fn last_negotiated(&self) -> Option<Negotiated> {
        #[cfg(unix)]
        {
            self.bridge.as_ref().and_then(|b| b.last_negotiated())
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Close the pool's connections, then stop the bridge, letting its
    /// relays end their TLS sessions with close_notify (bounded) first.
    pub async fn close(self) {
        self.pool.close().await;
        #[cfg(all(feature = "tls", unix))]
        if let Some(bridge) = self.bridge {
            bridge.shutdown().await;
        }
    }

    /// The bridge's private socket directory, for tests.
    #[cfg(all(test, feature = "tls", unix))]
    pub(crate) fn bridge_dir(&self) -> Option<std::path::PathBuf> {
        self.bridge.as_ref().map(|b| b.dir().to_path_buf())
    }
}

/// Validate `conn`, open a pool of up to `max_connections` and establish one
/// connection, so a bad CA, host name, key-exchange group, authentication
/// method or password fails here rather than on first use.
///
/// The connect options are set explicitly and built without `~/.pgpass`.
/// On the TLS path sqlx is never given the host (it connects to the bridge's
/// socket), so `PGHOST`/`PGHOSTADDR`/`PGSSLMODE` have no effect. `PGOPTIONS`
/// is still read by sqlx (operator environment).
///
/// # Errors
/// [`PgConnectError`]: `Config` for a configuration problem, `Tls` when the
/// bridge refused or failed the connection, `Connect` for any other sqlx
/// failure.
pub async fn connect_pool(
    conn: &PgConnectionConfig,
    max_connections: u32,
    acquire_timeout: Duration,
) -> Result<PgTransportPool, PgConnectError> {
    conn.validate("connection")?;
    if max_connections == 0 {
        return Err(PgConnectError::Config(
            "max_connections must be at least 1".into(),
        ));
    }
    if acquire_timeout.is_zero() {
        return Err(PgConnectError::Config(
            "acquire timeout must be at least 1 second".into(),
        ));
    }

    // TODO(gap): sqlx keeps its own copy of the password (`PgConnectOptions`)
    // and the SCRAM-derived keys in memory that is not zeroized; upstream sqlx
    // has no `Zeroizing` support. `PgTransportPool` has no `Debug` so the
    // options are never formatted.
    let options = PgConnectOptions::new_without_pgpass()
        .username(&conn.username)
        .password(conn.password.expose())
        .database(&conn.database)
        .port(conn.port)
        .ssl_mode(PgSslMode::Disable)
        .application_name("usg-radius");
    let pool_options = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(acquire_timeout);

    if !conn.allow_cleartext {
        return connect_tls(conn, options, pool_options, max_connections).await;
    }

    warn!(
        host = ?LogEscaped(&conn.host),
        port = conn.port,
        database = ?LogEscaped(&conn.database),
        "PostgreSQL cleartext connection enabled by allow_cleartext; credentials and query data \
         cross the network unencrypted"
    );
    let options = options.host(&conn.host);
    let pool = pool_options
        .connect_with(options)
        .await
        .map_err(|e| PgConnectError::Connect(e.to_string()))?;
    Ok(PgTransportPool {
        pool,
        #[cfg(all(feature = "tls", unix))]
        bridge: None,
    })
}

#[cfg(all(feature = "tls", unix))]
async fn connect_tls(
    conn: &PgConnectionConfig,
    options: PgConnectOptions,
    pool_options: PgPoolOptions,
    max_connections: u32,
) -> Result<PgTransportPool, PgConnectError> {
    let started = std::time::Instant::now();
    let bridge = bridge::PgTlsBridge::start(conn, max_connections)?;
    tracing::debug!(
        host = ?LogEscaped(&conn.host),
        port = conn.port,
        database = ?LogEscaped(&conn.database),
        "Opening PostgreSQL pool over the TLS bridge"
    );
    match pool_options
        .connect_with(options.socket(bridge.dir()))
        .await
    {
        Ok(pool) => Ok(PgTransportPool {
            pool,
            bridge: Some(bridge),
        }),
        // The bridge records why it dropped a connection before dropping it,
        // so a failure from this attempt is visible here.
        Err(e) => Err(match bridge.failure_since(started) {
            Some(failure) => PgConnectError::Tls(failure),
            None => PgConnectError::Connect(e.to_string()),
        }),
    }
}

/// Fail closed: without the bridge there is no TLS (`validate` refuses this
/// configuration first; this is the backstop).
#[cfg(not(all(feature = "tls", unix)))]
async fn connect_tls(
    _conn: &PgConnectionConfig,
    _options: PgConnectOptions,
    _pool_options: PgPoolOptions,
    _max_connections: u32,
) -> Result<PgTransportPool, PgConnectError> {
    Err(PgConnectError::Config(
        "TLS to PostgreSQL requires the `tls` feature on a Unix platform; this build has neither"
            .into(),
    ))
}

/// Connection settings for the live-database tests (`#[ignore]`d), read from
/// `PGTEST_HOST`, `PGTEST_PORT`, `PGTEST_USER`, `PGTEST_PASSWORD`, `PGTEST_DB`
/// and `PGTEST_CA`. TLS when `PGTEST_CA` is set, otherwise cleartext.
#[cfg(test)]
pub(crate) fn test_db_config_from_env() -> AccountingDatabaseConfig {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let ca_path = var("PGTEST_CA");
    AccountingDatabaseConfig {
        connection: PgConnectionConfig {
            host: var("PGTEST_HOST").unwrap_or_else(|| "localhost".into()),
            port: var("PGTEST_PORT")
                .and_then(|p| p.parse().ok())
                .unwrap_or(5432),
            database: var("PGTEST_DB").unwrap_or_else(|| "test_radius".into()),
            username: var("PGTEST_USER").unwrap_or_else(|| "postgres".into()),
            password: var("PGTEST_PASSWORD")
                .unwrap_or_else(|| panic!("set PGTEST_PASSWORD to run the live-database tests"))
                .into(),
            allow_cleartext: ca_path.is_none(),
            ca_path,
            ..PgConnectionConfig::default()
        },
        max_connections: 5,
        acquire_timeout_secs: 10,
        allow_privileged_role: false,
    }
}

/// A pool that never connects (nothing listens on port 1), for tests of code
/// around the queries.
#[cfg(test)]
pub(crate) fn unconnected_pool() -> PgTransportPool {
    let options = PgConnectOptions::new_without_pgpass()
        .host("127.0.0.1")
        .port(1);
    PgTransportPool {
        pool: PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy_with(options),
        #[cfg(all(feature = "tls", unix))]
        bridge: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict_json::StrictJsonError;

    /// Runtime-built password so no credential literal appears in source.
    fn sentinel() -> String {
        ["pg-sentinel-", &std::process::id().to_string()].concat()
    }

    fn tls_config() -> PgConnectionConfig {
        PgConnectionConfig {
            host: "db.example.test".into(),
            password: sentinel().into(),
            ca_path: Some("/etc/radius/pg-ca.pem".into()),
            ..PgConnectionConfig::default()
        }
    }

    fn cleartext_config() -> PgConnectionConfig {
        PgConnectionConfig {
            host: "db.example.test".into(),
            password: sentinel().into(),
            allow_cleartext: true,
            ..PgConnectionConfig::default()
        }
    }

    /// The `Config` error message for `conn`, checked to hold no password.
    fn config_err(conn: &PgConnectionConfig) -> String {
        let err = conn.validate("t").expect_err("config should be refused");
        assert!(matches!(err, PgConnectError::Config(_)), "{err:?}");
        let shown = err.to_string();
        assert!(!shown.contains(&sentinel()), "{shown}");
        assert!(!format!("{err:?}").contains(&sentinel()));
        shown
    }

    #[test]
    fn cleartext_with_opt_in_validates_in_every_build() {
        assert!(cleartext_config().validate("t").is_ok());
    }

    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn tls_config_validates() {
        assert!(tls_config().validate("t").is_ok());
        // IP literals (v4 and v6, no brackets) are valid TLS identities.
        for host in ["192.0.2.10", "2001:db8::10"] {
            let conn = PgConnectionConfig {
                host: host.into(),
                ..tls_config()
            };
            assert!(conn.validate("t").is_ok(), "{host}");
        }
    }

    #[cfg(not(all(feature = "tls", unix)))]
    #[test]
    fn non_tls_build_refuses_tls_config() {
        let msg = config_err(&tls_config());
        assert!(msg.contains("requires the `tls` feature"), "{msg}");
    }

    #[test]
    fn host_is_checked() {
        for (host, expect) in [
            ("", "host is required"),
            ("/var/run/postgresql", "Unix-socket paths are not supported"),
            ("db example", "whitespace or control"),
            ("db\nexample", "whitespace or control"),
        ] {
            let conn = PgConnectionConfig {
                host: host.into(),
                ..tls_config()
            };
            let msg = config_err(&conn);
            assert!(msg.contains(expect), "{host:?}: {msg}");
            assert!(!msg.contains('\n'), "host is escaped: {msg}");
        }
    }

    #[test]
    fn port_zero_is_refused() {
        let conn = PgConnectionConfig {
            port: 0,
            ..tls_config()
        };
        assert!(config_err(&conn).contains("t.port"));
    }

    #[test]
    fn empty_database_username_password_are_refused() {
        let conn = PgConnectionConfig {
            database: String::new(),
            ..tls_config()
        };
        assert!(config_err(&conn).contains("database is required"));
        let conn = PgConnectionConfig {
            username: String::new(),
            ..tls_config()
        };
        assert!(config_err(&conn).contains("username is required"));
        let conn = PgConnectionConfig {
            password: DbPassword::default(),
            ..tls_config()
        };
        assert!(config_err(&conn).contains("password is required"));
    }

    #[test]
    fn zero_connect_timeout_is_refused() {
        let conn = PgConnectionConfig {
            connect_timeout_secs: 0,
            ..tls_config()
        };
        assert!(config_err(&conn).contains("connect_timeout_secs"));
    }

    #[test]
    fn empty_socket_dir_is_refused() {
        let conn = PgConnectionConfig {
            socket_dir: Some(String::new()),
            ..tls_config()
        };
        assert!(config_err(&conn).contains("socket_dir"));
    }

    #[test]
    fn cleartext_requires_opt_in() {
        let conn = PgConnectionConfig {
            ca_path: None,
            ..tls_config()
        };
        let msg = config_err(&conn);
        assert!(msg.contains("ca_path is required"), "{msg}");
        assert!(msg.contains("allow_cleartext"), "{msg}");
        // The static text survives `escape_debug` unchanged (no `\'`).
        assert!(!msg.contains('\\'), "{msg}");

        let conn = PgConnectionConfig {
            ca_path: Some(String::new()),
            ..tls_config()
        };
        assert!(config_err(&conn).contains("ca_path is required"));
    }

    #[test]
    fn ca_and_cleartext_are_exclusive() {
        let conn = PgConnectionConfig {
            allow_cleartext: true,
            ..tls_config()
        };
        assert!(config_err(&conn).contains("mutually exclusive"));
    }

    #[test]
    fn serde_requires_password_and_refuses_unknown_keys() {
        let missing = r#"{"host": "db", "database": "radius", "username": "radius",
                          "ca_path": "/ca.pem"}"#;
        let err = serde_json::from_str::<PgConnectionConfig>(missing).unwrap_err();
        assert!(err.to_string().contains("password"), "{err}");

        let pw = sentinel();
        for (key, extra) in [
            ("sslmode", r#""sslmode": "disable""#.to_string()),
            (
                "url",
                format!(r#""url": "postgresql://radius:{pw}@db/radius""#),
            ),
        ] {
            let json = format!(
                r#"{{"host": "db", "database": "radius", "username": "radius",
                    "password": "{pw}", "ca_path": "/ca.pem", {extra}}}"#
            );
            match crate::strict_json::from_str::<PgConnectionConfig>(&json) {
                Err(e @ StrictJsonError::UnknownKeys(_)) => {
                    let shown = format!("{e} {e:?}");
                    assert!(shown.contains(&format!("unknown keys: {key} ")), "{key}");
                    assert!(!shown.contains(&pw), "{key}: the error quotes the password");
                }
                _ => panic!("{key}: not refused as an unknown key"),
            }
        }
    }

    #[test]
    fn serde_defaults_and_transparent_password() {
        let pw = sentinel();
        let json = format!(
            r#"{{"host": "db", "database": "radius", "username": "radius",
                "password": "{pw}", "ca_path": "/ca.pem"}}"#
        );
        let conn: PgConnectionConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(conn.port, 5432);
        assert_eq!(conn.connect_timeout_secs, 10);
        assert!(!conn.allow_cleartext);
        assert!(conn.socket_dir.is_none());
        assert!(conn.password.expose() == pw, "a different secret");
        // Round trip: the password serialises as a plain JSON string.
        let out = serde_json::to_value(&conn).unwrap();
        assert_eq!(out["password"], serde_json::Value::String(pw));
    }

    #[test]
    fn debug_redacts_password() {
        let pw = sentinel();
        for conn in [tls_config(), cleartext_config()] {
            for shown in [format!("{conn:?}"), format!("{conn:#?}")] {
                assert!(!shown.contains(&pw), "{shown}");
                assert!(shown.contains("DbPassword(<redacted>)"), "{shown}");
            }
        }
        let acct = AccountingDatabaseConfig {
            connection: tls_config(),
            max_connections: 1,
            acquire_timeout_secs: 1,
            allow_privileged_role: false,
        };
        assert!(!format!("{acct:?}").contains(&pw));
    }

    #[test]
    fn legacy_url_debug_is_redacted() {
        let pw = sentinel();
        let json = format!(r#""postgresql://radius:{pw}@db/radius""#);
        let url: LegacyDbUrl = serde_json::from_str(&json).unwrap();
        let shown = format!("{url:?}");
        assert!(!shown.contains(&pw), "{shown}");
        assert!(shown.starts_with("LegacyDbUrl(<redacted>"), "{shown}");
    }

    #[test]
    fn accounting_bounds_are_checked() {
        let base = AccountingDatabaseConfig {
            connection: cleartext_config(),
            max_connections: 10,
            acquire_timeout_secs: 30,
            allow_privileged_role: false,
        };
        assert!(base.validate().is_ok());
        let zero_pool = AccountingDatabaseConfig {
            max_connections: 0,
            ..base.clone()
        };
        assert!(zero_pool.validate().is_err());
        let zero_wait = AccountingDatabaseConfig {
            acquire_timeout_secs: 0,
            ..base.clone()
        };
        assert!(zero_wait.validate().is_err());
        // Errors name the full key path.
        let bad = AccountingDatabaseConfig {
            connection: PgConnectionConfig {
                port: 0,
                ..cleartext_config()
            },
            ..base
        };
        let msg = bad.validate().unwrap_err().to_string();
        assert!(msg.contains("accounting_database.connection.port"), "{msg}");
    }

    #[test]
    fn accounting_serde_defaults() {
        let json = r#"{"connection": {"host": "db", "database": "radius",
                       "username": "acct", "password": "${ACCT}", "allow_cleartext": true}}"#;
        let acct: AccountingDatabaseConfig = serde_json::from_str(json).unwrap();
        assert_eq!(acct.max_connections, 10);
        assert_eq!(acct.acquire_timeout_secs, 30);
    }

    #[test]
    fn expand_env_expands_and_reports_missing_variables() {
        let pid = std::process::id();
        let name = format!("USG_RADIUS_PG_TEST_PW_{pid}");
        let value = sentinel();
        // SAFETY: a variable name unique to this test and process; removed below.
        unsafe { std::env::set_var(&name, &value) };
        let mut pw = DbPassword::from(format!("${{{name}}}"));
        pw.expand_env().unwrap();
        assert!(pw.expose() == value, "a different secret");
        // SAFETY: as above.
        unsafe { std::env::remove_var(&name) };

        let missing = format!("USG_RADIUS_PG_TEST_MISSING_{pid}");
        let mut pw = DbPassword::from(format!("${{{missing}}}"));
        assert!(matches!(
            pw.expand_env(),
            Err(crate::config::ConfigError::EnvVarNotFound(v)) if v == missing
        ));
    }

    #[test]
    fn tls_failure_display_has_no_secret() {
        let pw = sentinel();
        let failures = [
            PgTlsFailure::Connect(std::io::ErrorKind::ConnectionRefused),
            PgTlsFailure::Timeout("SSLRequest"),
            PgTlsFailure::ServerRefusedTls,
            PgTlsFailure::ServerErrorBeforeTls,
            PgTlsFailure::UnexpectedSslResponse(0x42),
            PgTlsFailure::Handshake("invalid peer certificate: UnknownIssuer\n".into()),
            PgTlsFailure::DisallowedParameters("key exchange group".into()),
            PgTlsFailure::AuthMethodRefused(5),
            PgTlsFailure::AuthMethodRefused(3),
            PgTlsFailure::Malformed("backend message length"),
            PgTlsFailure::Io(std::io::ErrorKind::UnexpectedEof),
        ];
        for f in failures {
            let shown = PgConnectError::Tls(f).to_string();
            assert!(!shown.contains(&pw), "{shown}");
            assert!(!shown.contains('\n'), "{shown}");
        }
        let md5 = PgTlsFailure::AuthMethodRefused(5).to_string();
        assert!(md5.contains("MD5") && md5.contains("code 5"), "{md5}");
    }

    #[tokio::test]
    async fn connect_pool_refuses_zero_bounds() {
        let conn = cleartext_config();
        assert!(matches!(
            connect_pool(&conn, 0, Duration::from_secs(1)).await,
            Err(PgConnectError::Config(_))
        ));
        assert!(matches!(
            connect_pool(&conn, 1, Duration::ZERO).await,
            Err(PgConnectError::Config(_))
        ));
    }

    #[tokio::test]
    async fn connect_pool_refuses_a_tls_config_without_ca() {
        let conn = PgConnectionConfig {
            ca_path: None,
            ..tls_config()
        };
        assert!(matches!(
            connect_pool(&conn, 1, Duration::from_secs(1)).await,
            Err(PgConnectError::Config(_))
        ));
    }

    // ---------------------------------------------------------------------
    // QA additions (plan §8 gap analysis).
    // ---------------------------------------------------------------------

    // Non-ASCII whitespace and line separators are refused too, and shown
    // escaped (no raw line break reaches a log line).
    #[test]
    fn host_with_unicode_whitespace_is_refused() {
        for host in [
            "db\u{00A0}example",
            "db\u{2028}example",
            "db\u{0085}x",
            "db\tx",
        ] {
            for base in [tls_config(), cleartext_config()] {
                let conn = PgConnectionConfig {
                    host: host.into(),
                    ..base
                };
                let msg = config_err(&conn);
                assert!(msg.contains("whitespace or control"), "{host:?}: {msg}");
                assert!(!msg.contains('\u{2028}') && !msg.contains('\t'), "{msg}");
            }
        }
    }

    // TLS identity: strings that are neither a DNS name nor an IP literal
    // (bracketed IPv6, empty labels, a port suffix) are refused on the TLS
    // path rather than reaching the handshake.
    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn tls_host_must_be_a_server_name() {
        for host in [
            "[2001:db8::10]",
            "db..example",
            "db.example:5432",
            "db,example",
        ] {
            let conn = PgConnectionConfig {
                host: host.into(),
                ..tls_config()
            };
            let msg = config_err(&conn);
            assert!(msg.contains("not a valid TLS server name"), "{host}: {msg}");
        }
    }

    // `ca_path: ""` with `allow_cleartext` is still the ambiguous mode.
    #[test]
    fn empty_ca_path_with_cleartext_is_refused() {
        let conn = PgConnectionConfig {
            ca_path: Some(String::new()),
            ..cleartext_config()
        };
        assert!(config_err(&conn).contains("mutually exclusive"));
    }

    // Every rule's error, in Display and Debug, is checked for the password
    // by `config_err`; this walks one config per rule in one place and also
    // checks the full-path prefix the caller passes.
    #[test]
    fn every_config_error_is_prefixed_and_password_free() {
        let cases = [
            PgConnectionConfig {
                host: String::new(),
                ..tls_config()
            },
            PgConnectionConfig {
                port: 0,
                ..tls_config()
            },
            PgConnectionConfig {
                database: String::new(),
                ..tls_config()
            },
            PgConnectionConfig {
                username: String::new(),
                ..tls_config()
            },
            PgConnectionConfig {
                password: DbPassword::default(),
                ..tls_config()
            },
            PgConnectionConfig {
                connect_timeout_secs: 0,
                ..tls_config()
            },
            PgConnectionConfig {
                socket_dir: Some(String::new()),
                ..tls_config()
            },
            PgConnectionConfig {
                ca_path: None,
                ..tls_config()
            },
            PgConnectionConfig {
                allow_cleartext: true,
                ..tls_config()
            },
        ];
        for conn in cases {
            let err = conn.validate("a.b").unwrap_err();
            let shown = err.to_string();
            assert!(
                shown.starts_with("PostgreSQL configuration error: a.b."),
                "{shown}"
            );
            assert!(!shown.contains(&sentinel()) && !format!("{err:?}").contains(&sentinel()));
        }
    }

    // `accounting_database` refuses unknown keys, so `url` or `sslmode`
    // cannot be smuggled in beside `connection`.
    #[test]
    fn accounting_serde_refuses_unknown_keys() {
        let pw = sentinel();
        for (key, extra) in [
            (
                "url",
                format!(r#""url": "postgresql://acct:{pw}@db/radius""#),
            ),
            ("sslmode", r#""sslmode": "require""#.to_string()),
        ] {
            let json = format!(
                r#"{{"connection": {{"host": "db", "database": "radius", "username": "acct",
                     "password": "{pw}", "ca_path": "/ca.pem"}}, {extra}}}"#
            );
            match crate::strict_json::from_str::<AccountingDatabaseConfig>(&json) {
                Err(e @ StrictJsonError::UnknownKeys(_)) => {
                    let shown = format!("{e} {e:?}");
                    assert!(shown.contains(&format!("unknown keys: {key} ")), "{key}");
                    assert!(!shown.contains(&pw), "{key}: the error quotes the password");
                }
                _ => panic!("{key}: not refused as an unknown key"),
            }
        }
    }

    // DbPassword: Debug in every formatting mode is redacted; an expansion
    // failure does not echo the password text either.
    #[test]
    fn db_password_debug_is_constant() {
        let pw = DbPassword::from(sentinel());
        for shown in [format!("{pw:?}"), format!("{pw:#?}"), format!("{pw:>40?}")] {
            assert_eq!(shown.trim(), "DbPassword(<redacted>)");
        }
        // A literal without `${` is unchanged by expansion.
        let mut literal = DbPassword::from(sentinel());
        literal.expand_env().unwrap();
        assert!(literal.expose() == sentinel(), "a different secret");
    }

    // Fail secure on the cleartext opt-in path: a closed port gives a
    // Connect error (no pool) whose text and Debug hold no password.
    #[tokio::test]
    async fn cleartext_connect_failure_has_no_password() {
        let port = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let conn = PgConnectionConfig {
            host: "127.0.0.1".into(),
            port,
            connect_timeout_secs: 2,
            ..cleartext_config()
        };
        match connect_pool(&conn, 1, Duration::from_secs(3)).await {
            Err(e @ PgConnectError::Connect(_)) => {
                assert!(!e.to_string().contains(&sentinel()), "{e}");
                assert!(!format!("{e:?}").contains(&sentinel()));
            }
            Err(e) => panic!("expected Connect, got {e}"),
            Ok(_) => panic!("expected an error, got a pool"),
        }
    }

    // Builds without the bridge: connect_pool refuses a TLS config with the
    // feature message and never falls back to cleartext.
    #[cfg(not(all(feature = "tls", unix)))]
    #[tokio::test]
    async fn non_tls_build_connect_pool_refuses_tls_config() {
        match connect_pool(&tls_config(), 1, Duration::from_secs(1)).await {
            Err(PgConnectError::Config(m)) => {
                assert!(m.contains("requires the `tls` feature"), "{m}")
            }
            Err(e) => panic!("expected Config, got {e}"),
            Ok(_) => panic!("expected Config, got a pool"),
        }
    }

    // Accounting: the non-tls refusal also comes through the block's own
    // validate, with the full key path.
    #[cfg(not(all(feature = "tls", unix)))]
    #[test]
    fn non_tls_build_refuses_tls_accounting_block() {
        let acct = AccountingDatabaseConfig {
            connection: tls_config(),
            max_connections: 1,
            acquire_timeout_secs: 1,
            allow_privileged_role: false,
        };
        let msg = acct.validate().unwrap_err().to_string();
        assert!(msg.contains("accounting_database.connection"), "{msg}");
        assert!(msg.contains("requires the `tls` feature"), "{msg}");
    }
}
