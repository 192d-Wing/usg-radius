//! PostgreSQL authentication handler
//!
//! This module provides RADIUS authentication against a PostgreSQL database.
//!
//! ## Performance Optimization
//!
//! For optimal performance, ensure your PostgreSQL database has proper indexes:
//!
//! ```sql
//! -- CRITICAL: Index on username column for O(log n) lookups
//! CREATE UNIQUE INDEX idx_users_username ON users(username);
//!
//! -- OPTIONAL: Partial index if you filter by enabled in queries
//! CREATE INDEX idx_users_enabled ON users(enabled) WHERE enabled = true;
//!
//! -- CRITICAL: Composite index for user attributes lookups
//! CREATE INDEX idx_user_attributes_username ON user_attributes(username, attribute_type);
//! ```
//!
//! See `examples/postgres_schema.sql` for a complete schema with recommended indexes.
//!
//! ## Query Performance Verification
//!
//! Use `EXPLAIN ANALYZE` to verify indexes are being used:
//!
//! ```sql
//! EXPLAIN ANALYZE
//! SELECT username, password_hash
//! FROM users
//! WHERE username = $1 AND enabled = true;
//! -- Expected: Index Scan using idx_users_username
//! ```
//!
//! Without proper indexes, queries will perform full table scans (O(n) complexity)
//! which severely degrades performance with many users.
//!
//! ## Transport security
//!
//! The pool is opened by [`crate::pg_transport::connect_pool`]: TLS 1.3 with
//! ML-KEM-1024 and AES-256-GCM to a server verified against `ca_path` alone,
//! cleartext only with `allow_cleartext`. The URL form (`postgres.url`) is
//! refused at validation with a migration message.

use crate::pg_transport::{self, LegacyDbUrl, PgConnectError, PgConnectionConfig, PgTransportPool};
use crate::server::AuthHandler;
use dashmap::DashMap;
use radius_proto::attributes::Attribute;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::{debug, error, info, warn};

/// PostgreSQL backend errors.
///
/// Payloads can carry peer-supplied text (the RADIUS User-Name, a server
/// diagnostic), so `Display` escapes control and format characters: an
/// `error = %e` log field cannot start a forged log line. No variant ever
/// carries a password.
#[derive(Error, Debug)]
pub enum PostgresError {
    #[error("Database connection error: {}", .0.escape_debug())]
    Connection(String),
    #[error("Database query error: {}", .0.escape_debug())]
    Query(String),
    #[error("User not found: {}", .0.escape_debug())]
    UserNotFound(String),
    #[error("Authentication failed")]
    AuthFailed,
    #[error("Password verification error: {}", .0.escape_debug())]
    PasswordVerification(String),
    /// The configuration is insecure, incomplete or unusable; raised before
    /// any connection.
    #[error("PostgreSQL configuration error: {}", .0.escape_debug())]
    Config(String),
    /// The TLS connection to the server was refused or failed. The payload
    /// is the `PgTlsFailure` Display, which already escapes peer-supplied
    /// text, so it is printed as is (escaping it again would double every
    /// backslash and quote).
    #[error("PostgreSQL TLS error: {0}")]
    Tls(String),
}

impl From<PgConnectError> for PostgresError {
    fn from(e: PgConnectError) -> Self {
        match e {
            PgConnectError::Config(msg) => PostgresError::Config(msg),
            PgConnectError::Tls(failure) => PostgresError::Tls(failure.to_string()),
            PgConnectError::Connect(msg) => PostgresError::Connection(msg),
        }
    }
}

const LEGACY_URL_MESSAGE: &str = "postgres.url is no longer supported: use postgres.connection \
     { host, port, database, username, password, ca_path } (see CHANGELOG)";

/// PostgreSQL authentication handler configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresConfig {
    /// Server, credentials and transport (TLS with `ca_path`, or the
    /// `allow_cleartext` lab opt-in).
    #[serde(default)]
    pub connection: PgConnectionConfig,

    /// Removed: the URL form. Kept only so an old configuration fails
    /// validation with a migration message; never serialised or shown.
    #[serde(default, skip_serializing)]
    pub url: Option<LegacyDbUrl>,

    /// Maximum number of connections in the pool
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Connection timeout in seconds
    #[serde(default = "default_timeout")]
    pub timeout: u64,

    /// SQL query to retrieve user credentials
    /// Must return columns: username, password_hash
    /// The username is passed as bind parameter `$1`; it is never substituted
    /// into the SQL text, which is why the query is executed as operator-trusted
    /// SQL (`sqlx::AssertSqlSafe`). Do not add string substitution here.
    ///
    /// Example for bcrypt: "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true"
    #[serde(default = "default_query")]
    pub query: String,

    /// Password hashing algorithm
    /// Supported: "bcrypt", "argon2", "pbkdf2", "plain" (NOT recommended for production)
    #[serde(default = "default_password_hash")]
    pub password_hash: String,

    /// Optional query to retrieve RADIUS attributes for accepted users
    /// Should return columns: attribute_type, attribute_value
    /// Example: "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
    #[serde(default)]
    pub attributes_query: Option<String>,

    /// Enable password verification caching (reduces bcrypt CPU overhead)
    #[serde(default = "default_true")]
    pub enable_password_cache: bool,

    /// Password cache TTL in seconds (default: 300 = 5 minutes)
    #[serde(default = "default_cache_ttl")]
    pub password_cache_ttl: u64,

    /// Maximum password cache entries (default: 1000)
    #[serde(default = "default_cache_size")]
    pub password_cache_size: usize,
}

fn default_max_connections() -> u32 {
    10
}

fn default_timeout() -> u64 {
    10
}

fn default_query() -> String {
    "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true".to_string()
}

fn default_password_hash() -> String {
    "bcrypt".to_string()
}

fn default_true() -> bool {
    true
}

fn default_cache_ttl() -> u64 {
    300 // 5 minutes
}

fn default_cache_size() -> usize {
    1000
}

impl Default for PostgresConfig {
    fn default() -> Self {
        PostgresConfig {
            connection: PgConnectionConfig::default(),
            url: None,
            max_connections: default_max_connections(),
            timeout: default_timeout(),
            query: default_query(),
            password_hash: default_password_hash(),
            attributes_query: None,
            enable_password_cache: default_true(),
            password_cache_ttl: default_cache_ttl(),
            password_cache_size: default_cache_size(),
        }
    }
}

impl PostgresConfig {
    /// Validate the block (no I/O; the CA bundle is read at construction).
    ///
    /// # Errors
    /// [`PostgresError::Config`] naming the first problem; never contains the
    /// password or the legacy URL.
    pub fn validate(&self) -> Result<(), PostgresError> {
        if self.url.is_some() {
            return Err(PostgresError::Config(LEGACY_URL_MESSAGE.to_string()));
        }
        self.connection.validate("postgres.connection")?;
        if self.max_connections == 0 {
            return Err(PostgresError::Config(
                "postgres.max_connections must be at least 1".to_string(),
            ));
        }
        if self.timeout == 0 {
            return Err(PostgresError::Config(
                "postgres.timeout must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Password cache entry
#[derive(Clone)]
struct PasswordCacheEntry {
    /// Hash that was successfully verified
    hash: String,
    /// Timestamp of the successful verification
    verified_at: Instant,
}

/// PostgreSQL authentication handler
pub struct PostgresAuthHandler {
    /// Declared first so it drops first: the pool, then its TLS bridge.
    transport: PgTransportPool,
    config: PostgresConfig,
    /// Password verification cache (username+password -> hash + timestamp)
    /// Key is blake3 hash of username:password for security and fixed size
    password_cache: Arc<DashMap<[u8; 32], PasswordCacheEntry>>,
}

impl PostgresAuthHandler {
    /// Create a new PostgreSQL authentication handler
    ///
    /// Validates the configuration, then opens the pool (over the TLS bridge
    /// unless `allow_cleartext`) and one connection, so a bad CA, server
    /// name, TLS parameter, authentication method or password fails here.
    /// Must be called inside a Tokio runtime.
    pub async fn new(config: PostgresConfig) -> Result<Self, PostgresError> {
        config.validate()?;
        let conn = &config.connection;
        debug!(
            host = %conn.host.escape_debug(),
            port = conn.port,
            database = %conn.database.escape_debug(),
            "Creating PostgreSQL connection pool"
        );

        let transport = pg_transport::connect_pool(
            conn,
            config.max_connections,
            Duration::from_secs(config.timeout),
        )
        .await?;

        info!(
            host = %conn.host.escape_debug(),
            port = conn.port,
            database = %conn.database.escape_debug(),
            max_connections = config.max_connections,
            "PostgreSQL connection pool created successfully"
        );

        Ok(PostgresAuthHandler {
            transport,
            config,
            password_cache: Arc::new(DashMap::new()),
        })
    }

    /// Generate cache key from username and password
    fn cache_key(username: &str, password: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(username.as_bytes());
        hasher.update(b":");
        hasher.update(password.as_bytes());
        hasher.finalize().into()
    }

    /// Check password cache and return hash if valid
    fn check_cache(&self, username: &str, password: &str) -> Option<String> {
        if !self.config.enable_password_cache {
            return None;
        }

        let key = Self::cache_key(username, password);
        if let Some(entry) = self.password_cache.get(&key) {
            let age = entry.verified_at.elapsed();
            if age.as_secs() < self.config.password_cache_ttl {
                debug!(
                    username = %username,
                    age_secs = age.as_secs(),
                    "Password cache hit"
                );
                return Some(entry.hash.clone());
            } else {
                debug!(username = %username, "Password cache entry expired");
                // Entry expired, remove it
                drop(entry);
                self.password_cache.remove(&key);
            }
        }
        None
    }

    /// Store successful verification in cache
    fn cache_verification(&self, username: &str, password: &str, hash: String) {
        if !self.config.enable_password_cache {
            return;
        }

        // Enforce max cache size with simple eviction
        if self.password_cache.len() >= self.config.password_cache_size {
            // Remove oldest entry (simple FIFO eviction)
            if let Some(entry) = self.password_cache.iter().next() {
                let key_to_remove = *entry.key();
                drop(entry);
                self.password_cache.remove(&key_to_remove);
            }
        }

        let key = Self::cache_key(username, password);
        self.password_cache.insert(
            key,
            PasswordCacheEntry {
                hash,
                verified_at: Instant::now(),
            },
        );

        debug!(
            username = %username,
            cache_size = self.password_cache.len(),
            "Cached password verification"
        );
    }

    /// Verify password against stored hash
    async fn verify_password(&self, password: &str, hash: &str) -> Result<bool, PostgresError> {
        match self.config.password_hash.as_str() {
            "bcrypt" => {
                // Use bcrypt to verify password
                tokio::task::spawn_blocking({
                    let password = password.to_string();
                    let hash = hash.to_string();
                    move || bcrypt::verify(&password, &hash)
                })
                .await
                .map_err(|e| PostgresError::PasswordVerification(e.to_string()))?
                .map_err(|e| PostgresError::PasswordVerification(e.to_string()))
            }
            "argon2" => {
                // Use Argon2 to verify password
                use argon2::{Argon2, PasswordHash, PasswordVerifier};

                tokio::task::spawn_blocking({
                    let password = password.to_string();
                    let hash = hash.to_string();
                    move || {
                        let parsed_hash = PasswordHash::new(&hash)
                            .map_err(|e| format!("Invalid Argon2 hash format: {}", e))?;
                        Argon2::default()
                            .verify_password(password.as_bytes(), &parsed_hash)
                            .map(|_| true)
                            .or_else(|e| {
                                if matches!(e, argon2::password_hash::Error::Password) {
                                    Ok(false)
                                } else {
                                    Err(format!("Argon2 verification error: {}", e))
                                }
                            })
                    }
                })
                .await
                .map_err(|e| PostgresError::PasswordVerification(e.to_string()))?
                .map_err(|e| PostgresError::PasswordVerification(e.to_string()))
            }
            "pbkdf2" => {
                // Use PBKDF2 to verify password
                use pbkdf2::password_hash::{PasswordHash, PasswordVerifier};

                tokio::task::spawn_blocking({
                    let password = password.to_string();
                    let hash = hash.to_string();
                    move || {
                        let parsed_hash = PasswordHash::new(&hash)
                            .map_err(|e| format!("Invalid PBKDF2 hash format: {}", e))?;
                        pbkdf2::Pbkdf2
                            .verify_password(password.as_bytes(), &parsed_hash)
                            .map(|_| true)
                            .or_else(|e| {
                                if matches!(e, pbkdf2::password_hash::Error::Password) {
                                    Ok(false)
                                } else {
                                    Err(format!("PBKDF2 verification error: {}", e))
                                }
                            })
                    }
                })
                .await
                .map_err(|e| PostgresError::PasswordVerification(e.to_string()))?
                .map_err(|e| PostgresError::PasswordVerification(e.to_string()))
            }
            "plain" => {
                // Plain text comparison (NOT recommended for production)
                warn!("Using plain text password comparison - NOT recommended for production");
                Ok(password == hash)
            }
            other => {
                error!(algorithm = %other, "Unsupported password hashing algorithm");
                Err(PostgresError::PasswordVerification(format!(
                    "Unsupported password algorithm: {}",
                    other
                )))
            }
        }
    }

    /// Retrieve user credentials from database
    async fn get_user_credentials(&self, username: &str) -> Result<String, PostgresError> {
        debug!(username = %username, "Querying database for user credentials");

        // The SQL text comes from operator configuration, never from a request;
        // the username is a bind parameter. sqlx 0.9 requires that assertion to
        // be explicit for any non-'static query string.
        let row = sqlx::query(sqlx::AssertSqlSafe(self.config.query.as_str()))
            .bind(username)
            .fetch_optional(self.transport.pool())
            .await
            .map_err(|e| PostgresError::Query(e.to_string()))?;

        match row {
            Some(row) => {
                let password_hash: String = row
                    .try_get("password_hash")
                    .map_err(|e| PostgresError::Query(e.to_string()))?;

                debug!(username = %username, "User credentials retrieved from database");
                Ok(password_hash)
            }
            None => {
                warn!(username = %username, "User not found in database");
                Err(PostgresError::UserNotFound(username.to_string()))
            }
        }
    }

    /// Retrieve RADIUS attributes for user
    async fn get_user_attributes(&self, username: &str) -> Vec<Attribute> {
        if let Some(query) = &self.config.attributes_query {
            debug!(username = %username, "Querying database for user attributes");

            // Operator-configured SQL; the username is bound, never interpolated.
            match sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
                .bind(username)
                .fetch_all(self.transport.pool())
                .await
            {
                Ok(rows) => {
                    let mut attributes = Vec::new();
                    for row in rows {
                        if let (Ok(attr_type), Ok(attr_value)) = (
                            row.try_get::<i32, _>("attribute_type"),
                            row.try_get::<String, _>("attribute_value"),
                        ) {
                            // Try to create attribute (string type for now)
                            if let Ok(attr) = Attribute::string(attr_type as u8, &attr_value) {
                                attributes.push(attr);
                            }
                        }
                    }
                    debug!(
                        username = %username,
                        count = attributes.len(),
                        "Retrieved user attributes from database"
                    );
                    attributes
                }
                Err(e) => {
                    warn!(
                        username = %username,
                        error = %e,
                        "Failed to retrieve user attributes"
                    );
                    vec![]
                }
            }
        } else {
            vec![]
        }
    }
}

impl AuthHandler for PostgresAuthHandler {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        // Database operations are async, so we need to use block_in_place
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                // Check password cache first
                if let Some(cached_hash) = self.check_cache(username, password) {
                    // We have a cached successful verification for this username+password
                    // Verify the cached hash is still the current hash
                    match self.get_user_credentials(username).await {
                        Ok(current_hash) if current_hash == cached_hash => {
                            info!(username = %username, "PostgreSQL authentication successful (cached)");
                            return true;
                        }
                        Ok(_) => {
                            debug!(username = %username, "Password hash changed, invalidating cache");
                            // Hash changed, fall through to full verification
                        }
                        Err(e) => {
                            debug!(username = %username, error = %e, "Failed to get user credentials");
                            return false;
                        }
                    }
                }

                // Get user credentials from database
                let password_hash = match self.get_user_credentials(username).await {
                    Ok(hash) => hash,
                    Err(e) => {
                        debug!(username = %username, error = %e, "Failed to get user credentials");
                        return false;
                    }
                };

                // Verify password (expensive bcrypt operation)
                match self.verify_password(password, &password_hash).await {
                    Ok(valid) => {
                        if valid {
                            info!(username = %username, "PostgreSQL authentication successful");
                            // Cache successful verification
                            self.cache_verification(username, password, password_hash);
                            true
                        } else {
                            warn!(username = %username, "PostgreSQL authentication failed - invalid password");
                            false
                        }
                    }
                    Err(e) => {
                        error!(username = %username, error = %e, "Password verification error");
                        false
                    }
                }
            })
        })
    }

    // CHAP authentication is not supported for PostgreSQL by default
    // PostgreSQL typically stores hashed passwords (bcrypt, etc.) which cannot be used for CHAP
    // CHAP requires access to plaintext passwords to compute the expected response
    // If you need CHAP support, you must store plaintext passwords (not recommended)
    // and implement get_user_password() to return them
    // The default implementation in AuthHandler will return false for CHAP

    fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async { self.get_user_attributes(username).await })
        })
    }

    fn get_reject_attributes(&self, _username: &str) -> Vec<Attribute> {
        vec![
            Attribute::string(
                radius_proto::attributes::AttributeType::ReplyMessage as u8,
                "PostgreSQL authentication failed",
            )
            .unwrap(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_postgres_config_default() {
        let config = PostgresConfig::default();
        assert_eq!(config.max_connections, 10);
        assert_eq!(config.timeout, 10);
        assert_eq!(config.password_hash, "bcrypt");
        assert!(config.query.contains("SELECT"));
        assert!(config.enable_password_cache);
        assert_eq!(config.password_cache_ttl, 300);
        assert_eq!(config.password_cache_size, 1000);
    }

    /// Runtime-built password so no credential literal appears in source.
    fn sentinel_password() -> String {
        ["pg-sentinel-", &std::process::id().to_string()].concat()
    }

    fn valid_config() -> PostgresConfig {
        PostgresConfig {
            connection: PgConnectionConfig {
                host: "db.example.test".into(),
                password: sentinel_password().into(),
                allow_cleartext: true,
                ..PgConnectionConfig::default()
            },
            ..PostgresConfig::default()
        }
    }

    fn config_err(config: &PostgresConfig) -> String {
        match config.validate() {
            Err(e @ PostgresError::Config(_)) => e.to_string(),
            other => panic!("expected a Config error, got {other:?}"),
        }
    }

    #[test]
    fn default_template_does_not_validate() {
        let msg = config_err(&PostgresConfig::default());
        assert!(msg.contains("password is required"), "{msg}");
    }

    #[test]
    fn cleartext_opt_in_validates() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn legacy_url_is_refused_without_echoing_it() {
        let pw = sentinel_password();
        let json = format!(
            r#"{{"url": "postgresql://radius:{pw}@db.example.test/radius",
                "connection": {{"host": "db.example.test", "database": "radius",
                "username": "radius", "password": "{pw}", "allow_cleartext": true}}}}"#
        );
        let config: PostgresConfig = serde_json::from_str(&json).unwrap();
        let msg = config_err(&config);
        assert!(msg.contains("postgres.url is no longer supported"), "{msg}");
        assert!(msg.contains("postgres.connection"), "{msg}");
        assert!(!msg.contains(&pw));
        let shown = format!("{config:?}");
        assert!(!shown.contains(&pw), "{shown}");
        assert!(shown.contains("LegacyDbUrl(<redacted>"));
        // The legacy key is never written back out.
        let out = serde_json::to_string(&config).unwrap();
        assert!(!out.contains("\"url\""), "{out}");
    }

    #[test]
    fn legacy_url_alone_reaches_the_migration_message() {
        // An old config has no `connection` block; it must still fail with
        // the migration text, not a serde "missing field" error.
        let pw = sentinel_password();
        let json = format!(r#"{{"url": "postgresql://radius:{pw}@db.example.test/radius"}}"#);
        let config: PostgresConfig = serde_json::from_str(&json).unwrap();
        let msg = config_err(&config);
        assert!(msg.contains("postgres.url is no longer supported"), "{msg}");
        assert!(!msg.contains(&pw));
    }

    #[test]
    fn zero_pool_bounds_are_refused() {
        let config = PostgresConfig {
            max_connections: 0,
            ..valid_config()
        };
        assert!(config_err(&config).contains("max_connections"));
        let config = PostgresConfig {
            timeout: 0,
            ..valid_config()
        };
        assert!(config_err(&config).contains("timeout"));
    }

    #[test]
    fn debug_redacts_password() {
        let pw = sentinel_password();
        let shown = format!("{:?}", valid_config());
        assert!(!shown.contains(&pw), "{shown}");
        assert!(shown.contains("DbPassword(<redacted>)"));
        let shown = format!("{:#?}", valid_config());
        assert!(!shown.contains(&pw));
    }

    #[test]
    fn error_display_escapes_control_characters() {
        let e = PostgresError::UserNotFound("alice\nFAKE log line".into());
        assert!(!e.to_string().contains('\n'));
        assert!(e.to_string().contains("\\n"));
    }

    #[tokio::test]
    async fn new_refuses_an_invalid_config_without_connecting() {
        let config = PostgresConfig {
            connection: PgConnectionConfig {
                password: sentinel_password().into(),
                ..PgConnectionConfig::default()
            },
            ..PostgresConfig::default()
        };
        match PostgresAuthHandler::new(config).await {
            Err(PostgresError::Config(msg)) => assert!(msg.contains("ca_path is required")),
            Err(e) => panic!("expected Config, got {e}"),
            Ok(_) => panic!("expected Config, got a handler"),
        }
    }

    // ---------------------------------------------------------------------
    // QA additions (plan §8 gap analysis).
    // ---------------------------------------------------------------------

    // Each PgConnectError maps to the matching PostgresError, keeps its
    // reason, escapes control characters and never carries the password.
    #[test]
    fn pg_connect_error_mapping() {
        use crate::pg_transport::PgTlsFailure;
        let pw = sentinel_password();
        let e: PostgresError =
            PgConnectError::Config("postgres.connection.port must not be 0".into()).into();
        assert!(
            matches!(&e, PostgresError::Config(m) if m.contains("port")),
            "{e:?}"
        );

        let e: PostgresError = PgConnectError::Tls(PgTlsFailure::AuthMethodRefused(5)).into();
        assert!(
            matches!(&e, PostgresError::Tls(m) if m.contains("MD5") && m.contains("code 5")),
            "{e:?}"
        );
        let e: PostgresError =
            PgConnectError::Tls(PgTlsFailure::Handshake("bad\nline".into())).into();
        assert!(!e.to_string().contains('\n'), "{e}");
        // QA-003: escaped once, the same text as the accounting path shows.
        let failure = PgTlsFailure::Handshake(r#"not valid for name "db.example""#.into());
        let e: PostgresError = PgConnectError::Tls(failure.clone()).into();
        assert_eq!(
            e.to_string(),
            format!("PostgreSQL TLS error: {failure}"),
            "{e}"
        );
        assert!(
            e.to_string()
                .contains(r#"not valid for name \"db.example\""#),
            "{e}"
        );

        let e: PostgresError = PgConnectError::Connect("pool timed out\r\nX".into()).into();
        assert!(matches!(&e, PostgresError::Connection(_)), "{e:?}");
        assert!(!e.to_string().contains('\n') && !e.to_string().contains('\r'));
        for e in [
            PostgresError::Config("x".into()),
            PostgresError::Tls("y".into()),
            PostgresError::Connection("z".into()),
        ] {
            assert!(!e.to_string().contains(&pw));
        }
    }

    // `new()` refuses the legacy URL before any connection attempt (the URL
    // points at a host that does not exist), without echoing it.
    #[tokio::test]
    async fn new_refuses_legacy_url_without_connecting() {
        let pw = sentinel_password();
        let json = format!(r#"{{"url": "postgresql://radius:{pw}@db.invalid:1/radius"}}"#);
        let config: PostgresConfig = serde_json::from_str(&json).unwrap();
        let started = std::time::Instant::now();
        match PostgresAuthHandler::new(config).await {
            Err(e @ PostgresError::Config(_)) => {
                assert!(
                    e.to_string()
                        .contains("postgres.url is no longer supported")
                );
                assert!(!e.to_string().contains(&pw), "{e}");
                assert!(!format!("{e:?}").contains(&pw), "{e:?}");
                assert!(!e.to_string().contains("db.invalid"), "{e}");
            }
            Err(e) => panic!("expected Config, got {e}"),
            Ok(_) => panic!("expected Config, got a handler"),
        }
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // `ca_path` + `allow_cleartext` is refused by the backend's own
    // validate with the full key path.
    #[test]
    fn ca_path_and_cleartext_are_exclusive() {
        let mut config = valid_config();
        config.connection.ca_path = Some("/etc/radius/pg-ca.pem".into());
        let msg = config_err(&config);
        assert!(
            msg.contains("postgres.connection.ca_path and allow_cleartext"),
            "{msg}"
        );
        assert!(!msg.contains(&sentinel_password()));
    }

    // Fail secure on the opt-in cleartext path: an unreachable server is a
    // Connection error, never a handler, and the error holds no password.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn new_cleartext_unreachable_fails_closed() {
        let port = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let mut config = valid_config();
        config.connection.host = "127.0.0.1".into();
        config.connection.port = port;
        config.timeout = 2;
        match PostgresAuthHandler::new(config).await {
            Err(e @ PostgresError::Connection(_)) => {
                assert!(!e.to_string().contains(&sentinel_password()), "{e}");
            }
            Err(e) => panic!("expected Connection, got {e}"),
            Ok(_) => panic!("expected an error, got a handler"),
        }
    }
}
