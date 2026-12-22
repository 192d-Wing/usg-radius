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

use crate::backend_attributes::encode_backend_attributes;
use crate::ldap_auth::LogEscaped;
use crate::pg_transport::{self, LegacyDbUrl, PgConnectError, PgConnectionConfig, PgTransportPool};
use crate::server::{AttributeLookupError, AuthHandler};
use dashmap::DashMap;
use radius_proto::attributes::Attribute;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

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

/// PHC identifier of the one PBKDF2 variant `verify_password` accepts:
/// PBKDF2 with HMAC-SHA-512 (NIST SP 800-132; SHA-512 is CNSA 2.0).
pub const PBKDF2_PHC_ID: &str = "pbkdf2-sha512";

/// Lowest PBKDF2 iteration count `verify_password` accepts (the OWASP
/// floor for PBKDF2-HMAC-SHA-512). A stored verifier with fewer iterations
/// is an Access-Reject, never a weaker check.
pub const PBKDF2_MIN_ITERATIONS: u32 = 210_000;

/// Highest PBKDF2 iteration count `verify_password` accepts. This is about
/// 48 times the floor: roughly 5 to 10 s of CPU per verification on current
/// hardware, which is past any NAS retransmission timeout. A larger stored
/// count is a provisioning error, and evaluating it would tie up a blocking
/// thread for minutes per request (CWE-400), so it is refused like the floor.
pub const PBKDF2_MAX_ITERATIONS: u32 = 10_000_000;

/// Shortest PBKDF2 salt accepted, in decoded octets. NIST SP 800-132 §5.1:
/// at least 128 bits of salt from an approved RBG.
pub const PBKDF2_MIN_SALT_OCTETS: usize = 16;

/// Shortest PBKDF2 derived key accepted, in octets. 256 bits is the CNSA 2.0
/// security level, and is well above the 112-bit SP 800-132 §5.3 minimum.
/// The documented format is 64 octets (the full SHA-512 output). 32 is also
/// accepted, because a shorter key gives no attacker any advantage at the
/// same iteration count and existing provisioning tools emit it.
pub const PBKDF2_MIN_OUTPUT_OCTETS: usize = 32;

/// Longest wait for a PBKDF2 slot ([`PostgresAuthHandler`] runs at most one
/// derivation per CPU). After that the request is rejected, never accepted.
const PBKDF2_PERMIT_WAIT: Duration = Duration::from_secs(5);

/// A policy-conformant verifier that matches no known password: random salt
/// and key, built offline. It is derived against for an unknown user or a
/// refused verifier, so that the Reject takes as long as a wrong password and
/// timing does not reveal which accounts exist (CWE-208, SP 800-63B §5.2.2).
const DUMMY_PBKDF2_PHC: &str = "$pbkdf2-sha512$i=210000,l=64$zkIFMGUiY3quy/tabhzL1w$I2DA/KrPFh2+FInWzNexH92JrT8iovHRDzP1umYNcJC0CoiJra6/b5ZFHTQknSact0gcHqTgDgwjXUahF2gGCg";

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
    /// Supported: "bcrypt", "argon2", "pbkdf2", "plain" (NOT recommended for production).
    /// `"pbkdf2"` verifies PHC `pbkdf2-sha512` strings with at least
    /// [`PBKDF2_MIN_ITERATIONS`] only. A configuration file (`Config`)
    /// accepts `"pbkdf2"` alone; the others remain for library embedders.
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
    /// Bounds concurrent PBKDF2 derivations to the CPU count, so that a burst
    /// of requests cannot exhaust the blocking pool (CWE-400, SP 800-53 SC-5).
    pbkdf2_permits: Arc<Semaphore>,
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
            pbkdf2_permits: Arc::new(Semaphore::new(pbkdf2_concurrency())),
        })
    }

    /// Run one PBKDF2-HMAC-SHA-512 verification on the blocking pool, under a
    /// permit. If no permit frees up within [`PBKDF2_PERMIT_WAIT`], the
    /// result is an error, which the caller turns into a Reject.
    async fn run_pbkdf2(&self, password: &str, hash: String) -> Result<bool, PostgresError> {
        let permit = tokio::time::timeout(
            PBKDF2_PERMIT_WAIT,
            Arc::clone(&self.pbkdf2_permits).acquire_owned(),
        )
        .await
        .map_err(|_| {
            PostgresError::PasswordVerification(
                "too many concurrent password verifications".to_string(),
            )
        })?
        .map_err(|e| PostgresError::PasswordVerification(e.to_string()))?;
        // The password copy handed to the blocking pool is wiped when the
        // closure drops it.
        let password = Zeroizing::new(password.to_string());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_pbkdf2_sha512_equalized(&password, &hash)
        })
        .await
        .map_err(|e| PostgresError::PasswordVerification(e.to_string()))?
    }

    /// CWE-208: an unknown user costs one PBKDF2 derivation against
    /// [`DUMMY_PBKDF2_PHC`], like a wrong password. The result is discarded.
    async fn equalize_unknown_user(&self, password: &str) {
        if self.config.password_hash == "pbkdf2" {
            let _ = self
                .run_pbkdf2(password, DUMMY_PBKDF2_PHC.to_string())
                .await;
        }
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
                    username = %LogEscaped(username),
                    age_secs = age.as_secs(),
                    "Password cache hit"
                );
                return Some(entry.hash.clone());
            } else {
                debug!(username = %LogEscaped(username), "Password cache entry expired");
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
            username = %LogEscaped(username),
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
            "pbkdf2" => self.run_pbkdf2(password, hash.to_string()).await,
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
        debug!(username = %LogEscaped(username), "Querying database for user credentials");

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

                debug!(username = %LogEscaped(username), "User credentials retrieved from database");
                Ok(password_hash)
            }
            None => {
                warn!(username = %LogEscaped(username), "User not found in database");
                Err(PostgresError::UserNotFound(username.to_string()))
            }
        }
    }

    /// Retrieve RADIUS attributes for user. Any failure (query, row decode,
    /// a value that is not a valid attribute) is an error, so the caller
    /// sends an Access-Reject instead of an Accept without them.
    async fn get_user_attributes(&self, username: &str) -> Result<Vec<Attribute>, PostgresError> {
        let Some(query) = &self.config.attributes_query else {
            return Ok(Vec::new());
        };
        debug!(username = %LogEscaped(username), "Querying database for user attributes");

        // Operator-configured SQL; the username is bound, never interpolated.
        let rows = sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
            .bind(username)
            .fetch_all(self.transport.pool())
            .await
            .map_err(|e| PostgresError::Query(e.to_string()))?;
        let pairs = rows
            .iter()
            .map(|row| {
                Ok((
                    row.try_get::<i32, _>("attribute_type")?,
                    row.try_get::<String, _>("attribute_value")?,
                ))
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| PostgresError::Query(e.to_string()))?;
        let attributes = rows_to_attributes(&pairs)?;
        debug!(
            username = %LogEscaped(username),
            count = attributes.len(),
            "Retrieved user attributes from database"
        );
        Ok(attributes)
    }
}

/// Verify `password` against a PHC string, accepting only PBKDF2-HMAC-SHA-512
/// with at least [`PBKDF2_MIN_ITERATIONS`] ([`check_pbkdf2_phc`]). `Ok(false)`
/// is a wrong password; `Err` is an unusable or refused verifier. Neither the
/// hash nor the password is ever part of an error.
pub(crate) fn verify_pbkdf2_sha512(password: &str, hash: &str) -> Result<bool, PostgresError> {
    use pbkdf2::password_hash::{Error as PhcError, PasswordHash, PasswordVerifier};

    let parsed = PasswordHash::new(hash).map_err(|e| {
        PostgresError::PasswordVerification(format!("Invalid PBKDF2 hash format: {e}"))
    })?;
    check_pbkdf2_phc(&parsed)?;
    // The pbkdf2 crate decodes the PHC salt from B64 and compares the
    // derived key with the stored one in constant time (password-hash
    // `Output`); tests/vectors/pbkdf2_sha512_phc_vectors.py pins both.
    match pbkdf2::Pbkdf2.verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(PhcError::Password) => Ok(false),
        Err(e) => Err(PostgresError::PasswordVerification(format!(
            "PBKDF2 verification error: {e}"
        ))),
    }
}

/// [`verify_pbkdf2_sha512`], but a verifier that is refused or unusable
/// still costs one derivation (against [`DUMMY_PBKDF2_PHC`]). The policy
/// check is then not a timing oracle (CWE-208). The error is returned
/// unchanged.
fn verify_pbkdf2_sha512_equalized(password: &str, hash: &str) -> Result<bool, PostgresError> {
    let result = verify_pbkdf2_sha512(password, hash);
    if result.is_err() && hash != DUMMY_PBKDF2_PHC {
        let _ = verify_pbkdf2_sha512(password, DUMMY_PBKDF2_PHC);
    }
    result
}

/// The number of concurrent PBKDF2 derivations: one per available CPU.
fn pbkdf2_concurrency() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// Refuse every PHC string except `pbkdf2-sha512` that has all of:
///
/// - [`PBKDF2_MIN_ITERATIONS`] ≤ `i` ≤ [`PBKDF2_MAX_ITERATIONS`];
/// - a salt of at least [`PBKDF2_MIN_SALT_OCTETS`];
/// - a derived key of at least [`PBKDF2_MIN_OUTPUT_OCTETS`].
///
/// SP 800-132 §5.1 sets the salt minimum, §5.2 makes the iteration count a
/// security parameter, and §5.3 sets the key-length minimum. SHA-1 and
/// SHA-256 are not CNSA 2.0. The check runs before any key derivation, so a
/// weaker or unbounded verifier is never evaluated.
pub(crate) fn check_pbkdf2_phc(
    hash: &pbkdf2::password_hash::PasswordHash<'_>,
) -> Result<(), PostgresError> {
    let refuse = |msg: String| Err(PostgresError::PasswordVerification(msg));
    if hash.algorithm.as_str() != PBKDF2_PHC_ID {
        return refuse(
            "stored verifier is not PBKDF2-HMAC-SHA-512 (PHC id pbkdf2-sha512)".to_string(),
        );
    }
    let params = pbkdf2::Params::try_from(hash).map_err(|e| {
        PostgresError::PasswordVerification(format!("Invalid PBKDF2 parameters: {e}"))
    })?;
    if params.rounds < PBKDF2_MIN_ITERATIONS {
        return refuse(format!(
            "stored verifier has fewer than {PBKDF2_MIN_ITERATIONS} PBKDF2 iterations"
        ));
    }
    if params.rounds > PBKDF2_MAX_ITERATIONS {
        return refuse(format!(
            "stored verifier has more than {PBKDF2_MAX_ITERATIONS} PBKDF2 iterations"
        ));
    }
    // The B64 salt text is at most 64 characters, which is 48 octets.
    let mut salt_buf = [0u8; 64];
    let salt_octets = hash
        .salt
        .as_ref()
        .and_then(|salt| salt.decode_b64(&mut salt_buf).ok())
        .map_or(0, <[u8]>::len);
    if salt_octets < PBKDF2_MIN_SALT_OCTETS {
        return refuse(format!(
            "stored verifier has a salt shorter than {PBKDF2_MIN_SALT_OCTETS} octets"
        ));
    }
    let output_octets = hash.hash.as_ref().map_or(0, |output| output.len());
    if output_octets < PBKDF2_MIN_OUTPUT_OCTETS {
        return refuse(format!(
            "stored verifier has a derived key shorter than {PBKDF2_MIN_OUTPUT_OCTETS} octets"
        ));
    }
    Ok(())
}

/// Turn `attributes_query` rows into RADIUS attributes, each encoded by its
/// data type from the backend allow-list
/// ([`crate::backend_attributes::encode_backend_attributes`]: RFC 2865 §5,
/// RFC 2868 §3). An `attribute_type` outside 1..=255 is refused rather than
/// truncated (`300 as u8` is 44, a different attribute). So is:
///
/// - a type off the list;
/// - an empty, unparseable or over-long value;
/// - two different values for a single-valued type.
///
/// One bad row fails the set. The value is never echoed.
pub(crate) fn rows_to_attributes(rows: &[(i32, String)]) -> Result<Vec<Attribute>, PostgresError> {
    encode_backend_attributes(
        rows.iter()
            .map(|(attr_type, value)| (i64::from(*attr_type), value.as_str())),
    )
    .map_err(|e| PostgresError::Query(format!("attributes_query returned an unusable row: {e}")))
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
                            info!(username = %LogEscaped(username), "PostgreSQL authentication successful (cached)");
                            return true;
                        }
                        Ok(_) => {
                            debug!(username = %LogEscaped(username), "Password hash changed, invalidating cache");
                            // Hash changed, fall through to full verification
                        }
                        Err(e) => {
                            debug!(username = %LogEscaped(username), error = %e, "Failed to get user credentials");
                            return false;
                        }
                    }
                }

                // Get user credentials from database
                let password_hash = match self.get_user_credentials(username).await {
                    Ok(hash) => hash,
                    Err(e) => {
                        debug!(username = %LogEscaped(username), error = %e, "Failed to get user credentials");
                        if matches!(e, PostgresError::UserNotFound(_)) {
                            self.equalize_unknown_user(password).await;
                        }
                        return false;
                    }
                };

                // Verify password (expensive bcrypt operation)
                match self.verify_password(password, &password_hash).await {
                    Ok(valid) => {
                        if valid {
                            info!(username = %LogEscaped(username), "PostgreSQL authentication successful");
                            // Cache successful verification
                            self.cache_verification(username, password, password_hash);
                            true
                        } else {
                            warn!(username = %LogEscaped(username), "PostgreSQL authentication failed - invalid password");
                            false
                        }
                    }
                    Err(e) => {
                        error!(username = %LogEscaped(username), error = %e, "Password verification error");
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

    /// Library callers that cannot handle a failure get no attributes; the
    /// server uses [`Self::try_accept_attributes`] and sends an Access-Reject
    /// on `Err` (RFC 2865 §4.3), never an Accept without the attributes.
    fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
        self.try_accept_attributes(username).unwrap_or_default()
    }

    fn try_accept_attributes(
        &self,
        username: &str,
    ) -> Result<Vec<Attribute>, AttributeLookupError> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async { self.get_user_attributes(username).await })
        })
        .map_err(|e| {
            error!(
                username = %LogEscaped(username),
                error = %e,
                "Failed to retrieve user attributes"
            );
            AttributeLookupError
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
                assert!(
                    !e.to_string().contains(&sentinel_password()),
                    "error must not echo the input"
                );
            }
            Err(e) => panic!("expected Connection, got {e}"),
            Ok(_) => panic!("expected an error, got a handler"),
        }
    }

    // ---------------------------------------------------------------------
    // Stored-password policy (Q2) and attributes_query rows (fail closed).
    // ---------------------------------------------------------------------

    // Generated by tests/vectors/pbkdf2_sha512_phc_vectors.py (Python
    // hashlib, no shared code): PBKDF2-HMAC-SHA-512, i=210000, l=64, the
    // salt fed as the octets its B64 text decodes to. Passwords are octet
    // arrays rebuilt at run time.
    const KAT_ASCII_PASSWORD: &[u8] = &[
        0x75, 0x73, 0x67, 0x2d, 0x72, 0x61, 0x64, 0x69, 0x75, 0x73, 0x20, 0x6b, 0x61, 0x74, 0x20,
        0x6f, 0x6e, 0x65,
    ];
    const KAT_ASCII_PHC: &str = "$pbkdf2-sha512$i=210000,l=64$AAECAwQFBgcICQoLDA0ODw$7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLq53BgwdtReoqB0TW+8N9QBrBJ02onscZkYpYbwsxDAtw";
    const KAT_UTF8_PASSWORD: &[u8] = &[
        0x70, 0xc3, 0xa4, 0x73, 0x73, 0x77, 0xc3, 0xb6, 0x72, 0x64, 0x2d, 0xe2, 0x98, 0x83,
    ];
    const KAT_UTF8_PHC: &str = "$pbkdf2-sha512$i=210000,l=64$8OHSw7Sllod4aVpLPC0eDw$xq3yBPApmnvIKK0R3xKGixZs/wRWTX3MTGLizn0Pi4+mJChg5PtlTrs8Dn1k704IP5Rp/z+W0DwuyeZ52O78+g";

    fn kat_password(octets: &[u8]) -> String {
        String::from_utf8(octets.to_vec()).unwrap()
    }

    /// The independent vectors verify with the right password and fail
    /// with a password one bit away (SP 800-132 PBKDF2-HMAC-SHA-512).
    #[test]
    fn pbkdf2_sha512_known_answer_vectors() {
        for (octets, phc) in [
            (KAT_ASCII_PASSWORD, KAT_ASCII_PHC),
            (KAT_UTF8_PASSWORD, KAT_UTF8_PHC),
        ] {
            assert!(matches!(
                verify_pbkdf2_sha512(&kat_password(octets), phc),
                Ok(true)
            ));
            let mut flipped = octets.to_vec();
            flipped[0] ^= 0x01;
            assert!(matches!(
                verify_pbkdf2_sha512(&kat_password(&flipped), phc),
                Ok(false)
            ));
        }
    }

    /// Only pbkdf2-sha512 with i ≥ 210000 is evaluated; the refusal never
    /// contains the stored hash.
    #[test]
    fn pbkdf2_phc_policy() {
        use pbkdf2::password_hash::PasswordHash;

        let tail = "$AAECAwQFBgcICQoLDA0ODw$7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLq53BgwdtReoqB0TW+8N9QBrBJ02onscZkYpYbwsxDAtw";
        let hash_b64 = tail.rsplit('$').next().unwrap();
        for (id_params, accepted) in [
            ("$pbkdf2-sha512$i=210000,l=64", true),
            ("$pbkdf2-sha512$i=600000,l=64", true),
            ("$pbkdf2-sha512$i=209999,l=64", false),
            ("$pbkdf2-sha512$i=1,l=64", false),
            ("$pbkdf2-sha256$i=600000,l=64", false),
            ("$pbkdf2$i=600000,l=64", false),
            ("$argon2id$v=19$m=65536,t=3,p=4", false),
        ] {
            let phc = [id_params, tail].concat();
            let parsed = PasswordHash::new(&phc).unwrap();
            let result = check_pbkdf2_phc(&parsed);
            assert_eq!(result.is_ok(), accepted, "{id_params}");
            if let Err(e) = result {
                assert!(
                    !e.to_string().contains(hash_b64),
                    "error Display must not echo the stored key"
                );
                assert!(
                    !format!("{e:?}").contains(hash_b64),
                    "error Debug must not echo the stored key"
                );
            }
        }
        // A refused verifier is an error before any derivation, even with
        // the right password: never a weaker check, never an accept.
        let weak = KAT_ASCII_PHC.replace("i=210000", "i=209999");
        assert!(verify_pbkdf2_sha512(&kat_password(KAT_ASCII_PASSWORD), &weak).is_err());
        let sha256 = KAT_ASCII_PHC.replace("pbkdf2-sha512", "pbkdf2-sha256");
        assert!(verify_pbkdf2_sha512(&kat_password(KAT_ASCII_PASSWORD), &sha256).is_err());
        // Garbage is an error that does not echo the input.
        let garbage = ["not-a-phc-", &sentinel_password()].concat();
        let e = verify_pbkdf2_sha512(&kat_password(KAT_ASCII_PASSWORD), &garbage).unwrap_err();
        assert!(
            !e.to_string().contains(&sentinel_password()),
            "error must not echo the input"
        );
    }

    fn rows(pairs: &[(i32, &str)]) -> Vec<(i32, String)> {
        pairs.iter().map(|(t, v)| (*t, (*v).to_string())).collect()
    }

    #[test]
    fn attribute_rows_out_of_range_fail_closed() {
        for bad in [0, 256, 300, -1, i32::MAX] {
            let e = rows_to_attributes(&rows(&[(11, "ok"), (bad, "v")])).unwrap_err();
            assert!(matches!(e, PostgresError::Query(_)), "{e:?}");
            assert!(e.to_string().contains("outside 1..=255"), "{e}");
        }
        // Too long for one attribute (RFC 2865 §5: at most 253 octets); the
        // value is not echoed.
        let long = "v".repeat(254);
        let e = rows_to_attributes(&[(11, long.clone())]).unwrap_err();
        assert!(!e.to_string().contains(&long), "{e}");

        let attrs = rows_to_attributes(&rows(&[(11, "wifi"), (25, "x")])).unwrap();
        assert_eq!(attrs.len(), 2);
        assert_eq!(
            (attrs[0].attr_type, attrs[0].value.as_slice()),
            (11, &b"wifi"[..])
        );
        assert_eq!(attrs[1].attr_type, 25);
        assert!(rows_to_attributes(&[]).unwrap().is_empty());
    }

    /// RFC-001: rows are encoded by data type. The documented example rows
    /// (Session-Timeout, Service-Type, Framed-IP-Address and the VLAN
    /// triple) give the exact RFC 2865 / RFC 2868 wire bytes.
    #[test]
    fn attribute_rows_are_encoded_by_data_type() {
        let attrs = rows_to_attributes(&rows(&[
            (27, "3600"),
            (6, "2"),
            (8, "10.1.1.100"),
            (64, "13"),
            (65, "6"),
            (81, "100"),
            (11, "pg-users"),
        ]))
        .unwrap();
        let wire: Vec<Vec<u8>> = attrs.iter().map(|a| a.encode().unwrap()).collect();
        assert_eq!(
            wire,
            [
                vec![27, 6, 0x00, 0x00, 0x0e, 0x10],
                vec![6, 6, 0, 0, 0, 2],
                vec![8, 6, 0x0a, 0x01, 0x01, 0x64],
                vec![64, 6, 0x01, 0x00, 0x00, 0x0d],
                vec![65, 6, 0x01, 0x00, 0x00, 0x06],
                vec![81, 6, 0x01, b'1', b'0', b'0'],
                [&[11u8, 10][..], b"pg-users"].concat(),
            ]
        );
    }

    /// RFC-002 / SEC-005 / QA-002: server-owned and request-only types,
    /// empty and unparseable values, and conflicting single-valued rows
    /// each fail the whole set.
    #[test]
    fn attribute_rows_off_the_allow_list_fail_closed() {
        for code in [1, 2, 3, 4, 5, 24, 26, 32, 33, 60, 61, 79, 80] {
            let e = rows_to_attributes(&rows(&[(11, "ok"), (code, "x")])).unwrap_err();
            assert!(e.to_string().contains("allow-list"), "{e}");
        }
        for bad in [
            &[(11, "")][..],
            &[(27, "1h")],
            &[(8, "10.1.1")],
            &[(64, "VLAN")],
            &[(27, "3600"), (27, "60")],
        ] {
            assert!(rows_to_attributes(&rows(bad)).is_err(), "{bad:?}");
        }
    }

    // QA: policy boundaries with verifiers that are CORRECT for the password
    // (tests/vectors/pbkdf2_sha512_phc_vectors.py POLICY_*, Python hashlib),
    // so only the policy can make them fail.
    const POLICY_BELOW_FLOOR_PHC: &str = "$pbkdf2-sha512$i=209999,l=64$AAECAwQFBgcICQoLDA0ODw$kRYTijIudAyH9NQKi03rtERRmtpmfUUvNPM7bQGYKHPiW119DwnE5cbx8Wm+qQm2IQPgG9WIbAFTp+hliYpjBQ";
    const POLICY_SHA256_PHC: &str = "$pbkdf2-sha256$i=600000,l=32$AAECAwQFBgcICQoLDA0ODw$Gbjw+QyfNO3COoJqQMiW0YvARuUfR1VxNLWImL82pPM";
    const POLICY_SHA512_L32_PHC: &str = "$pbkdf2-sha512$i=210000,l=32$AAECAwQFBgcICQoLDA0ODw$7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLo";
    const POLICY_SHORT_SALT_PHC: &str = "$pbkdf2-sha512$i=210000,l=64$AAECAwQFBgcICQoLDA0O$J4pOmNy8SH94BMF5bLcih+7TSeanA7fP3JyQj1i3KN81xWRNtmd8Wu6SsyPLaTHvroRX9fJJMFAEz1INDcCUpA";
    const POLICY_SHORT_KEY_PHC: &str = "$pbkdf2-sha512$i=210000,l=31$AAECAwQFBgcICQoLDA0ODw$7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGA";

    /// These correct verifiers are refused (Err, never Ok(true)) with the
    /// right password:
    ///
    /// - one iteration below the floor;
    /// - PBKDF2-HMAC-SHA-256;
    /// - a 15-octet salt;
    /// - a 31-octet derived key.
    ///
    /// The error carries neither the hash nor the password.
    #[test]
    fn qa_correct_but_weak_verifiers_are_refused() {
        let password = kat_password(KAT_ASCII_PASSWORD);
        for phc in [
            POLICY_BELOW_FLOOR_PHC,
            POLICY_SHA256_PHC,
            POLICY_SHORT_SALT_PHC,
            POLICY_SHORT_KEY_PHC,
        ] {
            let e = match verify_pbkdf2_sha512(&password, phc) {
                Err(e) => e,
                Ok(v) => panic!("weak verifier evaluated (result {v})"),
            };
            assert!(
                matches!(e, PostgresError::PasswordVerification(_)),
                "expected a PasswordVerification error"
            );
            let key_b64 = phc.rsplit('$').next().unwrap();
            for shown in [e.to_string(), format!("{e:?}")] {
                assert!(!shown.contains(key_b64));
                assert!(!shown.contains(&password));
            }
        }
    }

    /// The floors are inclusive: a pbkdf2-sha512 verifier at exactly 210000
    /// iterations with a 16-octet salt and a 32-octet key verifies.
    #[test]
    fn qa_floor_is_inclusive_and_l32_verifies() {
        let password = kat_password(KAT_ASCII_PASSWORD);
        assert!(matches!(
            verify_pbkdf2_sha512(&password, POLICY_SHA512_L32_PHC),
            Ok(true)
        ));
        let mut wrong = KAT_ASCII_PASSWORD.to_vec();
        wrong[0] ^= 0x01;
        assert!(matches!(
            verify_pbkdf2_sha512(&kat_password(&wrong), POLICY_SHA512_L32_PHC),
            Ok(false)
        ));
    }

    /// Parameter-level boundaries, checked without derivation: `i` absent
    /// means the pbkdf2 crate default (600000), which is also what the
    /// derivation would use; the ceiling is inclusive. Refused: `i=0`, `i`
    /// above the ceiling (CRYPTO-002: never evaluated), a version field, an
    /// unknown parameter and the SHA-1 `pbkdf2` id.
    #[test]
    fn qa_pbkdf2_phc_parameter_boundaries() {
        use pbkdf2::password_hash::PasswordHash;

        let tail = "$AAECAwQFBgcICQoLDA0ODw$7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLq53BgwdtReoqB0TW+8N9QBrBJ02onscZkYpYbwsxDAtw";
        for (head, accepted) in [
            ("$pbkdf2-sha512$i=210001,l=64", true),
            ("$pbkdf2-sha512$l=64", true),
            ("$pbkdf2-sha512$i=10000000,l=64", true),
            ("$pbkdf2-sha512$i=10000001,l=64", false),
            ("$pbkdf2-sha512$i=4294967295,l=64", false),
            ("$pbkdf2-sha512$i=0,l=64", false),
            ("$pbkdf2-sha512$v=1$i=600000,l=64", false),
            ("$pbkdf2-sha512$i=600000,l=64,x=1", false),
            ("$pbkdf2-sha512$i=600000,l=32", false),
            ("$pbkdf2-sha1$i=600000,l=64", false),
            ("$PBKDF2-SHA512$i=600000,l=64", false),
            ("$scrypt$ln=17,r=8,p=1", false),
        ] {
            let phc = [head, tail].concat();
            let accepted_now = PasswordHash::new(&phc)
                .map(|parsed| check_pbkdf2_phc(&parsed).is_ok())
                .unwrap_or(false);
            assert_eq!(accepted_now, accepted, "{head}");
        }
        // Not a PHC string at all, or an empty one: an error, not Ok(false)
        // and not Ok(true).
        let password = kat_password(KAT_ASCII_PASSWORD);
        for bad in ["", "$", "$pbkdf2-sha512$", "$pbkdf2-sha512$i=210000,l=64$$"] {
            assert!(verify_pbkdf2_sha512(&password, bad).is_err(), "{bad:?}");
        }
    }

    /// The timing-equalization verifier is itself policy-conformant, so it
    /// costs a full derivation, and it matches no password (CWE-208).
    #[test]
    fn dummy_verifier_is_policy_conformant_and_matches_nothing() {
        use pbkdf2::password_hash::PasswordHash;

        let parsed = PasswordHash::new(DUMMY_PBKDF2_PHC).unwrap();
        check_pbkdf2_phc(&parsed).unwrap();
        assert_eq!(
            pbkdf2::Params::try_from(&parsed).unwrap().rounds,
            PBKDF2_MIN_ITERATIONS
        );
        for password in [sentinel_password(), kat_password(KAT_ASCII_PASSWORD)] {
            assert!(matches!(
                verify_pbkdf2_sha512(&password, DUMMY_PBKDF2_PHC),
                Ok(false)
            ));
        }
        // A refused verifier still returns its own error after the dummy
        // derivation.
        let e = verify_pbkdf2_sha512_equalized(
            &kat_password(KAT_ASCII_PASSWORD),
            POLICY_BELOW_FLOOR_PHC,
        )
        .unwrap_err();
        assert!(
            e.to_string().contains("fewer than"),
            "expected the iteration-floor refusal"
        );
        assert!(pbkdf2_concurrency() >= 1);
    }

    /// QA, CRYPTO-004 (CWE-208): a verifier refused by policy, a malformed
    /// PHC string and an out-of-range iteration count each still cost about
    /// one PBKDF2 derivation through `verify_pbkdf2_sha512_equalized`, so
    /// the Reject is not measurably faster than a wrong password. The
    /// control shows the plain refusal is far cheaper (the assertion has
    /// power). Coarse ratios only, to stay stable on a loaded CI host.
    #[test]
    fn qa_refused_verifiers_cost_one_derivation() {
        let pw = kat_password(KAT_ASCII_PASSWORD);
        let timed = |f: &dyn Fn()| {
            let started = Instant::now();
            f();
            started.elapsed()
        };
        let derivation = (0..2)
            .map(|_| {
                timed(&|| {
                    assert!(matches!(
                        verify_pbkdf2_sha512(&pw, DUMMY_PBKDF2_PHC),
                        Ok(false)
                    ));
                })
            })
            .min()
            .unwrap();
        let plain_refusal = timed(&|| {
            assert!(verify_pbkdf2_sha512(&pw, POLICY_BELOW_FLOOR_PHC).is_err());
        });
        assert!(
            plain_refusal * 10 < derivation,
            "control: a policy refusal alone must be much cheaper than a derivation \
             ({plain_refusal:?} vs {derivation:?})"
        );
        let over_ceiling = KAT_ASCII_PHC.replace("i=210000", "i=10000001");
        for bad in [
            POLICY_BELOW_FLOOR_PHC,
            POLICY_SHORT_SALT_PHC,
            over_ceiling.as_str(),
            "$",
        ] {
            let took = timed(&|| {
                assert!(verify_pbkdf2_sha512_equalized(&pw, bad).is_err(), "{bad:?}");
            });
            assert!(
                took * 3 >= derivation,
                "{bad:?} took {took:?}, a derivation takes {derivation:?}"
            );
        }
        // A correct verifier is unaffected by the equalization wrapper.
        assert!(matches!(
            verify_pbkdf2_sha512_equalized(&pw, KAT_ASCII_PHC),
            Ok(true)
        ));
    }

    /// RFC 2865 §5: a string attribute carries at most 253 octets. 253 is
    /// the largest accepted value.
    #[test]
    fn qa_attribute_row_length_boundaries() {
        let max = "v".repeat(253);
        let attrs = rows_to_attributes(&[(11, max.clone())]).unwrap();
        assert_eq!(attrs[0].value.len(), 253);
        // One bad row anywhere fails the whole set (no partial Accept).
        let rows = [
            (11, "a".to_string()),
            (64, "13".to_string()),
            (11, "v".repeat(254)),
        ];
        assert!(rows_to_attributes(&rows).is_err());
    }
}
