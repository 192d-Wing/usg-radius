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
use argon2::password_hash::{Error as PhcError, PasswordHash, errors::InvalidValue};
use aws_lc_rs::pbkdf2;
use base64ct::{Base64Unpadded, Encoding as _};
use dashmap::DashMap;
use radius_proto::attributes::Attribute;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::cmp::Ordering;
use std::num::NonZeroU32;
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
/// `error = ?LogEscaped(&e.to_string())` log field cannot start a forged log line. No variant ever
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

/// Key of the password cache: SHA-256 of `username:password`.
///
/// An unsalted password digest is worth guessing against offline, so it is
/// wiped when dropped. It is held on the heap so that the map moves only a
/// pointer when it grows and leaves no copy in the old table.
#[derive(Clone)]
struct CacheKey(Zeroizing<Vec<u8>>);

/// Constant time, and over the same octets as `Hash`, so equal keys hash
/// equally.
impl PartialEq for CacheKey {
    fn eq(&self, other: &Self) -> bool {
        radius_proto::auth::constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for CacheKey {}

impl std::hash::Hash for CacheKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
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
    /// Key is a SHA-256 hash of username:password (see [`CacheKey`])
    password_cache: Arc<DashMap<CacheKey, PasswordCacheEntry>>,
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
            host = ?LogEscaped(&conn.host),
            port = conn.port,
            database = ?LogEscaped(&conn.database),
            "Creating PostgreSQL connection pool"
        );

        let transport = pg_transport::connect_pool(
            conn,
            config.max_connections,
            Duration::from_secs(config.timeout),
        )
        .await?;

        info!(
            host = ?LogEscaped(&conn.host),
            port = conn.port,
            database = ?LogEscaped(&conn.database),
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
    fn cache_key(username: &str, password: &str) -> CacheKey {
        let mut hasher = Sha256::new();
        hasher.update(username.as_bytes());
        hasher.update(b":");
        hasher.update(password.as_bytes());
        let mut digest = Zeroizing::new([0u8; 32]);
        hasher.finalize_into((&mut *digest).into());
        CacheKey(Zeroizing::new(digest.to_vec()))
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
                    username = ?LogEscaped(username),
                    age_secs = age.as_secs(),
                    "Password cache hit"
                );
                return Some(entry.hash.clone());
            } else {
                debug!(username = ?LogEscaped(username), "Password cache entry expired");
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
                let key_to_remove = entry.key().clone();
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
            username = ?LogEscaped(username),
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
                    let password = Zeroizing::new(password.to_string());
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
                    let password = Zeroizing::new(password.to_string());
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
                error!(algorithm = ?LogEscaped(other), "Unsupported password hashing algorithm");
                Err(PostgresError::PasswordVerification(format!(
                    "Unsupported password algorithm: {}",
                    other
                )))
            }
        }
    }

    /// Retrieve user credentials from database
    async fn get_user_credentials(&self, username: &str) -> Result<String, PostgresError> {
        debug!(username = ?LogEscaped(username), "Querying database for user credentials");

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

                debug!(username = ?LogEscaped(username), "User credentials retrieved from database");
                Ok(password_hash)
            }
            None => {
                warn!(username = ?LogEscaped(username), "User not found in database");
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
        debug!(username = ?LogEscaped(username), "Querying database for user attributes");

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
            username = ?LogEscaped(username),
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
    let parsed = PasswordHash::new(hash).map_err(|e| {
        PostgresError::PasswordVerification(format!("Invalid PBKDF2 hash format: {e}"))
    })?;
    let verifier = check_pbkdf2_phc(&parsed)?;
    // The derivation uses exactly the inputs the policy checked: the
    // iteration count, the salt as the octets its B64 text decodes to, and
    // the stored key, whose length is the validated `l`.
    // tests/vectors/pbkdf2_sha512_phc_vectors.py pins all three.
    Ok(pbkdf2_sha512_matches(
        verifier.iterations,
        verifier.salt(),
        password.as_bytes(),
        verifier.key,
    ))
}

/// PBKDF2-HMAC-SHA-512 (RFC 8018 §5.2, NIST SP 800-132) of `password` and
/// `salt` with `iterations`, `stored_key.len()` octets long, compared with
/// `stored_key` in constant time. This is the single aws-lc call site: AWS-LC
/// `PKCS5_PBKDF2_HMAC` derives into a buffer aws-lc-rs zeroizes, and
/// `CRYPTO_memcmp` compares. `verify` reports a mismatch and an internal
/// AWS-LC failure alike; both are `false`, a Reject (fail closed).
fn pbkdf2_sha512_matches(
    iterations: NonZeroU32,
    salt: &[u8],
    password: &[u8],
    stored_key: &[u8],
) -> bool {
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA512,
        iterations,
        salt,
        password,
        stored_key,
    )
    .is_ok()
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

/// The inputs of one PBKDF2 derivation, validated by [`check_pbkdf2_phc`].
/// It borrows the stored key and keeps no copy; its `Debug` prints the
/// iteration count and lengths only.
pub(crate) struct Pbkdf2Verifier<'h> {
    pub(crate) iterations: NonZeroU32,
    /// The decoded salt: B64 text of at most 64 characters (the PHC
    /// grammar's limit, enforced by the parser) is at most 48 octets.
    salt: Vec<u8>,
    /// The stored derived key, borrowed from the parsed PHC string.
    key: &'h [u8],
}

impl Pbkdf2Verifier<'_> {
    fn salt(&self) -> &[u8] {
        &self.salt
    }
}

impl std::fmt::Debug for Pbkdf2Verifier<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pbkdf2Verifier")
            .field("iterations", &self.iterations)
            .field("salt_len", &self.salt.len())
            .field("key_len", &self.key.len())
            .finish_non_exhaustive()
    }
}

/// `i` when absent: pbkdf2 0.12.2 `Params::RECOMMENDED_ROUNDS`.
const PBKDF2_DEFAULT_ITERATIONS: u32 = 600_000;

/// `l` when absent: pbkdf2 0.12.2 `Params::default().output_length`.
const PBKDF2_DEFAULT_OUTPUT_OCTETS: usize = 32;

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
///
/// The parameters are read as pbkdf2 0.12.2 `Params::try_from` read them
/// (`i` defaults to 600000, `l` to 32; a version field or any other
/// parameter name is refused; `l` must equal the stored key length), with
/// two stricter rules: a repeated `i` or `l` is refused rather than
/// resolved to the last value, and a verifier without `l` whose key is not
/// 32 octets is refused rather than left to never match.
///
/// Returns the validated inputs, so the derivation uses exactly what was
/// checked.
pub(crate) fn check_pbkdf2_phc<'h>(
    hash: &'h PasswordHash<'_>,
) -> Result<Pbkdf2Verifier<'h>, PostgresError> {
    let refuse = |msg: String| Err(PostgresError::PasswordVerification(msg));
    if hash.algorithm.as_str() != PBKDF2_PHC_ID {
        return refuse(
            "stored verifier is not PBKDF2-HMAC-SHA-512 (PHC id pbkdf2-sha512)".to_string(),
        );
    }
    let invalid_params = |e: PhcError| {
        PostgresError::PasswordVerification(format!("Invalid PBKDF2 parameters: {e}"))
    };
    if hash.version.is_some() {
        return Err(invalid_params(PhcError::Version));
    }
    let mut rounds: Option<u32> = None;
    let mut output_length: Option<usize> = None;
    for (ident, value) in hash.params.iter() {
        match ident.as_str() {
            "i" => {
                if rounds.is_some() {
                    return Err(invalid_params(PhcError::ParamNameDuplicated));
                }
                rounds = Some(value.decimal().map_err(invalid_params)?);
            }
            "l" => {
                if output_length.is_some() {
                    return Err(invalid_params(PhcError::ParamNameDuplicated));
                }
                let l = value.decimal().map_err(invalid_params)?;
                output_length = Some(
                    usize::try_from(l)
                        .map_err(|_| invalid_params(InvalidValue::Malformed.param_error()))?,
                );
            }
            _ => return Err(invalid_params(PhcError::ParamNameInvalid)),
        }
    }
    let key = hash
        .hash
        .as_ref()
        .map_or(&[][..], |output| output.as_bytes());
    match output_length {
        // An absent key is refused by the key-length rule below.
        Some(len) if !key.is_empty() => match key.len().cmp(&len) {
            Ordering::Less => return Err(invalid_params(InvalidValue::TooShort.param_error())),
            Ordering::Greater => return Err(invalid_params(InvalidValue::TooLong.param_error())),
            Ordering::Equal => {}
        },
        // `verify` derives as many octets as the stored key has, so a
        // missing `l` must not become "the stored length": pbkdf2 0.12.2
        // derived 32 octets here, which never equal a longer key.
        None if !key.is_empty() && key.len() != PBKDF2_DEFAULT_OUTPUT_OCTETS => {
            return refuse(
                "stored verifier has no l parameter and a derived key other than 32 octets"
                    .to_string(),
            );
        }
        _ => {}
    }
    let rounds = rounds.unwrap_or(PBKDF2_DEFAULT_ITERATIONS);
    if rounds < PBKDF2_MIN_ITERATIONS {
        return refuse(format!(
            "stored verifier has fewer than {PBKDF2_MIN_ITERATIONS} PBKDF2 iterations"
        ));
    }
    if rounds > PBKDF2_MAX_ITERATIONS {
        return refuse(format!(
            "stored verifier has more than {PBKDF2_MAX_ITERATIONS} PBKDF2 iterations"
        ));
    }
    let Some(iterations) = NonZeroU32::new(rounds) else {
        return refuse("stored verifier has zero PBKDF2 iterations".to_string());
    };
    // PHC "B64" is standard Base64 without padding: the decoder
    // password-hash's `Salt::decode_b64` uses, here into an owned buffer
    // sized by the decoder (the salt text is at most 64 characters, so at
    // most 48 octets). An undecodable salt counts as no salt.
    let salt = hash
        .salt
        .as_ref()
        .and_then(|salt| Base64Unpadded::decode_vec(salt.as_str()).ok())
        .unwrap_or_default();
    if salt.len() < PBKDF2_MIN_SALT_OCTETS {
        return refuse(format!(
            "stored verifier has a salt shorter than {PBKDF2_MIN_SALT_OCTETS} octets"
        ));
    }
    if key.len() < PBKDF2_MIN_OUTPUT_OCTETS {
        return refuse(format!(
            "stored verifier has a derived key shorter than {PBKDF2_MIN_OUTPUT_OCTETS} octets"
        ));
    }
    Ok(Pbkdf2Verifier {
        iterations,
        salt,
        key,
    })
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
                            info!(username = ?LogEscaped(username), "PostgreSQL authentication successful (cached)");
                            return true;
                        }
                        Ok(_) => {
                            debug!(username = ?LogEscaped(username), "Password hash changed, invalidating cache");
                            // Hash changed, fall through to full verification
                        }
                        Err(e) => {
                            debug!(username = ?LogEscaped(username), error = ?LogEscaped(&e.to_string()), "Failed to get user credentials");
                            return false;
                        }
                    }
                }

                // Get user credentials from database
                let password_hash = match self.get_user_credentials(username).await {
                    Ok(hash) => hash,
                    Err(e) => {
                        debug!(username = ?LogEscaped(username), error = ?LogEscaped(&e.to_string()), "Failed to get user credentials");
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
                            info!(username = ?LogEscaped(username), "PostgreSQL authentication successful");
                            // Cache successful verification
                            self.cache_verification(username, password, password_hash);
                            true
                        } else {
                            warn!(username = ?LogEscaped(username), "PostgreSQL authentication failed - invalid password");
                            false
                        }
                    }
                    Err(e) => {
                        error!(username = ?LogEscaped(username), error = ?LogEscaped(&e.to_string()), "Password verification error");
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
                username = ?LogEscaped(username),
                error = ?LogEscaped(&e.to_string()),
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

    /// The password-cache key wipes on drop, and is the same for the same
    /// credentials only.
    #[test]
    fn password_cache_key_is_wiped_and_credential_bound() {
        fn zod<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let password = format!("{:032x}", rand::random::<u128>());
        let key = PostgresAuthHandler::cache_key("alice", &password);
        zod(&key.0);
        assert!(key == PostgresAuthHandler::cache_key("alice", &password));
        assert!(key != PostgresAuthHandler::cache_key("bob", &password));
        assert!(key != PostgresAuthHandler::cache_key("alice", &password[..31]));
        let expected = Sha256::new()
            .chain_update("alice:")
            .chain_update(&password)
            .finalize();
        assert!(key.0.as_slice() == expected.as_slice());
        let cache: DashMap<CacheKey, ()> = DashMap::new();
        cache.insert(key.clone(), ());
        assert!(cache.contains_key(&key));
    }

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
        use argon2::password_hash::PasswordHash;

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
            if let Ok(verifier) = &result {
                // The validated inputs' Debug shows lengths, not the key.
                let shown = format!("{verifier:?}");
                let key = parsed.hash.unwrap();
                let key_hex = hex::encode(key.as_bytes());
                assert!(
                    !shown.contains(hash_b64) && !shown.contains(&key_hex),
                    "verifier Debug must not show the stored key"
                );
                assert!(
                    shown.contains("key_len: 64"),
                    "verifier Debug shows the key length"
                );
            }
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
                Ok(_) => panic!("weak verifier evaluated"),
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
    /// means the pbkdf2 0.12.2 default (600000), which is also what the
    /// derivation would use; the ceiling is inclusive. Refused: `i=0`, `i`
    /// above the ceiling (CRYPTO-002: never evaluated), a version field, an
    /// unknown parameter and the SHA-1 `pbkdf2` id.
    #[test]
    fn qa_pbkdf2_phc_parameter_boundaries() {
        use argon2::password_hash::PasswordHash;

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
        use argon2::password_hash::PasswordHash;

        let parsed = PasswordHash::new(DUMMY_PBKDF2_PHC).unwrap();
        assert_eq!(
            check_pbkdf2_phc(&parsed).unwrap().iterations.get(),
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

    /// Rounds for the wall-clock timing tests below. Each case's minimum
    /// over this many rounds is its cost: the minimum discards rounds in
    /// which the scheduler preempted the thread, and more rounds make it
    /// likelier that every case gets at least one quiet round.
    const TIMING_ROUNDS: usize = 9;

    /// The minimum wall-clock time of each case over [`TIMING_ROUNDS`]
    /// rounds. Within each round every case runs once, back to back, so
    /// all cases sample the same host load; a busy period inflates a whole
    /// round instead of skewing one case's minimum against another's (the
    /// cause of the RFC-002 / SEC-002 flake, where each case's runs were
    /// measured in a separate block). Durations only, never inputs, so no
    /// assertion message can carry a password or a verifier.
    fn interleaved_min(cases: &[&dyn Fn()]) -> Vec<Duration> {
        let mut best = vec![Duration::MAX; cases.len()];
        for _ in 0..TIMING_ROUNDS {
            for (case, slot) in cases.iter().zip(best.iter_mut()) {
                let started = Instant::now();
                case();
                *slot = (*slot).min(started.elapsed());
            }
        }
        best
    }

    /// "Costs one derivation, not two" as a bound on `took / one`, where
    /// `one` is the interleaved minimum of a single derivation. The lower
    /// bound 1/3 (a refusal that skipped the decoy costs well under 1/10,
    /// the control below) and the upper bound 19/10 (a refusal that also
    /// ran its own derivation costs 2.0) sit far from the true ratio, 1.0.
    /// 1.9 rather than a looser figure so that two derivations still fail
    /// even when the baseline's minimum is itself up to 5% inflated.
    fn assert_one_derivation(what: &str, took: Duration, one: Duration) {
        assert!(
            took * 3 >= one,
            "{what} took {took:?}: less than one derivation ({one:?})"
        );
        assert!(
            took * 10 < one * 19,
            "{what} took {took:?}: more than one derivation ({one:?})"
        );
    }

    /// QA, CRYPTO-004 (CWE-208): a verifier refused by policy, a malformed
    /// PHC string and an out-of-range iteration count each still cost about
    /// one PBKDF2 derivation through `verify_pbkdf2_sha512_equalized`, so
    /// the Reject is not measurably faster than a wrong password, nor twice
    /// as slow. The control shows the plain refusal is far cheaper (the
    /// lower bound has power). Interleaved minima, see `interleaved_min`.
    #[test]
    fn qa_refused_verifiers_cost_one_derivation() {
        let pw = kat_password(KAT_ASCII_PASSWORD);
        let over_ceiling = KAT_ASCII_PHC.replace("i=210000", "i=10000001");
        let bad = [
            ("below floor", POLICY_BELOW_FLOOR_PHC),
            ("short salt", POLICY_SHORT_SALT_PHC),
            ("over ceiling", over_ceiling.as_str()),
            ("malformed", "$"),
        ];
        let derivation = || {
            assert!(matches!(
                verify_pbkdf2_sha512(&pw, DUMMY_PBKDF2_PHC),
                Ok(false)
            ));
        };
        let plain_refusal = || {
            assert!(verify_pbkdf2_sha512(&pw, POLICY_BELOW_FLOOR_PHC).is_err());
        };
        let equalized: Vec<_> = bad
            .iter()
            .map(|&(what, phc)| {
                let pw = &pw;
                move || {
                    assert!(verify_pbkdf2_sha512_equalized(pw, phc).is_err(), "{what}");
                }
            })
            .collect();
        let mut cases: Vec<&dyn Fn()> = vec![&derivation, &plain_refusal];
        cases.extend(equalized.iter().map(|f| f as &dyn Fn()));
        let took = interleaved_min(&cases);
        let (one, plain) = (took[0], took[1]);
        assert!(
            plain * 10 < one,
            "control: a policy refusal alone must be much cheaper than a derivation \
             ({plain:?} vs {one:?})"
        );
        for ((what, _), t) in bad.iter().zip(&took[2..]) {
            assert_one_derivation(what, *t, one);
        }
        // A correct verifier is unaffected by the equalization wrapper.
        assert!(matches!(
            verify_pbkdf2_sha512_equalized(&pw, KAT_ASCII_PHC),
            Ok(true)
        ));
    }

    // More producer output (tests/vectors/pbkdf2_sha512_phc_vectors.py):
    // the empty password at i=210000, l=64, and a verifier with no
    // parameter field (the reader's defaults, i=600000 and l=32).
    const KAT_EMPTY_PASSWORD: &[u8] = &[];
    const KAT_EMPTY_PHC: &str = "$pbkdf2-sha512$i=210000,l=64$AAECAwQFBgcICQoLDA0ODw$RhUCdwrKe8bd0NzBrbIO57ah/gRqb8dy7xk4jTAXnfcazdojgovDDb+XU0rMz+HD07quUdHUmf2KH+DYzQe7tg";
    const DEFAULTS_PHC: &str =
        "$pbkdf2-sha512$AAECAwQFBgcICQoLDA0ODw$XsxyYtvyTPx2MH4BcOG1Cx+u00wp4/VPxgAr0tci16E";

    /// How `verify_pbkdf2_sha512` classifies a verifier for a password.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PhcClass {
        /// `Ok(true)`.
        Match,
        /// `Ok(false)`.
        NoMatch,
        /// `Err`: refused or unusable, before any derivation.
        Refused,
        /// Not derived (the derivation would be slow): parse and
        /// `check_pbkdf2_phc` admit the verifier.
        Admitted,
    }

    /// The edge-case table of plan §4, pinned against pbkdf2 0.12.2 +
    /// password-hash 0.5.0 semantics. Every row uses the correct password
    /// for the key (the ASCII KAT key, cut where a row needs a shorter
    /// one), so only the format and the policy decide. Rows marked
    /// "stricter" differ from pbkdf2 0.12.2 on purpose.
    #[test]
    fn qa_pbkdf2_phc_edge_semantics() {
        use PhcClass::{Admitted, Match, NoMatch, Refused};

        const SALT: &str = "AAECAwQFBgcICQoLDA0ODw";
        const KEY64: &str = "7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLq53BgwdtReoqB0TW+8N9QBrBJ02onscZkYpYbwsxDAtw";
        const KEY33: &str = "7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLq5";
        const KEY32: &str = "7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLo";
        const KEY10: &str = "7W0WsPzhoqS3RA";
        const KEY9: &str = "7W0WsPzhoqS3";
        const KEY65: &str = "7W0WsPzhoqS3ROIv462vdHARHaFX07XRN97XAeXMGLq53BgwdtReoqB0TW+8N9QBrBJ02onscZkYpYbwsxDAtwA";
        let phc = |head: &str, salt: &str, key: &str| format!("{head}${salt}${key}");
        let p = |head: &str| phc(head, SALT, KEY64);

        let rows: Vec<(&str, String, PhcClass)> = vec![
            // 1, 2, 18: no params field: i=600000, l=32, 32-octet key.
            ("1/2/18 defaults", DEFAULTS_PHC.to_string(), Match),
            ("1 i absent", p("$pbkdf2-sha512$l=64"), Admitted),
            // 2: l absent, 32-octet key.
            (
                "2 l absent, key 32",
                phc("$pbkdf2-sha512$i=210000", SALT, KEY32),
                Match,
            ),
            // 3: l absent, key other than 32 octets. stricter than pbkdf2
            // 0.12.2: was Ok(false) (it derived 32 octets, which never
            // equal a longer stored key).
            ("3 l absent, key 64", p("$pbkdf2-sha512$i=210000"), Refused),
            (
                "3 l absent, key 33",
                phc("$pbkdf2-sha512$i=210000", SALT, KEY33),
                Refused,
            ),
            // 18 (via 3): no params field and a 64-octet key; was admitted
            // (and then could never match).
            ("18 no params, key 64", p("$pbkdf2-sha512"), Refused),
            // 4: l present and not the stored length.
            ("4 l short", p("$pbkdf2-sha512$i=210000,l=63"), Refused),
            ("4 l long", p("$pbkdf2-sha512$i=210000,l=65"), Refused),
            // 5: l = key length, below 32.
            ("5 l=31", POLICY_SHORT_KEY_PHC.to_string(), Refused),
            (
                "5 l=10",
                phc("$pbkdf2-sha512$i=210000,l=10", SALT, KEY10),
                Refused,
            ),
            // 6: stored key below 10 or above 64 octets.
            (
                "6 key 9",
                phc("$pbkdf2-sha512$i=210000,l=9", SALT, KEY9),
                Refused,
            ),
            (
                "6 key 65",
                phc("$pbkdf2-sha512$i=210000,l=65", SALT, KEY65),
                Refused,
            ),
            // 7: malformed l.
            ("7 l=0", p("$pbkdf2-sha512$i=210000,l=0"), Refused),
            ("7 l=064", p("$pbkdf2-sha512$i=210000,l=064"), Refused),
            (
                "7 l=2^32",
                p("$pbkdf2-sha512$i=210000,l=4294967296"),
                Refused,
            ),
            // 8: a version field.
            ("8 v=1", p("$pbkdf2-sha512$v=1$i=210000,l=64"), Refused),
            ("8 v=x", p("$pbkdf2-sha512$v=x$i=210000,l=64"), Refused),
            // 9: unknown parameters.
            ("9 x=1", p("$pbkdf2-sha512$i=210000,l=64,x=1"), Refused),
            (
                "9 v in params",
                p("$pbkdf2-sha512$v=1,i=210000,l=64"),
                Refused,
            ),
            ("9 I=", p("$pbkdf2-sha512$I=210000,l=64"), Refused),
            // 10: a repeated parameter, last value valid; stricter than
            // pbkdf2 0.12.2: was evaluated at the last value.
            (
                "10 i repeated",
                p("$pbkdf2-sha512$i=1,i=210000,l=64"),
                Refused,
            ),
            (
                "10 l repeated",
                p("$pbkdf2-sha512$i=210000,l=64,l=64"),
                Refused,
            ),
            // 10: repeated, last value invalid: refused either way.
            (
                "10 i repeated, last low",
                p("$pbkdf2-sha512$i=210000,i=1,l=64"),
                Refused,
            ),
            // 11: other ids.
            (
                "11 uppercase id",
                p("$PBKDF2-SHA512$i=210000,l=64"),
                Refused,
            ),
            ("11 pbkdf2", p("$pbkdf2$i=210000,l=64"), Refused),
            ("11 pbkdf2-sha1", p("$pbkdf2-sha1$i=210000,l=64"), Refused),
            ("11 pbkdf2-sha256", POLICY_SHA256_PHC.to_string(), Refused),
            ("11 argon2id", p("$argon2id$v=19$m=65536,t=3,p=4"), Refused),
            // 12: iteration count outside the window or malformed.
            ("12 i=0", p("$pbkdf2-sha512$i=0,l=64"), Refused),
            ("12 i=209999", POLICY_BELOW_FLOOR_PHC.to_string(), Refused),
            (
                "12 i=10000001",
                p("$pbkdf2-sha512$i=10000001,l=64"),
                Refused,
            ),
            ("12 i=0210000", p("$pbkdf2-sha512$i=0210000,l=64"), Refused),
            ("12 i=2^32", p("$pbkdf2-sha512$i=4294967296,l=64"), Refused),
            ("12 i=21000a", p("$pbkdf2-sha512$i=21000a,l=64"), Refused),
            (
                "12 i=10000000",
                p("$pbkdf2-sha512$i=10000000,l=64"),
                Admitted,
            ),
            // 13: salt text that does not decode.
            (
                "13 salt '.'",
                phc(
                    "$pbkdf2-sha512$i=210000,l=64",
                    "AAECAwQFBgcICQoLDA0O.w",
                    KEY64,
                ),
                Refused,
            ),
            (
                "13 salt '-'",
                phc(
                    "$pbkdf2-sha512$i=210000,l=64",
                    "AAECAwQFBgcICQoLDA0O-w",
                    KEY64,
                ),
                Refused,
            ),
            (
                "13 salt len 1 mod 4",
                phc(
                    "$pbkdf2-sha512$i=210000,l=64",
                    "AAECAwQFBgcICQoLDA0ODwAAA",
                    KEY64,
                ),
                Refused,
            ),
            (
                "13 salt non-canonical",
                phc(
                    "$pbkdf2-sha512$i=210000,l=64",
                    "AAECAwQFBgcICQoLDA0ODx",
                    KEY64,
                ),
                Refused,
            ),
            // 14: salt text too short or too long, or empty.
            (
                "14 salt 3 chars",
                phc("$pbkdf2-sha512$i=210000,l=64", "AAE", KEY64),
                Refused,
            ),
            (
                "14 salt 65 chars",
                phc("$pbkdf2-sha512$i=210000,l=64", &"A".repeat(65), KEY64),
                Refused,
            ),
            (
                "14 salt empty",
                phc("$pbkdf2-sha512$i=210000,l=64", "", KEY64),
                Refused,
            ),
            // 15: salt below 16 octets.
            ("15 salt 15", POLICY_SHORT_SALT_PHC.to_string(), Refused),
            // 16: key B64 errors.
            (
                "16 key padded",
                phc("$pbkdf2-sha512$i=210000,l=32", SALT, &[KEY32, "="].concat()),
                Refused,
            ),
            (
                "16 key bad char",
                phc(
                    "$pbkdf2-sha512$i=210000,l=32",
                    SALT,
                    &[&KEY32[..42], "*"].concat(),
                ),
                Refused,
            ),
            (
                "16 key non-canonical",
                phc(
                    "$pbkdf2-sha512$i=210000,l=32",
                    SALT,
                    &[&KEY32[..42], "p"].concat(),
                ),
                Refused,
            ),
            // 17: salt or key absent.
            (
                "17 salt and key absent",
                "$pbkdf2-sha512$i=210000,l=64".to_string(),
                Refused,
            ),
            (
                "17 key absent",
                ["$pbkdf2-sha512$i=210000,l=64$", SALT].concat(),
                Refused,
            ),
            // 19: trailing field, leading text, empty.
            ("19 trailing field", [KAT_ASCII_PHC, "$x"].concat(), Refused),
            ("19 leading text", ["x", KAT_ASCII_PHC].concat(), Refused),
            ("19 empty", String::new(), Refused),
            // Control: the KAT itself.
            ("control KAT", KAT_ASCII_PHC.to_string(), Match),
        ];

        let password = kat_password(KAT_ASCII_PASSWORD);
        for (label, verifier, expected) in &rows {
            let class = if *expected == Admitted {
                let admitted = argon2::password_hash::PasswordHash::new(verifier)
                    .map(|parsed| check_pbkdf2_phc(&parsed).is_ok())
                    .unwrap_or(false);
                if admitted { Admitted } else { Refused }
            } else {
                match verify_pbkdf2_sha512(&password, verifier) {
                    Ok(true) => Match,
                    Ok(false) => NoMatch,
                    Err(_) => Refused,
                }
            };
            assert_eq!(class, *expected, "row {label}");
        }

        // 20: the empty password verifies against its own verifier only.
        assert!(matches!(
            verify_pbkdf2_sha512(&kat_password(KAT_EMPTY_PASSWORD), KAT_EMPTY_PHC),
            Ok(true)
        ));
        assert!(matches!(
            verify_pbkdf2_sha512(&password, KAT_EMPTY_PHC),
            Ok(false)
        ));
        assert!(matches!(
            verify_pbkdf2_sha512(&kat_password(KAT_EMPTY_PASSWORD), KAT_ASCII_PHC),
            Ok(false)
        ));
    }

    /// Published PBKDF2-HMAC-SHA-512 vectors: the RFC 6070 inputs with PRF
    /// HMAC-SHA-512, as in CPython `Lib/test/test_hashlib.py`
    /// (`pbkdf2_test_vectors` x `pbkdf2_results["sha512"]`). They run through
    /// `pbkdf2_sha512_matches`, the aws-lc call site production uses; the
    /// inputs (4-octet salt, c = 1) are below policy, so
    /// `verify_pbkdf2_sha512` would rightly refuse them. Distinct salt and
    /// password pin the argument order.
    #[test]
    fn pbkdf2_sha512_published_vectors() {
        // (P hex, S hex, c, DK hex)
        const VECTORS: &[(&str, &str, u32, &str)] = &[
            (
                "70617373776f7264",
                "73616c74",
                1,
                "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
                 c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce",
            ),
            (
                "70617373776f7264",
                "73616c74",
                4096,
                "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5\
                 143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5",
            ),
            (
                "70617373776f726450415353574f524470617373776f7264",
                "73616c7453414c5473616c7453414c5473616c7453414c5473616c7453414c5473616c74",
                4096,
                "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71\
                 115b59f9e60cd9532fa33e0f75aefe30225c583a186cd82bd4daea9724a3d3b8",
            ),
            (
                "7061737300776f7264",
                "7361006c74",
                4096,
                "9d9e9c4cd21fe4be24d5b8244c759665",
            ),
            (
                "70617373776f7264",
                "73616c7473616c7473616c7473616c74",
                4096,
                "7dc69993c22ab444a13574b9d71b2cafc54e68914d9ddfd00ed5c23545b854d5\
                 e0e68b7f5614eef5df9087573bab8360b20267791ed7a77669005fd94b5731e2",
            ),
        ];
        let octets = |h: &str| hex::decode(h).unwrap();
        for (row, (p_hex, s_hex, c, dk_hex)) in VECTORS.iter().enumerate() {
            let p = octets(p_hex);
            let s = octets(s_hex);
            let dk = octets(dk_hex);
            let c = NonZeroU32::new(*c).unwrap();
            assert!(pbkdf2_sha512_matches(c, &s, &p, &dk), "row {row}");
            let mut flipped = dk.clone();
            *flipped.last_mut().unwrap() ^= 0x01;
            assert!(
                !pbkdf2_sha512_matches(c, &s, &p, &flipped),
                "row {row}: DK flipped"
            );
            assert!(
                !pbkdf2_sha512_matches(c, &p, &s, &dk),
                "row {row}: P and S swapped"
            );
            if let Some(fewer) = NonZeroU32::new(c.get() - 1) {
                assert!(
                    !pbkdf2_sha512_matches(fewer, &s, &p, &dk),
                    "row {row}: c - 1"
                );
            }
        }
        // Row 0 byte for byte, so a failure shows the derived octets.
        let (p_hex, s_hex, c, dk_hex) = VECTORS[0];
        let mut out = [0u8; 64];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA512,
            NonZeroU32::new(c).unwrap(),
            &octets(s_hex),
            &octets(p_hex),
            &mut out,
        );
        assert_eq!(hex::encode(out), dk_hex, "row 0 DK");
    }

    // QA vector, two independent producers (Python 3.15 hashlib and
    // OpenSSL 4.1.1 `openssl kdf ... PBKDF2`, both outside this codebase):
    // the ASCII KAT password, i=210000, l=64, and the largest salt the PHC
    // grammar admits, 64 B64 characters = 48 octets 0x40..=0x6f. It pins
    // the decoded salt at its upper bound.
    const QA_MAX_SALT_PHC: &str = "$pbkdf2-sha512$i=210000,l=64$QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5v$dnzIc3X1nybjTpbNm0NrG4MBJPvG8V+zZrFYbReHvYBF0h360ZtgsBJNhNQ/3I8ziMiWBPnXRqOnV1aMwgleuA";

    /// QA boundary: a 48-octet salt (the PHC maximum) is decoded in full
    /// and fed to aws-lc; one salt octet changed does not verify.
    #[test]
    fn qa_max_salt_vector_verifies_on_aws_lc() {
        use argon2::password_hash::PasswordHash;

        let password = kat_password(KAT_ASCII_PASSWORD);
        let parsed = PasswordHash::new(QA_MAX_SALT_PHC).unwrap();
        let verifier = check_pbkdf2_phc(&parsed).unwrap();
        assert_eq!(verifier.salt().len(), 48, "salt decoded in full");
        assert_eq!(verifier.salt().first(), Some(&0x40));
        assert_eq!(verifier.salt().last(), Some(&0x6f));
        assert!(matches!(
            verify_pbkdf2_sha512(&password, QA_MAX_SALT_PHC),
            Ok(true)
        ));
        // Last salt character 'v' -> 'w' changes the final decoded octet.
        let other_salt = QA_MAX_SALT_PHC.replace("bW5v$", "bW5w$");
        assert!(matches!(
            verify_pbkdf2_sha512(&password, &other_salt),
            Ok(false)
        ));
        let mut wrong = KAT_ASCII_PASSWORD.to_vec();
        wrong[17] ^= 0x01;
        assert!(matches!(
            verify_pbkdf2_sha512(&kat_password(&wrong), QA_MAX_SALT_PHC),
            Ok(false)
        ));
    }

    /// SEC-005: a salt the PHC grammar admits but PHC "B64" cannot decode
    /// (a `.`, or non-zero trailing bits: `x` in place of the canonical `w`)
    /// is refused as no salt, never derived against. The control shows the
    /// same verifier with the canonical salt verifies.
    #[test]
    fn qa_undecodable_salt_is_refused() {
        let password = kat_password(KAT_ASCII_PASSWORD);
        assert!(matches!(
            verify_pbkdf2_sha512(&password, KAT_ASCII_PHC),
            Ok(true)
        ));
        for (label, bad_salt) in [
            ("non-canonical trailing bits", "AAECAwQFBgcICQoLDA0ODx"),
            ("character outside B64", "AAECAwQFBgcICQoLDA0OD."),
        ] {
            let phc = KAT_ASCII_PHC.replace("AAECAwQFBgcICQoLDA0ODw", bad_salt);
            let refused = matches!(
                verify_pbkdf2_sha512(&password, &phc),
                Err(PostgresError::PasswordVerification(ref msg)) if msg.contains("salt shorter")
            );
            assert!(refused, "{label}: expected the salt refusal");
        }
    }

    /// QA fail-secure: the aws-lc `Unspecified` path is a Reject. An empty
    /// stored key makes `aws_lc_rs::pbkdf2::verify` return `Unspecified`
    /// before deriving; `pbkdf2_sha512_matches` must map that to `false`
    /// for every password (an empty derivation must never "equal" an empty
    /// key). A PHC with no key never reaches aws-lc and is an `Err`.
    #[test]
    fn qa_aws_lc_unspecified_is_reject() {
        let c = NonZeroU32::new(PBKDF2_MIN_ITERATIONS).unwrap();
        // Random at runtime: the salt's value is irrelevant here (the key
        // is empty), and a literal salt trips CodeQL
        // rust/hard-coded-cryptographic-value.
        let salt: [u8; 16] = rand::RngExt::random(&mut rand::rng());
        let ascii = kat_password(KAT_ASCII_PASSWORD);
        let empty = kat_password(KAT_EMPTY_PASSWORD);
        for password in [ascii.as_bytes(), empty.as_bytes()] {
            assert!(!pbkdf2_sha512_matches(c, &salt, password, &[]));
            assert!(!pbkdf2_sha512_matches(c, &salt[..0], password, &[]));
        }
        for phc in [
            "$pbkdf2-sha512$i=210000,l=64$AAECAwQFBgcICQoLDA0ODw",
            "$pbkdf2-sha512$i=210000$AAECAwQFBgcICQoLDA0ODw",
            "$pbkdf2-sha512$i=210000,l=64$AAECAwQFBgcICQoLDA0ODw$",
        ] {
            for password in [&ascii, &empty] {
                assert!(
                    verify_pbkdf2_sha512_equalized(password, phc).is_err(),
                    "keyless verifier {phc} must be refused"
                );
            }
        }
    }

    /// QA, the two stricter rows (plan §4 rows 3/18 and 10). Each verifier
    /// is *correct* for the password under some reading, yet is refused
    /// (Err, never Ok(true)) before derivation, still costs one decoy
    /// derivation through the equalized wrapper, and the error carries
    /// neither the stored key nor the password.
    #[test]
    fn qa_stricter_rows_refuse_and_stay_equalized() {
        let pw = kat_password(KAT_ASCII_PASSWORD);
        let key_b64 = KAT_ASCII_PHC.rsplit('$').next().unwrap();
        // Row 3 is load-bearing: reading a missing `l` as "the stored key
        // length" would derive 64 octets, which DO equal this key (looser
        // than pbkdf2 0.12.2, which derived 32 and never matched).
        let parsed = argon2::password_hash::PasswordHash::new(KAT_ASCII_PHC).unwrap();
        let v = check_pbkdf2_phc(&parsed).unwrap();
        assert!(pbkdf2_sha512_matches(
            v.iterations,
            v.salt(),
            pw.as_bytes(),
            v.key
        ));
        // pbkdf2 0.12.2 derived 32 octets: a prefix of this key (PBKDF2
        // output is truncated, not re-derived), so it failed only on the
        // length difference. The prefix itself verifies as an l=32 key.
        assert!(pbkdf2_sha512_matches(
            v.iterations,
            v.salt(),
            pw.as_bytes(),
            v.key.get(..32).unwrap()
        ));

        let rows = [
            KAT_ASCII_PHC.replace(",l=64", ""),
            KAT_ASCII_PHC.replace("$i=210000,l=64", ""),
            KAT_ASCII_PHC.replace("i=210000", "i=1,i=210000"),
            KAT_ASCII_PHC.replace("l=64", "l=64,l=64"),
            KAT_ASCII_PHC.replace("i=210000,l=64", "l=64,i=210000,i=210000"),
        ];
        for (row, phc) in rows.iter().enumerate() {
            let e = match verify_pbkdf2_sha512(&pw, phc) {
                Err(e) => e,
                Ok(_) => panic!("stricter row {row} was evaluated"),
            };
            for shown in [e.to_string(), format!("{e:?}")] {
                assert!(!shown.contains(key_b64), "row {row}: key in error");
                assert!(!shown.contains(&pw), "row {row}: password in error");
            }
        }
        let derivation = || {
            assert!(matches!(
                verify_pbkdf2_sha512(&pw, DUMMY_PBKDF2_PHC),
                Ok(false)
            ));
        };
        let equalized: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(row, phc)| {
                let pw = &pw;
                move || {
                    assert!(
                        verify_pbkdf2_sha512_equalized(pw, phc).is_err(),
                        "row {row}"
                    );
                }
            })
            .collect();
        let mut cases: Vec<&dyn Fn()> = vec![&derivation];
        cases.extend(equalized.iter().map(|f| f as &dyn Fn()));
        let took = interleaved_min(&cases);
        for (row, t) in took[1..].iter().enumerate() {
            assert_one_derivation(&format!("row {row}"), *t, took[0]);
        }
    }

    /// QA, CWE-208 on the aws-lc path: the unknown-user decoy
    /// (`run_pbkdf2(DUMMY_PBKDF2_PHC)`, i.e. the equalized wrapper on the
    /// decoy itself) and a refused verifier each cost one derivation, the
    /// same as a wrong password on a real verifier: not less (the
    /// account-existence oracle) and not two (a refused verifier costs only
    /// the decoy, never its own derivation plus the decoy).
    /// Interleaved minima and bounds, see `interleaved_min` and
    /// `assert_one_derivation`.
    #[test]
    fn qa_unknown_user_and_refused_cost_one_aws_lc_derivation() {
        let pw = kat_password(KAT_ASCII_PASSWORD);
        let mut wrong = KAT_ASCII_PASSWORD.to_vec();
        wrong[0] ^= 0x01;
        let wrong = kat_password(&wrong);
        let wrong_password = || {
            assert!(matches!(
                verify_pbkdf2_sha512_equalized(&wrong, KAT_ASCII_PHC),
                Ok(false)
            ));
        };
        let unknown_user = || {
            assert!(matches!(
                verify_pbkdf2_sha512_equalized(&pw, DUMMY_PBKDF2_PHC),
                Ok(false)
            ));
        };
        let refused = || {
            assert!(verify_pbkdf2_sha512_equalized(&pw, POLICY_SHORT_KEY_PHC).is_err());
        };
        let took = interleaved_min(&[&wrong_password, &unknown_user, &refused]);
        assert_one_derivation("unknown user", took[1], took[0]);
        assert_one_derivation("refused", took[2], took[0]);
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

    /// CWE-117: the User-Name, and error text, stay inside one quoted field
    /// on the cache, lookup and failure lines. The database is a closed port.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_fields_with_peer_text_are_quoted() {
        use crate::log_escape::test_support::{
            assert_field_escaped_on, assert_hostile_field_contained, capture_logs, hostile_value,
        };
        let handler = PostgresAuthHandler {
            transport: pg_transport::unconnected_pool(),
            config: valid_config(),
            password_cache: Arc::new(DashMap::new()),
            pbkdf2_permits: Arc::new(Semaphore::new(1)),
        };
        let user = hostile_value("u");
        let password = sentinel_password();
        let (accepted, log) = capture_logs(|| {
            handler.cache_verification(&user, &password, sentinel_password());
            assert!(handler.check_cache(&user, &password).is_some());
            handler.authenticate(&user, &password)
        });
        assert!(!accepted, "no database, no Accept");
        assert!(!log.contains(&password), "the password is never logged");
        for message in [
            "Cached password verification",
            "Password cache hit",
            "Querying database for user credentials",
            "Failed to get user credentials",
        ] {
            assert_field_escaped_on(&log, message, "username");
            assert_hostile_field_contained(&log, message, "username");
        }
        assert!(log.contains("error=\"Database "), "error text is quoted");
    }
}
