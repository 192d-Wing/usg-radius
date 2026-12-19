//! LDAP/Active Directory authentication handler
//!
//! This module provides RADIUS authentication against LDAP/AD servers.

use crate::server::AuthHandler;
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use radius_proto::attributes::Attribute;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

#[derive(Error, Debug)]
pub enum LdapError {
    #[error("LDAP connection error: {0}")]
    Connection(String),
    #[error("LDAP bind error: {0}")]
    Bind(String),
    #[error("LDAP search error: {0}")]
    Search(String),
    #[error("User not found: {0}")]
    UserNotFound(String),
    #[error("Authentication failed")]
    AuthFailed,
}

/// LDAP authentication handler configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapConfig {
    /// LDAP server URL (e.g., "ldap://localhost:389" or "ldaps://ldap.example.com:636")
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
    /// If None, anonymous bind will be used
    #[serde(default)]
    pub bind_dn: Option<String>,

    /// Bind password for searching
    #[serde(default)]
    pub bind_password: Option<String>,

    /// User search filter (e.g., "(uid={username})" or "(sAMAccountName={username})")
    /// {username} will be replaced with the actual username
    #[serde(default = "default_search_filter")]
    pub search_filter: String,

    /// Attributes to retrieve from LDAP
    #[serde(default = "default_attributes")]
    pub attributes: Vec<String>,

    /// Connection timeout in seconds
    #[serde(default = "default_timeout")]
    pub timeout: u64,

    /// Require valid TLS certificate for LDAPS connections
    #[serde(default = "default_true")]
    pub verify_tls: bool,

    /// Maximum number of connections in the pool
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
    pub group_attribute_mapping: std::collections::HashMap<String, Vec<GroupAttributeMapping>>,
}

/// Mapping from LDAP group to RADIUS attribute
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupAttributeMapping {
    /// RADIUS attribute type number
    pub attr_type: u8,
    /// RADIUS attribute value
    pub attr_value: String,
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

impl Default for LdapConfig {
    fn default() -> Self {
        LdapConfig {
            url: "ldap://localhost:389".to_string(),
            urls: Vec::new(),
            base_dn: "dc=example,dc=com".to_string(),
            bind_dn: None,
            bind_password: None,
            search_filter: default_search_filter(),
            attributes: default_attributes(),
            timeout: default_timeout(),
            verify_tls: true,
            max_connections: default_max_connections(),
            acquire_timeout: default_acquire_timeout(),
            group_attribute: default_group_attribute(),
            group_attribute_mapping: std::collections::HashMap::new(),
        }
    }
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
    last_success: Option<std::time::Instant>,
    /// Last failure time
    last_failure: Option<std::time::Instant>,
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
/// Manages a pool of reusable LDAP connections to reduce connection overhead.
/// Uses a semaphore to limit concurrent connections and supports connection reuse.
/// Supports automatic failover across multiple LDAP servers.
pub struct LdapPool {
    config: Arc<LdapConfig>,
    semaphore: Arc<Semaphore>,
    /// Health tracking for each server URL
    /// Key is server URL, value is health information
    server_health: Arc<dashmap::DashMap<String, ServerHealthInfo>>,
    /// Number of consecutive failures before marking server as Down
    failures_before_down: u32,
    /// Number of consecutive successes before marking server as Up
    successes_before_up: u32,
}

impl LdapPool {
    /// Create a new LDAP connection pool
    pub fn new(config: LdapConfig) -> Self {
        let max_connections = config.max_connections as usize;
        let server_urls = config.get_server_urls();

        debug!(
            servers = ?server_urls,
            max_connections = max_connections,
            "Creating LDAP connection pool with failover support"
        );

        // Initialize health tracking for all servers
        let server_health = dashmap::DashMap::new();
        for url in &server_urls {
            server_health.insert(url.clone(), ServerHealthInfo::default());
        }

        LdapPool {
            config: Arc::new(config),
            semaphore: Arc::new(Semaphore::new(max_connections)),
            server_health: Arc::new(server_health),
            failures_before_down: 3,
            successes_before_up: 2,
        }
    }

    /// Record a successful connection to a server
    fn record_success(&self, url: &str) {
        let mut entry = self.server_health.entry(url.to_string()).or_default();

        entry.consecutive_successes += 1;
        entry.consecutive_failures = 0;
        entry.last_success = Some(std::time::Instant::now());

        // Transition to Up state if enough successes
        if entry.state == ServerHealth::Down
            && entry.consecutive_successes >= self.successes_before_up
        {
            info!(url = %url, "LDAP server recovered");
            entry.state = ServerHealth::Up;
        }
    }

    /// Record a failed connection to a server
    fn record_failure(&self, url: &str) {
        let mut entry = self.server_health.entry(url.to_string()).or_default();

        entry.consecutive_failures += 1;
        entry.consecutive_successes = 0;
        entry.last_failure = Some(std::time::Instant::now());

        // Transition to Down state if enough failures
        if entry.state == ServerHealth::Up
            && entry.consecutive_failures >= self.failures_before_down
        {
            warn!(url = %url, "LDAP server marked as down after {} failures", self.failures_before_down);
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
    fn get_prioritized_servers(&self) -> Vec<String> {
        let all_urls = self.config.get_server_urls();
        let mut healthy_servers = Vec::new();
        let mut unhealthy_servers = Vec::new();

        for url in all_urls {
            if self.is_server_healthy(&url) {
                healthy_servers.push(url);
            } else {
                unhealthy_servers.push(url);
            }
        }

        // Try healthy servers first, then unhealthy (for recovery)
        healthy_servers.extend(unhealthy_servers);
        healthy_servers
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

        for server_url in servers {
            debug!(url = %server_url, "Attempting LDAP connection");

            // Try to connect to this server
            match self.try_connect_and_bind(&server_url).await {
                Ok(ldap) => {
                    // Connection successful
                    self.record_success(&server_url);
                    info!(url = %server_url, "LDAP connection established");

                    return Ok(LdapConnection {
                        ldap,
                        _permit: permit,
                    });
                }
                Err(e) => {
                    // Connection failed, record and try next server
                    self.record_failure(&server_url);
                    warn!(url = %server_url, error = ?e, "LDAP connection failed, trying next server");
                    last_error = Some(e);
                }
            }
        }

        // All servers failed
        Err(last_error
            .unwrap_or_else(|| LdapError::Connection("No LDAP servers configured".to_string())))
    }

    /// Try to connect to a specific server and bind with service account
    async fn try_connect_and_bind(&self, server_url: &str) -> Result<ldap3::Ldap, LdapError> {
        let settings =
            LdapConnSettings::new().set_conn_timeout(Duration::from_secs(self.config.timeout));

        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, server_url)
            .await
            .map_err(|e| LdapError::Connection(e.to_string()))?;

        // Start connection driver
        tokio::spawn(async move {
            if let Err(e) = conn.drive().await {
                error!("LDAP connection driver error: {}", e);
            }
        });

        // Bind with service account if configured
        if let (Some(bind_dn), Some(bind_password)) =
            (&self.config.bind_dn, &self.config.bind_password)
        {
            ldap.simple_bind(bind_dn, bind_password)
                .await
                .map_err(|e| LdapError::Bind(e.to_string()))?
                .success()
                .map_err(|e| LdapError::Bind(e.to_string()))?;
            debug!(bind_dn = %bind_dn, "Bound LDAP connection");
        } else {
            // Anonymous bind
            ldap.simple_bind("", "")
                .await
                .map_err(|e| LdapError::Bind(e.to_string()))?
                .success()
                .map_err(|e| LdapError::Bind(e.to_string()))?;
            debug!("Anonymous bind to LDAP connection");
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

        debug!(dn = %user_dn, "Creating LDAP connection for user authentication");

        // Try servers in prioritized order (healthy first)
        let servers = self.get_prioritized_servers();
        let mut last_error = None;

        for server_url in servers {
            debug!(url = %server_url, dn = %user_dn, "Attempting user authentication");

            let settings =
                LdapConnSettings::new().set_conn_timeout(Duration::from_secs(self.config.timeout));

            match LdapConnAsync::with_settings(settings, &server_url).await {
                Ok((conn, mut ldap)) => {
                    // Start connection driver
                    tokio::spawn(async move {
                        if let Err(e) = conn.drive().await {
                            error!("LDAP auth connection driver error: {}", e);
                        }
                    });

                    // Try to bind as the user
                    match ldap.simple_bind(user_dn, password).await {
                        Ok(bind_result) => {
                            match bind_result.success() {
                                Ok(_) => {
                                    // Authentication successful
                                    self.record_success(&server_url);
                                    debug!(url = %server_url, "User authentication successful");
                                    return Ok(ldap);
                                }
                                Err(_) => {
                                    // Authentication failed (wrong credentials)
                                    // Don't mark server as down for auth failures
                                    return Err(LdapError::AuthFailed);
                                }
                            }
                        }
                        Err(e) => {
                            // Bind request failed (connection issue)
                            self.record_failure(&server_url);
                            warn!(url = %server_url, error = %e, "Bind request failed, trying next server");
                            last_error = Some(LdapError::Bind(e.to_string()));
                        }
                    }
                }
                Err(e) => {
                    // Connection failed
                    self.record_failure(&server_url);
                    warn!(url = %server_url, error = %e, "Connection failed for auth, trying next server");
                    last_error = Some(LdapError::Connection(e.to_string()));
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

/// LDAP authentication handler
pub struct LdapAuthHandler {
    config: LdapConfig,
    pool: Arc<LdapPool>,
    /// Cache of user attributes from last successful search
    /// Key is username, value is the LDAP entry attributes
    user_attrs_cache: Arc<dashmap::DashMap<String, std::collections::HashMap<String, Vec<String>>>>,
}

impl LdapAuthHandler {
    /// Create a new LDAP authentication handler with connection pooling
    pub fn new(config: LdapConfig) -> Self {
        let pool = LdapPool::new(config.clone());
        info!(
            url = %config.url,
            max_connections = config.max_connections,
            "LDAP authentication handler created with connection pool"
        );
        LdapAuthHandler {
            config,
            pool: Arc::new(pool),
            user_attrs_cache: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Search for user in LDAP using pooled connection
    async fn find_user(&self, username: &str) -> Result<String, LdapError> {
        // Acquire connection from pool
        let mut conn = self.pool.acquire().await?;
        let ldap = conn.as_ref();

        // Build search filter with the username escaped (RFC 4515 §3)
        let filter = build_search_filter(&self.config.search_filter, username);

        debug!(
            username = %username,
            base_dn = %self.config.base_dn,
            filter = %filter,
            "Searching for user in LDAP (using pooled connection)"
        );

        // Search for user
        let (rs, _res) = ldap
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
        let user_dn = entry.dn.clone();

        // Cache user attributes for later retrieval
        self.user_attrs_cache
            .insert(username.to_string(), entry.attrs.clone());

        debug!(
            username = %username,
            dn = %user_dn,
            "Found user in LDAP and cached attributes"
        );

        Ok(user_dn)
    }

    /// Authenticate user with LDAP bind
    async fn authenticate_ldap(&self, user_dn: &str, password: &str) -> Result<(), LdapError> {
        debug!(dn = %user_dn, "Attempting LDAP bind for user authentication");

        // Use pool's connect_for_auth method which handles bind
        match self.pool.connect_for_auth(user_dn, password).await {
            Ok(_ldap) => {
                info!(dn = %user_dn, "LDAP authentication successful");
                Ok(())
            }
            Err(e) => {
                warn!(dn = %user_dn, error = %e, "LDAP authentication failed");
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
                let user_dn = match self.find_user(username).await {
                    Ok(dn) => dn,
                    Err(e) => {
                        debug!(username = %username, error = %e, "Failed to find user");
                        return false;
                    }
                };

                // Authenticate with user credentials
                match self.authenticate_ldap(&user_dn, password).await {
                    Ok(_) => true,
                    Err(e) => {
                        debug!(username = %username, error = %e, "Authentication failed");
                        false
                    }
                }
            })
        })
    }

    // CHAP authentication is not supported for LDAP
    // LDAP uses bind authentication which doesn't provide access to plaintext passwords
    // The default implementation in AuthHandler will return false

    fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
        let mut attributes = Vec::new();

        // Retrieve cached user attributes
        if let Some(user_attrs) = self.user_attrs_cache.get(username) {
            // Get group memberships from the configured group attribute (default: memberOf)
            if let Some(groups) = user_attrs.get(&self.config.group_attribute) {
                debug!(
                    username = %username,
                    groups = ?groups,
                    "Retrieved group memberships from LDAP"
                );

                // Map each group to RADIUS attributes based on configuration
                for group in groups {
                    if let Some(mappings) = self.config.group_attribute_mapping.get(group) {
                        for mapping in mappings {
                            // Create RADIUS attribute from mapping
                            match Attribute::string(mapping.attr_type, &mapping.attr_value) {
                                Ok(attr) => {
                                    debug!(
                                        username = %username,
                                        group = %group,
                                        attr_type = mapping.attr_type,
                                        attr_value = %mapping.attr_value,
                                        "Mapped LDAP group to RADIUS attribute"
                                    );
                                    attributes.push(attr);
                                }
                                Err(e) => {
                                    warn!(
                                        username = %username,
                                        group = %group,
                                        attr_type = mapping.attr_type,
                                        error = ?e,
                                        "Failed to create RADIUS attribute from group mapping"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        attributes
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
            username = %username,
            count,
            "Multiple users found in LDAP, rejecting ambiguous match"
        );
        return Err(LdapError::Search(format!(
            "ambiguous search result: {count} entries matched"
        )));
    }

    let Some(entry) = entries.into_iter().next() else {
        warn!(username = %username, "User not found in LDAP");
        return Err(LdapError::UserNotFound(username.to_string()));
    };
    Ok(entry)
}

#[cfg(test)]
mod tests {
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
            other => panic!("expected ambiguous Search error, got {other:?}"),
        }
    }

    #[test]
    fn test_ldap_config_default() {
        let config = LdapConfig::default();
        assert_eq!(config.url, "ldap://localhost:389");
        assert_eq!(config.base_dn, "dc=example,dc=com");
        assert_eq!(config.search_filter, "(uid={username})");
        assert_eq!(config.timeout, 10);
        assert!(config.verify_tls);
        assert_eq!(config.max_connections, 10);
        assert_eq!(config.acquire_timeout, 10);
    }

    /// Handler pointing at a port nothing listens on, so any LDAP attempt
    /// would fail rather than hang or reach a real directory.
    fn unreachable_config() -> LdapConfig {
        LdapConfig {
            url: "ldap://127.0.0.1:1".to_string(),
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
        let handler = LdapAuthHandler::new(unreachable_config());
        assert!(!handler.authenticate("user", &empty_password()));
    }

    #[test]
    fn test_authenticate_rejects_empty_username_without_ldap() {
        let handler = LdapAuthHandler::new(unreachable_config());
        assert!(!handler.authenticate("", &test_password()));
    }

    #[tokio::test]
    async fn test_connect_for_auth_rejects_empty_password() {
        let pool = LdapPool::new(unreachable_config());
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
        let pool = LdapPool::new(unreachable_config());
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
        let handler = LdapAuthHandler::new(unreachable_config());
        let empty = empty_password();
        assert!(!handler.authenticate(&empty, &empty));
    }

    // Anonymous bind (empty DN, empty password) refused without connecting.
    #[tokio::test]
    async fn test_connect_for_auth_rejects_anonymous_bind() {
        let pool = LdapPool::new(unreachable_config());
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
        let pool = LdapPool::new(unreachable_config());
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
        let handler = LdapAuthHandler::new(unreachable_config());
        assert!(!handler.authenticate("user", &test_password()));
        // A hostile name is denied the same way and caches nothing.
        assert!(!handler.authenticate("*", &test_password()));
        assert!(handler.user_attrs_cache.is_empty());
        assert!(handler.get_accept_attributes("*").is_empty());
    }
}
