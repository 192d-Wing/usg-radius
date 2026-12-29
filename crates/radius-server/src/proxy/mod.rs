//! RADIUS Proxy Module
//!
//! This module implements RADIUS proxy functionality as specified in RFC 2865.
//! It provides request forwarding, realm-based routing, load balancing, and failover.
//!
//! # Architecture
//!
//! The proxy consists of several key components:
//!
//! - [`ProxyHandler`] - Core request forwarding and response routing logic
//! - [`Router`] - Realm-based routing engine for determining target servers
//! - [`HomeServer`] - Upstream server configuration and state tracking
//! - [`HomeServerPool`] - Server groups with load balancing strategies
//! - [`ProxyCache`] - Request/response correlation via Proxy-State attributes
//! - [`RetryManager`] - Timeout detection, retries and failover to another
//!   server of the pool
//! - `conversations` - The home server of each conversation, by State
//!
//! # Example
//!
//! ```rust,ignore
//! use radius_server::proxy::{ProxyConfig, ProxyHandler};
//!
//! // Configure proxy with realm-based routing
//! let config = ProxyConfig {
//!     enabled: true,
//!     cache_ttl: 30,
//!     max_outstanding: 1000,
//!     pools: vec![/* ... */],
//!     realms: vec![/* ... */],
//!     // ...
//! };
//!
//! // Create proxy handler
//! let handler = ProxyHandler::new(config).await?;
//!
//! // Forward a request
//! let decision = router.route_request(&request);
//! match decision {
//!     RoutingDecision::Proxy { home_server, .. } => {
//!         handler.forward_request(request, source, home_server).await?;
//!     }
//!     RoutingDecision::Local => {
//!         // Authenticate locally
//!     }
//!     RoutingDecision::NoServer => {
//!         // Drop; a retransmission may find a server
//!     }
//!     RoutingDecision::Reject => {
//!         // Send Access-Reject
//!     }
//! }
//! ```

pub mod cache;
pub(crate) mod conversations;
pub mod error;
pub mod handler;
pub mod health;
pub mod home_server;
pub mod identifiers;
pub mod pool;
#[cfg(feature = "tls")]
pub mod radsec_client;
pub mod realm;
pub mod retry;
pub mod router;
pub mod stats;

pub use cache::{ProxyCache, ProxyCacheEntry, ProxyStateKey};
pub use error::ProxyError;
pub use handler::ProxyHandler;
pub use health::{HealthCheckConfig, HealthChecker};
use health::{MAX_TIMEOUT_SECS, MIN_WATCHDOG_INTERVAL_SECS};
pub use home_server::{
    HomeServer, HomeServerConfig, HomeServerState, HomeServerStats, HomeServerTlsConfig,
    HomeServerTransport,
};
pub use pool::{HomeServerPool, HomeServerPoolConfig, LoadBalanceStrategy};
pub use realm::{Realm, RealmConfig, RealmMatchConfig, RealmMatcher};
pub use retry::{RetryConfig, RetryManager};
pub use router::{DefaultRoute, Router, RoutingDecision};
pub use stats::{PoolStatSnapshot, ProxyStats, ServerHealthStats, ServerStatSnapshot};

use serde::{Deserialize, Serialize};

/// Proxy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Enable proxy functionality
    #[serde(default)]
    pub enabled: bool,

    /// Upper limit in seconds for `proxy_timeout` and `retry.retry_interval`
    /// (0: no limit). A request that reaches it is retried or rejected, never
    /// dropped.
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl: u64,

    /// Maximum outstanding proxied requests
    #[serde(default = "default_max_outstanding")]
    pub max_outstanding: usize,

    /// Proxy timeout in seconds (before retry/failover)
    #[serde(default = "default_proxy_timeout")]
    pub proxy_timeout: u64,

    /// Home server pools
    #[serde(default)]
    pub pools: Vec<HomeServerPoolConfig>,

    /// Realm routing rules
    #[serde(default)]
    pub realms: Vec<RealmConfig>,

    /// Default realm for unmatched requests
    /// "local" or absent = authenticate locally
    /// pool name = proxy to that pool (compared exactly)
    #[serde(default)]
    pub default_realm: Option<String>,

    /// Health check configuration
    #[serde(default)]
    pub health_check: HealthCheckConfig,

    /// Retry configuration
    #[serde(default)]
    pub retry: RetryConfig,
}

fn default_cache_ttl() -> u64 {
    30 // 30 seconds
}

fn default_max_outstanding() -> usize {
    1000
}

/// With the defaults of [`RetryConfig`] the NAS gets the proxy's own
/// Access-Reject after 15 to 18 s: `max_retries` + 1 waits, each of them
/// `proxy_timeout` and at most one `retry_interval`. RFC 5080 §2.2.1: a request
/// SHOULD be given up after 5 to 30 s. §2.2.2: after about 30 s most clients
/// have given up too.
fn default_proxy_timeout() -> u64 {
    5
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            enabled: false,
            cache_ttl: default_cache_ttl(),
            max_outstanding: default_max_outstanding(),
            proxy_timeout: default_proxy_timeout(),
            pools: vec![],
            realms: vec![],
            default_realm: Some("local".to_string()),
            health_check: HealthCheckConfig::default(),
            retry: RetryConfig::default(),
        }
    }
}

impl ProxyConfig {
    /// Seconds without a reply after which an attempt has timed out:
    /// `proxy_timeout`, at most `cache_ttl` (0: no limit)
    pub fn attempt_timeout(&self) -> u64 {
        self.capped(self.proxy_timeout)
    }

    /// Seconds between two scans for timed-out requests:
    /// `retry.retry_interval`, at most `cache_ttl` (0: no limit), and
    /// 1 to 86400
    pub fn scan_interval(&self) -> u64 {
        self.capped(self.retry.retry_interval)
            .clamp(1, retry::MAX_SCAN_INTERVAL)
    }

    fn capped(&self, seconds: u64) -> u64 {
        match self.cache_ttl {
            0 => seconds,
            limit => seconds.min(limit),
        }
    }

    /// Upper limit in seconds for the time from the request to the proxy's own
    /// Access-Reject, without the run time of the scans.
    #[cfg(test)]
    pub(crate) fn longest_wait_for_the_reject(&self) -> u64 {
        let wait = self.attempt_timeout().saturating_add(self.scan_interval());
        wait.saturating_mul(u64::from(self.retry.max_retries) + 1)
    }

    /// Validate proxy configuration
    pub fn validate(&self) -> Result<(), ProxyError> {
        if !self.enabled {
            return Ok(());
        }

        self.validate_health_check()?;

        // Validate pools
        if self.pools.is_empty() {
            return Err(ProxyError::Configuration(
                "Proxy enabled but no pools configured".to_string(),
            ));
        }

        for pool in &self.pools {
            pool.validate()?;
        }

        // Validate each realm (name, pool, match pattern) and that it
        // references a valid pool. Pattern errors do not echo the pattern,
        // so name the entry here; the other realm errors already name it.
        for realm in &self.realms {
            realm.validate().map_err(|e| match e {
                ProxyError::InvalidRealmPattern(reason) => {
                    ProxyError::InvalidRealmPattern(format!("realm '{}': {reason}", realm.name))
                }
                other => other,
            })?;
            if !self.pools.iter().any(|p| p.name == realm.pool) {
                return Err(ProxyError::Configuration(format!(
                    "Realm '{}' references unknown pool '{}'",
                    realm.name, realm.pool
                )));
            }
        }

        check_realm_duplicates(&self.realms)?;

        // Validate default realm
        if let Some(ref default_realm) = self.default_realm
            && default_realm != "local"
            && !self.pools.iter().any(|p| &p.name == default_realm)
        {
            return Err(ProxyError::Configuration(format!(
                "Default realm '{}' is not 'local' and does not reference a valid pool",
                default_realm
            )));
        }

        // Earlier releases looked the name up among the realm entries and
        // used that entry's pool. Where the two readings differ, refuse
        // rather than send credentials to a pool the operator did not expect.
        if let Some(default_realm) = &self.default_realm
            && default_realm != "local"
            && let Some(realm) = self
                .realms
                .iter()
                .find(|r| &r.name == default_realm && &r.pool != default_realm)
        {
            return Err(ProxyError::Configuration(format!(
                "Default realm '{}' names a pool, but the realm entry of the same name uses \
                 pool '{}'; set default_realm to the pool that is meant and rename the entry",
                default_realm, realm.pool
            )));
        }

        Ok(())
    }

    /// Validate `health_check` against the home servers.
    fn validate_health_check(&self) -> Result<(), ProxyError> {
        if self.health_check.enabled {
            self.validate_health_check_values()?;
        }

        let radsec_server = self
            .pools
            .iter()
            .flat_map(|p| p.servers.iter().map(move |s| (p, s)))
            .find(|(_, s)| s.transport == HomeServerTransport::Radsec);
        let Some((pool, server)) = radsec_server else {
            return Ok(());
        };
        let name = server.name.as_deref().unwrap_or(&server.address);

        // RFC 6613 §2.6 (via RFC 6614 §2.3 item 1): a RADIUS/TCP connection
        // MUST be watched by the RFC 3539 §3.4 application-layer watchdog,
        // with Status-Server as the watchdog message. The Status-Server
        // probe *is* that watchdog for a RadSec link, so a RadSec home server
        // without probes is a configuration error, not a quiet degradation.
        if !self.health_check.enabled {
            return Err(ProxyError::Configuration(format!(
                "pool '{}' home server '{name}': RadSec home servers require \
                 health_check.enabled: the Status-Server probe is the RFC 6613 §2.6 \
                 watchdog (RFC 3539 §3.4) of the connection",
                pool.name,
            )));
        }

        // RFC 3539 §3.4.1 [1]: the watchdog interval MUST NOT be lower.
        if self.health_check.interval < MIN_WATCHDOG_INTERVAL_SECS {
            return Err(ProxyError::Configuration(format!(
                "pool '{}' home server '{name}': health_check.interval is {}, but RadSec home \
                 servers require at least {MIN_WATCHDOG_INTERVAL_SECS}: it is the watchdog \
                 interval of the connection (RFC 6613 §2.6, RFC 3539 §3.4.1)",
                pool.name, self.health_check.interval,
            )));
        }

        Ok(())
    }

    /// Refuse the values of `health_check` that would make every probe or every
    /// decision wrong, whatever the home servers do.
    fn validate_health_check_values(&self) -> Result<(), ProxyError> {
        let HealthCheckConfig {
            interval,
            timeout,
            failures_before_down,
            successes_before_up,
            ..
        } = self.health_check;
        let reason = if interval == 0 {
            "interval must be at least 1: it is the time between two probes".to_string()
        } else if timeout == 0 {
            "timeout must be at least 1: with 0 no probe can be answered in time and every home \
             server is marked down"
                .to_string()
        } else if timeout > MAX_TIMEOUT_SECS {
            format!(
                "timeout is {timeout}, but at most {MAX_TIMEOUT_SECS} is allowed: the next probes \
                 of all home servers wait until a silent one has timed out"
            )
        } else if failures_before_down == 0 {
            "failures_before_down must be at least 1: a home server cannot be marked down \
             without a failed probe"
                .to_string()
        } else if successes_before_up == 0 {
            "successes_before_up must be at least 1: a home server cannot be marked up without \
             an answered probe"
                .to_string()
        } else {
            return Ok(());
        };
        Err(ProxyError::Configuration(format!("health_check.{reason}")))
    }
}

/// Whether two realm match rules select the same realms.
///
/// `exact` and `suffix` patterns compare ASCII case-insensitively, as the
/// matcher does (RFC 7542 §3 MAY for all-ASCII realms, folding per
/// RFC 4343 §3). `regex` patterns compare
/// exactly: escape letters are case-significant (`\d` is not `\D`), so
/// folding would refuse distinct rules.
fn same_match_rule(a: &RealmMatchConfig, b: &RealmMatchConfig) -> bool {
    if a.match_type != b.match_type {
        return false;
    }
    if a.match_type == "regex" {
        a.pattern == b.pattern
    } else {
        a.pattern.eq_ignore_ascii_case(&b.pattern)
    }
}

/// Refuses realm entries the router could never reach: two entries with the
/// same match rule (the first always wins), or two names equal under ASCII
/// case folding (names key `has_realm` and the `default_realm` lookup). The
/// message names both entries and the match type, never the pattern.
fn check_realm_duplicates(realms: &[RealmConfig]) -> Result<(), ProxyError> {
    for (i, a) in realms.iter().enumerate() {
        for b in realms.iter().skip(i + 1) {
            if a.name.eq_ignore_ascii_case(&b.name) {
                return Err(ProxyError::Configuration(format!(
                    "Realm entries '{}' and '{}' have the same name (names compare \
                     ASCII case-insensitively)",
                    a.name, b.name
                )));
            }
            if same_match_rule(&a.match_config, &b.match_config) {
                return Err(ProxyError::Configuration(format!(
                    "Realm entries '{}' and '{}' have the same {} pattern (realms compare \
                     ASCII case-insensitively); the second entry is unreachable",
                    a.name, b.name, a.match_config.match_type
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_config_default() {
        let config = ProxyConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.cache_ttl, 30);
        assert_eq!(config.max_outstanding, 1000);
        assert_eq!(config.proxy_timeout, 5);
        assert_eq!(config.default_realm, Some("local".to_string()));
    }

    #[test]
    fn test_proxy_config_validation_disabled() {
        let config = ProxyConfig {
            enabled: false,
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_proxy_config_validation_no_pools() {
        let config = ProxyConfig {
            enabled: true,
            pools: vec![],
            ..Default::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn cache_ttl_caps_the_timers() {
        const MAX: u64 = u64::MAX;
        const DAY: u64 = 86_400;
        // cache_ttl, proxy_timeout, retry_interval => attempt_timeout, scan_interval
        for (cache_ttl, proxy_timeout, retry_interval, expected) in [
            (30, 5, 1, (5, 1)), // the defaults
            (30, 30, 5, (30, 5)),
            (30, 0, 0, (0, 1)),
            (30, 1, 1, (1, 1)),
            (30, 30, 30, (30, 30)),
            (30, MAX, MAX, (30, 30)),
            (1, 0, 0, (0, 1)),
            (1, 1, 1, (1, 1)),
            (1, 30, 30, (1, 1)),
            (1, MAX, MAX, (1, 1)),
            (0, 0, 0, (0, 1)),
            (0, 1, 1, (1, 1)),
            (0, 30, 30, (30, 30)),
            (0, MAX, MAX, (MAX, DAY)),
            (MAX, 0, 0, (0, 1)),
            (MAX, 1, 1, (1, 1)),
            (MAX, 30, 30, (30, 30)),
            (MAX, MAX, MAX, (MAX, DAY)),
        ] {
            let config = ProxyConfig {
                cache_ttl,
                proxy_timeout,
                retry: RetryConfig {
                    retry_interval,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert_eq!(
                (config.attempt_timeout(), config.scan_interval()),
                expected,
                "cache_ttl {cache_ttl}, proxy_timeout {proxy_timeout}, \
                 retry_interval {retry_interval}"
            );
        }
        let defaults = ProxyConfig::default();
        assert_eq!(
            (defaults.attempt_timeout(), defaults.scan_interval()),
            (defaults.proxy_timeout, defaults.retry.retry_interval),
            "the defaults are not capped"
        );
    }

    /// RFC 5080 §2.2.1: at most 30 s. `RetryManager`'s tests show that the
    /// limit computed here holds for the real scan.
    #[test]
    fn the_default_timers_reject_in_less_than_30_seconds() {
        let config = ProxyConfig::default();
        let longest = config.longest_wait_for_the_reject();
        assert!(
            longest < 30,
            "the reject can take {longest} s: proxy_timeout {}, max_retries {}, \
             retry_interval {}, cache_ttl {}",
            config.proxy_timeout,
            config.retry.max_retries,
            config.retry.retry_interval,
            config.cache_ttl
        );
    }

    /// Each missing key gets its own default, whatever the other keys are, so
    /// a file with only some of them can take 30 s and more.
    #[test]
    fn a_file_with_some_of_the_timers_gets_the_defaults_for_the_others() {
        // The file => attempt_timeout, max_retries, scan_interval, longest wait
        for (file, expected) in [
            (r#"{}"#, (5, 2, 1, 18)),
            (r#"{"cache_ttl": 5}"#, (5, 2, 1, 18)),
            (r#"{"proxy_timeout": 10}"#, (10, 2, 1, 33)),
            (r#"{"proxy_timeout": 30}"#, (30, 2, 1, 93)),
            // The default of cache_ttl is the limit.
            (r#"{"proxy_timeout": 60}"#, (30, 2, 1, 93)),
            (r#"{"retry": {}}"#, (5, 2, 1, 18)),
            (r#"{"retry": {"max_retries": 0}}"#, (5, 0, 1, 6)),
            (r#"{"retry": {"max_retries": 3}}"#, (5, 3, 1, 24)),
            (r#"{"retry": {"max_retries": 5}}"#, (5, 5, 1, 36)),
            (r#"{"retry": {"retry_interval": 5}}"#, (5, 2, 5, 30)),
            (
                r#"{"retry": {"max_retries": 3, "retry_interval": 5}}"#,
                (5, 3, 5, 40),
            ),
            (
                r#"{"proxy_timeout": 30, "retry": {"retry_interval": 5}}"#,
                (30, 2, 5, 105),
            ),
            // All three: no default applies.
            (
                r#"{"proxy_timeout": 30, "retry": {"max_retries": 3, "retry_interval": 5}}"#,
                (30, 3, 5, 140),
            ),
        ] {
            let config: ProxyConfig = serde_json::from_str(file).unwrap();
            assert_eq!(
                (
                    config.attempt_timeout(),
                    config.retry.max_retries,
                    config.scan_interval(),
                    config.longest_wait_for_the_reject()
                ),
                expected,
                "{file}"
            );
        }
    }

    /// A pool with one RadSec home server and one UDP home server.
    fn mixed_pool() -> HomeServerPoolConfig {
        HomeServerPoolConfig {
            name: "home".to_string(),
            strategy: Default::default(),
            servers: vec![
                HomeServerConfig::udp("10.0.0.1:1812", "home-secret"),
                HomeServerConfig {
                    name: Some("home-radsec".to_string()),
                    ..HomeServerConfig::radsec(
                        "10.0.0.2:2083",
                        HomeServerTlsConfig {
                            ca_path: "/etc/radius/home-ca.pem".to_string(),
                            cert_path: "/etc/radius/proxy.pem".to_string(),
                            key_path: "/etc/radius/proxy.key".to_string(),
                            server_name: "home.test".to_string(),
                            revocation: None,
                        },
                    )
                },
            ],
        }
    }

    #[test]
    fn radsec_home_server_requires_health_checks() {
        // RFC 6613 §2.6: the Status-Server probe is the mandatory watchdog of
        // a RADIUS/TCP connection, so a RadSec home server with
        // health_check.enabled = false is a configuration error, named.
        let config = ProxyConfig {
            enabled: true,
            pools: vec![mixed_pool()],
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("health_check.enabled"), "{err}");
        assert!(err.contains("home-radsec"), "{err}");
        assert!(err.contains("RFC 6613"), "{err}");

        // A UDP-only pool may still run without probes.
        let mut udp_only = mixed_pool();
        udp_only.servers.truncate(1);
        let config = ProxyConfig {
            enabled: true,
            pools: vec![udp_only],
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(config.validate().is_ok());

        // With probes on, the RadSec server is accepted (given the `tls`
        // feature; without it `HomeServerConfig::validate` refuses it).
        let config = ProxyConfig {
            enabled: true,
            pools: vec![mixed_pool()],
            ..Default::default()
        };
        assert_eq!(config.validate().is_ok(), cfg!(feature = "tls"));
    }

    #[test]
    fn zero_health_check_interval_is_refused() {
        let mut config = with_realms(Vec::new());
        assert!(config.validate().is_ok());
        config.health_check.interval = 0;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("health_check.interval must be"), "{error}");

        // The interval of a health checker that never runs does not matter.
        config.health_check.enabled = false;
        assert!(config.validate().is_ok());
    }

    /// 0 and the maximum of the other health check values. A `timeout` above
    /// `interval` is allowed.
    #[test]
    fn health_check_values_that_cannot_work_are_refused() {
        let validate = |change: fn(&mut HealthCheckConfig)| {
            let mut config = with_realms(vec![]);
            change(&mut config.health_check);
            config.validate().map_err(|e| e.to_string())
        };
        for (change, parts) in [
            (
                (|h| h.timeout = 0) as fn(&mut HealthCheckConfig),
                ["health_check.timeout must be at least 1", "marked down"],
            ),
            (
                |h| h.timeout = 61,
                [
                    "health_check.timeout is 61, but at most 60",
                    "all home servers",
                ],
            ),
            (
                |h| h.timeout = u64::MAX,
                ["health_check.timeout is", "at most 60"],
            ),
            (
                |h| h.failures_before_down = 0,
                [
                    "health_check.failures_before_down must be at least 1",
                    "failed probe",
                ],
            ),
            (
                |h| h.successes_before_up = 0,
                [
                    "health_check.successes_before_up must be at least 1",
                    "answered probe",
                ],
            ),
        ] {
            let error = validate(change).expect_err(parts[0]);
            assert!(parts.iter().all(|part| error.contains(part)), "{error}");
        }

        let accepted: [fn(&mut HealthCheckConfig); 4] = [
            |h| (h.timeout, h.failures_before_down, h.successes_before_up) = (1, 1, 1),
            |h| (h.timeout, h.failures_before_down, h.successes_before_up) = (60, 255, 255),
            // The default timeout with the shortest interval over RadSec.
            |h| h.interval = 6,
            // Nothing uses the values.
            |h| (h.enabled, h.timeout, h.failures_before_down) = (false, 0, 0),
        ];
        for change in accepted {
            assert_eq!(validate(change), Ok(()));
        }
    }

    #[test]
    fn a_radsec_home_server_needs_an_interval_of_at_least_6() {
        let config = |pool: HomeServerPoolConfig, interval| ProxyConfig {
            enabled: true,
            pools: vec![pool],
            health_check: HealthCheckConfig {
                interval,
                ..Default::default()
            },
            ..Default::default()
        };
        // RFC 3539 §3.4.1 [1]: MUST NOT be lower than 6 seconds.
        for interval in [1, 5] {
            let err = config(mixed_pool(), interval)
                .validate()
                .unwrap_err()
                .to_string();
            for part in [
                &format!("health_check.interval is {interval}"),
                "at least 6",
                "home-radsec",
                "watchdog",
                "RFC 3539 §3.4.1",
            ] {
                assert!(err.contains(part), "{part}: {err}");
            }
        }
        assert_eq!(
            config(mixed_pool(), 6).validate().is_ok(),
            cfg!(feature = "tls")
        );

        // UDP home servers only: as before.
        for interval in [1, 5] {
            let mut udp_only = mixed_pool();
            udp_only.servers.truncate(1);
            assert!(config(udp_only, interval).validate().is_ok());
        }
    }

    fn realm(name: &str, match_type: &str, pattern: &str) -> RealmConfig {
        RealmConfig {
            name: name.to_string(),
            match_config: RealmMatchConfig {
                match_type: match_type.to_string(),
                pattern: pattern.to_string(),
            },
            pool: "home".to_string(),
            strip_realm: false,
        }
    }

    /// A UDP-only proxy config with the given realms.
    fn with_realms(realms: Vec<RealmConfig>) -> ProxyConfig {
        let mut pool = mixed_pool();
        pool.servers.truncate(1);
        ProxyConfig {
            enabled: true,
            pools: vec![pool],
            realms,
            ..Default::default()
        }
    }

    fn validate_err(realms: Vec<RealmConfig>) -> String {
        match with_realms(realms).validate() {
            Ok(()) => panic!("config accepted"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn duplicate_literal_patterns_differing_in_case_are_refused() {
        for match_type in ["exact", "suffix"] {
            for second in ["USG.Test", "usg.test"] {
                let err = validate_err(vec![
                    realm("a", match_type, "usg.test"),
                    realm("b", match_type, second),
                ]);
                assert!(err.contains("'a' and 'b'"), "{match_type}: {err}");
                assert!(err.contains(match_type), "{match_type}: {err}");
                assert!(
                    !err.contains(second),
                    "{match_type}: error echoes the pattern"
                );
            }
        }
    }

    #[test]
    fn same_pattern_under_different_match_types_is_accepted() {
        let config = with_realms(vec![
            realm("a", "exact", "usg.test"),
            realm("b", "suffix", "usg.test"),
            realm("c", "regex", "usg.test"),
        ]);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn regex_duplicates_compare_exactly() {
        let err = validate_err(vec![
            realm("a", "regex", r"^\d+$"),
            realm("b", "regex", r"^\d+$"),
        ]);
        assert!(err.contains("'a' and 'b'"), "{err}");

        // `\d` and `\D` are different rules: not folded.
        let config = with_realms(vec![
            realm("a", "regex", r"^\d+$"),
            realm("b", "regex", r"^\D+$"),
        ]);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn duplicate_realm_names_differing_in_case_are_refused() {
        let err = validate_err(vec![
            realm("home", "suffix", "a.test"),
            realm("HOME", "suffix", "b.test"),
        ]);
        assert!(err.contains("same name"), "{err}");
    }

    #[test]
    fn invalid_realm_pattern_is_refused_by_proxy_validate() {
        for (match_type, pattern) in [
            ("suffix", ""),
            ("exact", "\u{212A}elvin.test"),
            ("suffix", "@usg.test"),
            ("regex", "[unclosed"),
        ] {
            let err = validate_err(vec![realm("a", match_type, pattern)]);
            assert!(err.contains("pattern"), "{match_type}: {err}");
        }
    }

    /// `default_realm` names a pool. A realm entry of the same name with
    /// another pool makes the value ambiguous and is refused.
    #[test]
    fn default_realm_names_a_pool() {
        let config = |default: &str, realms| ProxyConfig {
            default_realm: Some(default.to_string()),
            ..with_realms(realms)
        };
        let same_name = |pool: &str| {
            let mut entry = realm("home", "suffix", "usg.test");
            entry.pool = pool.to_string();
            vec![entry]
        };
        assert!(config("local", vec![]).validate().is_ok());
        assert!(config("home", vec![]).validate().is_ok());
        assert!(config("home", same_name("home")).validate().is_ok());

        // A realm entry's name is not enough.
        let entry = vec![realm("entry", "suffix", "usg.test")];
        let err = config("entry", entry).validate().unwrap_err().to_string();
        assert!(err.contains("does not reference a valid pool"), "{err}");

        let mut ambiguous = config("home", same_name("other"));
        let mut other = mixed_pool();
        other.name = "other".to_string();
        other.servers.truncate(1);
        ambiguous.pools.push(other);
        let err = ambiguous.validate().unwrap_err().to_string();
        assert!(err.contains("realm entry of the same name"), "{err}");
    }

    #[test]
    fn single_label_suffix_is_refused_naming_the_entry() {
        let err = validate_err(vec![realm("edu-rule", "suffix", "edu")]);
        assert!(err.contains("realm 'edu-rule'"), "{err}");
        assert!(err.contains("RFC 7542"), "{err}");
    }

    /// The duplicate check compares every pair, not only neighbours.
    #[test]
    fn non_adjacent_case_duplicates_are_refused() {
        let err = validate_err(vec![
            realm("a", "suffix", "usg.test"),
            realm("b", "exact", "other.test"),
            realm("c", "suffix", "USG.TEST"),
        ]);
        assert!(err.contains("'a' and 'c'"), "{err}");

        let err = validate_err(vec![
            realm("Home", "suffix", "a.test"),
            realm("b", "suffix", "b.test"),
            realm("hOME", "suffix", "c.test"),
        ]);
        assert!(err.contains("same name"), "{err}");
    }

    /// Distinct realms stay accepted: folding must not refuse rules that
    /// select different realms.
    #[test]
    fn distinct_realms_are_accepted() {
        let config = with_realms(vec![
            realm("a", "suffix", "usg.test"),
            realm("b", "suffix", "usg.test2"),
            realm("c", "suffix", ".usg.test"),
            realm("d", "exact", "corp-1"),
            realm("e", "exact", "corp_1"),
            // Regex patterns differing only in letter case are both accepted
            // (byte comparison); the first wins at routing time.
            realm("f", "regex", "^x$"),
            realm("g", "regex", "^X$"),
        ]);
        assert!(config.validate().is_ok());
    }

    /// The pattern refusals reach `ProxyConfig::validate` for a realm that
    /// is not the first entry, and the error does not echo the pattern.
    #[test]
    fn invalid_pattern_in_a_later_entry_is_refused_without_echo() {
        let pattern = "\u{212A}elvin.test";
        let err = validate_err(vec![
            realm("ok", "suffix", "usg.test"),
            realm("bad", "suffix", pattern),
        ]);
        assert!(err.contains("ASCII"), "{err}");
        assert!(
            err.contains("realm 'bad'"),
            "error does not name the entry: {err}"
        );
        assert!(!err.contains("'ok'"), "error names the wrong entry: {err}");
        assert!(!err.contains(pattern), "error echoes the pattern");
    }
}
