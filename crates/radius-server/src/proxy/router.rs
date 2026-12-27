//! RADIUS proxy routing engine
//!
//! The router determines where to forward RADIUS requests based on realm matching.

use crate::log_escape::LogEscaped;
use crate::proxy::home_server::HomeServer;
use crate::proxy::pool::HomeServerPool;
use crate::proxy::realm::{Realm, extract_realm, is_matchable_realm, strip_realm};
use radius_proto::Packet;
use radius_proto::attributes::AttributeType;
use std::sync::Arc;
use tracing::{debug, warn};

/// Routing decision
#[derive(Debug, Clone)]
pub enum RoutingDecision {
    /// Proxy the request to a home server
    Proxy {
        /// Target home server
        home_server: Arc<HomeServer>,
        /// Stripped username (if strip_realm is enabled)
        stripped_username: Option<String>,
    },
    /// Authenticate locally (no realm match)
    Local,
    /// The pool for this request has no server that is up and has room now, or
    /// the home server that holds the request's conversation has no room.
    /// Not forwarded and not authenticated locally.
    NoServer,
    /// Reject immediately (no usable User-Name)
    Reject,
}

/// The User-Name to forward when the realm is stripped, or `None` to forward
/// the original User-Name unchanged.
///
/// RFC 2865 §5.1: User-Name has Length >= 3, so at least one octet of value;
/// RFC 8044 §3.4-3.5: zero-length text and string attributes MUST NOT be sent.
/// A privacy NAI such as `@realm` (RFC 7542 §2.4, RFC 9190 §2.1.8) has an
/// empty user part, so stripping it would put an invalid empty User-Name on
/// the wire. Forward it as received instead; the home server sees the realm.
fn stripped_user_name(username: &str) -> Option<String> {
    let stripped = strip_realm(username);
    if stripped.is_empty() {
        debug!("Realm not stripped: the user part is empty");
        None
    } else {
        Some(stripped)
    }
}

/// Where a request goes that no realm rule matches (`proxy.default_realm`).
#[derive(Default)]
pub enum DefaultRoute {
    /// Authenticate locally (`"local"`, or the key is absent).
    #[default]
    Local,
    /// Proxy to this pool, with the User-Name unchanged.
    Pool(Arc<HomeServerPool>),
}

/// Router
pub struct Router {
    /// Configured realms (in order of priority)
    realms: Vec<Realm>,
    /// Where unmatched requests go
    default_route: DefaultRoute,
}

impl Router {
    /// Create a new router
    pub fn new(realms: Vec<Realm>, default_route: DefaultRoute) -> Self {
        Router {
            realms,
            default_route,
        }
    }

    /// Route a request based on User-Name realm
    ///
    /// # Process
    /// 1. Extract User-Name attribute
    /// 2. Parse realm from username
    /// 3. Find matching Realm configuration
    /// 4. Select home server from pool
    /// 5. Return RoutingDecision
    ///
    /// Realms compare ASCII case-insensitively (RFC 7542 §3 MAY for all-ASCII
    /// realms, folding per RFC 4343 §3;
    /// see [`RealmMatcher`](crate::proxy::realm::RealmMatcher)); the
    /// User-Name itself is never case-normalized, so what is forwarded is
    /// what the NAS sent (or its local part, with `strip_realm`).
    pub fn route_request(&self, request: &Packet) -> RoutingDecision {
        self.route_request_to(request, None)
    }

    /// [`Self::route_request`] for a request whose conversation `remembered`
    /// holds, if it is not `None`. The realm chooses the pool in any case, and
    /// `remembered` is used only within that pool.
    pub(crate) fn route_request_to(
        &self,
        request: &Packet,
        remembered: Option<&Arc<HomeServer>>,
    ) -> RoutingDecision {
        // Extract username
        let username = match request
            .find_attribute(AttributeType::UserName as u8)
            .and_then(|attr| attr.as_string().ok())
        {
            Some(name) => name,
            None => {
                warn!("Access-Request missing User-Name attribute");
                return RoutingDecision::Reject;
            }
        };

        // Extract realm from username
        let realm = extract_realm(&username);

        // The User-Name and its realm are peer-supplied and may carry control
        // characters, spaces or `=`: escaped, quoted and bounded (CWE-117).
        debug!(
            username = ?LogEscaped(&username),
            realm = ?LogEscaped(realm.as_deref().unwrap_or_default()),
            "Routing request"
        );

        let Some(realm_str) = realm else {
            debug!(username = ?LogEscaped(&username), "No realm in username");
            return self.handle_default_realm(remembered);
        };

        if !is_matchable_realm(&realm_str) {
            debug!(
                realm_len = realm_str.len(),
                "realm is not printable ASCII; it matches no configured realm"
            );
            return self.handle_default_realm(remembered);
        }

        match self.realms.iter().find(|r| r.matches(&realm_str)) {
            Some(configured_realm) => {
                Self::proxy_to(configured_realm, &username, &realm_str, remembered)
            }
            None => {
                warn!(
                    realm = ?LogEscaped(&realm_str),
                    "Realm found but no matching configuration"
                );
                self.handle_default_realm(remembered)
            }
        }
    }

    /// Select a home server from the matched realm's pool.
    fn proxy_to(
        configured_realm: &Realm,
        username: &str,
        realm_str: &str,
        remembered: Option<&Arc<HomeServer>>,
    ) -> RoutingDecision {
        debug!(
            realm = ?LogEscaped(realm_str),
            configured_realm = %configured_realm.name,
            "Found matching realm"
        );

        let Some(home_server) = configured_realm.pool.select_server_for(remembered) else {
            warn!(
                realm = ?LogEscaped(realm_str),
                pool = %configured_realm.name,
                "No available servers in pool"
            );
            return RoutingDecision::NoServer;
        };

        let stripped_username = if configured_realm.strip_realm {
            stripped_user_name(username)
        } else {
            None
        };

        debug!(
            home_server = %home_server.name,
            strip_realm = configured_realm.strip_realm,
            "Selected home server"
        );

        RoutingDecision::Proxy {
            home_server,
            stripped_username,
        }
    }

    /// Route a request that no realm rule matched.
    fn handle_default_realm(&self, remembered: Option<&Arc<HomeServer>>) -> RoutingDecision {
        let DefaultRoute::Pool(pool) = &self.default_route else {
            debug!("Using default realm: local authentication");
            return RoutingDecision::Local;
        };
        let Some(home_server) = pool.select_server_for(remembered) else {
            warn!(pool = %pool.name, "No available servers in the default realm's pool");
            return RoutingDecision::NoServer;
        };
        debug!(
            pool = %pool.name,
            home_server = %home_server.name,
            "Using default realm routing"
        );
        RoutingDecision::Proxy {
            home_server,
            stripped_username: None,
        }
    }

    /// Get number of configured realms
    pub fn realm_count(&self) -> usize {
        self.realms.len()
    }

    /// Check if a realm entry with this name is configured
    ///
    /// Names are configuration identifiers, not realms: they compare exactly.
    /// `ProxyConfig::validate` refuses names that differ only in case.
    pub fn has_realm(&self, realm_name: &str) -> bool {
        self.realms.iter().any(|r| r.name == realm_name)
    }
}

impl Default for Router {
    fn default() -> Self {
        Router::new(vec![], DefaultRoute::Local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::home_server::HomeServerConfig;
    use crate::proxy::pool::{HomeServerPool, HomeServerPoolConfig, LoadBalanceStrategy};
    use crate::proxy::realm::{Realm, RealmConfig, RealmMatchConfig};
    use radius_proto::Code;
    use radius_proto::attributes::Attribute;

    fn create_test_pool(name: &str, server_name: &str) -> Arc<HomeServerPool> {
        let config = HomeServerPoolConfig {
            name: name.to_string(),
            strategy: LoadBalanceStrategy::RoundRobin,
            servers: vec![HomeServerConfig {
                name: Some(server_name.to_string()),
                ..HomeServerConfig::udp("127.0.0.1:1812", "test_secret")
            }],
        };

        Arc::new(HomeServerPool::new(config).unwrap())
    }

    fn create_test_request(username: &str) -> Packet {
        let mut packet = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        packet.add_attribute(Attribute::string(AttributeType::UserName as u8, username).unwrap());
        packet
    }

    #[test]
    fn test_router_default() {
        let router = Router::default();
        assert_eq!(router.realm_count(), 0);

        let request = create_test_request("testuser");
        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Local => {}
            _ => panic!("Expected Local decision"),
        }
    }

    #[test]
    fn test_router_no_username() {
        let router = Router::default();
        let request = Packet::new(Code::AccessRequest, 1, [0u8; 16]);

        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Reject => {}
            _ => panic!("Expected Reject decision"),
        }
    }

    #[test]
    fn test_router_realm_match_exact() {
        let pool = create_test_pool("test_pool", "test_server");

        let realm_config = RealmConfig {
            name: "corporate".to_string(),
            match_config: RealmMatchConfig {
                match_type: "exact".to_string(),
                pattern: "CORPORATE".to_string(),
            },
            pool: "test_pool".to_string(),
            strip_realm: false,
        };

        let realm = Realm::new(realm_config, pool).unwrap();
        let router = Router::new(vec![realm], DefaultRoute::Local);

        let request = create_test_request("CORPORATE\\john");
        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Proxy {
                home_server,
                stripped_username,
            } => {
                assert_eq!(home_server.name, "test_server");
                assert_eq!(stripped_username, None); // strip_realm is false
            }
            _ => panic!("Expected Proxy decision"),
        }
    }

    #[test]
    fn test_router_realm_match_suffix() {
        let pool = create_test_pool("example_pool", "example_server");

        let realm_config = RealmConfig {
            name: "example.com".to_string(),
            match_config: RealmMatchConfig {
                match_type: "suffix".to_string(),
                pattern: "example.com".to_string(),
            },
            pool: "example_pool".to_string(),
            strip_realm: true,
        };

        let realm = Realm::new(realm_config, pool).unwrap();
        let router = Router::new(vec![realm], DefaultRoute::Local);

        let request = create_test_request("user@example.com");
        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Proxy {
                home_server,
                stripped_username,
            } => {
                assert_eq!(home_server.name, "example_server");
                assert_eq!(stripped_username, Some("user".to_string()));
            }
            _ => panic!("Expected Proxy decision"),
        }
    }

    /// RFC 2865 §5.1: stripping `@realm` would forward an empty User-Name,
    /// so the router leaves it unstripped.
    #[test]
    fn test_router_strip_realm_keeps_empty_user_part_unstripped() {
        let pool = create_test_pool("example_pool", "example_server");
        let realm_config = RealmConfig {
            name: "example.com".to_string(),
            match_config: RealmMatchConfig {
                match_type: "suffix".to_string(),
                pattern: "example.com".to_string(),
            },
            pool: "example_pool".to_string(),
            strip_realm: true,
        };
        let realm = Realm::new(realm_config, pool).unwrap();
        let router = Router::new(vec![realm], DefaultRoute::Local);

        match router.route_request(&create_test_request("@example.com")) {
            RoutingDecision::Proxy {
                home_server,
                stripped_username,
            } => {
                assert_eq!(home_server.name, "example_server");
                assert_eq!(
                    stripped_username, None,
                    "an empty user part must not be stripped"
                );
            }
            _ => panic!("Expected Proxy decision"),
        }

        match router.route_request(&create_test_request("user@example.com")) {
            RoutingDecision::Proxy {
                stripped_username, ..
            } => assert_eq!(stripped_username.as_deref(), Some("user")),
            _ => panic!("Expected Proxy decision"),
        }
    }

    #[test]
    fn test_stripped_user_name() {
        assert_eq!(stripped_user_name("@example.com"), None);
        assert_eq!(stripped_user_name("CORP\\"), None);
        assert_eq!(
            stripped_user_name("user@example.com").as_deref(),
            Some("user")
        );
        assert_eq!(
            stripped_user_name("plainuser").as_deref(),
            Some("plainuser")
        );
    }

    #[test]
    fn test_router_no_realm_default_local() {
        let router = Router::new(vec![], DefaultRoute::Local);

        let request = create_test_request("plainuser");
        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Local => {}
            _ => panic!("Expected Local decision"),
        }
    }

    #[test]
    fn test_router_no_realm_no_default() {
        let router = Router::new(vec![], DefaultRoute::Local);

        let request = create_test_request("plainuser");
        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Local => {} // Falls back to local if no default
            _ => panic!("Expected Local decision"),
        }
    }

    #[test]
    fn test_router_realm_not_found() {
        let router = Router::new(vec![], DefaultRoute::Local);

        let request = create_test_request("user@unknown.com");
        let decision = router.route_request(&request);

        match decision {
            RoutingDecision::Local => {} // Uses default realm (local)
            _ => panic!("Expected Local decision"),
        }
    }

    #[test]
    fn test_router_has_realm() {
        let pool = create_test_pool("test_pool", "test_server");
        let realm_config = RealmConfig {
            name: "test_realm".to_string(),
            match_config: RealmMatchConfig {
                match_type: "exact".to_string(),
                pattern: "TEST".to_string(),
            },
            pool: "test_pool".to_string(),
            strip_realm: false,
        };

        let realm = Realm::new(realm_config, pool).unwrap();
        let router = Router::new(vec![realm], DefaultRoute::Local);

        assert!(router.has_realm("test_realm"));
        assert!(!router.has_realm("other_realm"));
    }

    fn suffix_realm(name: &str, pattern: &str, pool: Arc<HomeServerPool>, strip: bool) -> Realm {
        let config = RealmConfig {
            name: name.to_string(),
            match_config: RealmMatchConfig {
                match_type: "suffix".to_string(),
                pattern: pattern.to_string(),
            },
            pool: pool.name.clone(),
            strip_realm: strip,
        };
        Realm::new(config, pool).unwrap()
    }

    fn proxied(decision: RoutingDecision) -> (String, Option<String>) {
        match decision {
            RoutingDecision::Proxy {
                home_server,
                stripped_username,
            } => (home_server.name.clone(), stripped_username),
            _ => panic!("Expected Proxy decision"),
        }
    }

    /// RFC 7542 §3 / RFC 4343 §3: a mixed-case realm routes to the
    /// lower-case suffix rule, and the User-Name is forwarded unchanged.
    #[test]
    fn mixed_case_realm_routes_and_is_forwarded_unchanged() {
        let pool = create_test_pool("freeradius", "freeradius_server");
        let router = Router::new(
            vec![suffix_realm(
                "freeradius.test",
                "freeradius.test",
                pool,
                false,
            )],
            DefaultRoute::Local,
        );
        let user = format!("{}@{}", "papuser", "FreeRADIUS.Test");
        let (server, stripped) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "freeradius_server");
        assert_eq!(stripped, None, "strip_realm is false");
    }

    #[test]
    fn mixed_case_realm_strip_keeps_local_part_case() {
        let pool = create_test_pool("usg", "usg_server");
        let router = Router::new(
            vec![suffix_realm("usg.test", "usg.test", pool, true)],
            DefaultRoute::Local,
        );
        let user = format!("{}@{}", "Alice", "USG.TEST");
        let (server, stripped) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "usg_server");
        assert_eq!(stripped.as_deref(), Some("Alice"));
    }

    #[test]
    fn non_ascii_realm_takes_the_default_realm() {
        let user = format!("{}@{}", "u", "\u{212A}elvin.test");
        let pool = create_test_pool("kelvin", "kelvin_server");
        let router = Router::new(
            vec![suffix_realm("kelvin.test", "kelvin.test", pool, false)],
            DefaultRoute::Local,
        );
        assert!(matches!(
            router.route_request(&create_test_request(&user)),
            RoutingDecision::Local
        ));
    }

    #[test]
    fn suffix_route_respects_label_boundary() {
        let pool = create_test_pool("example_pool", "example_server");
        let router = Router::new(
            vec![suffix_realm("example.com", "example.com", pool, false)],
            DefaultRoute::Local,
        );
        let user = format!("{}@{}", "u", "notexample.com");
        assert!(matches!(
            router.route_request(&create_test_request(&user)),
            RoutingDecision::Local
        ));
        let user = format!("{}@{}", "u", "Sub.Example.com");
        let (server, _) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "example_server");
    }

    fn typed_realm(
        name: &str,
        match_type: &str,
        pattern: &str,
        pool: Arc<HomeServerPool>,
        strip: bool,
    ) -> Realm {
        let config = RealmConfig {
            name: name.to_string(),
            match_config: RealmMatchConfig {
                match_type: match_type.to_string(),
                pattern: pattern.to_string(),
            },
            pool: pool.name.clone(),
            strip_realm: strip,
        };
        Realm::new(config, pool).unwrap()
    }

    /// Exact and regex rules route mixed-case realms too, in both NAI
    /// forms, and strip keeps the local part's case.
    #[test]
    fn exact_and_regex_rules_route_mixed_case_realms() {
        let router = Router::new(
            vec![
                typed_realm(
                    "corp",
                    "exact",
                    "corp",
                    create_test_pool("corp", "corp_server"),
                    true,
                ),
                typed_realm(
                    "edu",
                    "regex",
                    r"^[a-z]+\.edu$",
                    create_test_pool("edu", "edu_server"),
                    true,
                ),
            ],
            DefaultRoute::Local,
        );
        let user = format!("{}\\{}", "CoRp", "Bob");
        let (server, stripped) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "corp_server");
        assert_eq!(stripped.as_deref(), Some("Bob"));

        let user = format!("{}@{}", "Carol", "State.EDU");
        let (server, stripped) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "edu_server");
        assert_eq!(stripped.as_deref(), Some("Carol"));
    }

    /// First matching entry wins regardless of the realm's case.
    #[test]
    fn first_matching_realm_wins_under_case_folding() {
        let router = Router::new(
            vec![
                typed_realm(
                    "sub",
                    "suffix",
                    "sub.example.com",
                    create_test_pool("sub", "sub_server"),
                    false,
                ),
                typed_realm(
                    "parent",
                    "suffix",
                    "example.com",
                    create_test_pool("parent", "parent_server"),
                    false,
                ),
            ],
            DefaultRoute::Local,
        );
        let user = format!("{}@{}", "u", "A.SUB.Example.Com");
        let (server, _) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "sub_server");
        let user = format!("{}@{}", "u", "Other.EXAMPLE.com");
        let (server, _) = proxied(router.route_request(&create_test_request(&user)));
        assert_eq!(server, "parent_server");
    }

    /// A non-matchable realm (non-ASCII, LONG S, a space) takes the
    /// default realm. When that is a pool the request goes there with its
    /// User-Name unchanged: no realm entry matched, so none can strip it.
    #[test]
    fn non_matchable_realm_follows_a_proxied_default_realm() {
        let router = Router::new(
            vec![typed_realm(
                "s",
                "suffix",
                "s.test",
                create_test_pool("s", "s_server"),
                true,
            )],
            DefaultRoute::Pool(create_test_pool("fallback", "fallback_server")),
        );
        // An over-length realm cannot arrive: User-Name is at most 253
        // octets (RFC 2865 §5, RFC 7542 §2.3); the gate test in realm.rs covers 254.
        for realm in ["\u{17F}.test", "x.\u{17F}.test", "a b.s.test", "other.test"] {
            let user = format!("{}@{}", "u", realm);
            let (server, stripped) = proxied(router.route_request(&create_test_request(&user)));
            assert_eq!(server, "fallback_server");
            assert_eq!(stripped, None);
        }
    }

    /// The routing change keeps the fail-secure outcomes: a realm that
    /// matches but whose pool has no available server goes nowhere: not to the
    /// default realm and not to local authentication.
    #[test]
    fn matched_realm_with_exhausted_pool_has_no_server() {
        let pool = create_test_pool("down", "down_server");
        for server in &pool.servers {
            server.mark_down();
        }
        let router = Router::new(
            vec![suffix_realm("down.test", "down.test", pool, false)],
            DefaultRoute::Local,
        );
        let user = format!("{}@{}", "u", "DOWN.Test");
        assert!(matches!(
            router.route_request(&create_test_request(&user)),
            RoutingDecision::NoServer
        ));
    }

    /// CWE-117: the User-Name and the realm parsed from it are logged
    /// escaped and quoted on the `Routing request` and `No realm in
    /// username` lines.
    #[test]
    fn route_request_logs_escape_username_and_realm() {
        use crate::log_escape::test_support::{
            ESCAPED_FORGED, assert_field_escaped_on, capture_logs, forged_value, lines_with,
        };

        const ROUTING: &str = "Routing request";
        let router = Router::default();
        for (prefix, message, fields) in [
            // The realm parsed from the User-Name is a second forged field.
            ("a@b", ROUTING, 2),
            ("a", "No realm in username", 1),
        ] {
            let request = create_test_request(&forged_value(prefix));
            let (decision, log) = capture_logs(|| router.route_request(&request));
            assert!(matches!(decision, RoutingDecision::Local), "routed locally");
            assert_field_escaped_on(&log, message, "username");
            if fields == 2 {
                assert_field_escaped_on(&log, message, "realm");
            }
            assert!(
                lines_with(&log, message)
                    .iter()
                    .all(|l| l.matches(ESCAPED_FORGED).count() == fields),
                "every peer field on the line is escaped: {message}"
            );
        }
    }

    /// SEC-001: a User-Name and realm carrying a space and `=` stay inside
    /// their quoted values, so they cannot forge a field on the line.
    #[test]
    fn route_request_field_syntax_stays_one_quoted_value() {
        use crate::log_escape::test_support::{capture_logs, lines_with};

        const FORGED_FIELD: &str = "client=forged";
        let user = format!("a {FORGED_FIELD}@b {FORGED_FIELD}");
        let request = create_test_request(&user);
        let (_, log) = capture_logs(|| Router::default().route_request(&request));
        let lines = lines_with(&log, "Routing request");
        assert_eq!(lines.len(), 1);
        let username = format!("username=\"{user}\"");
        let realm = format!("realm=\"b {FORGED_FIELD}\"");
        assert!(lines[0].contains(&username), "one quoted username value");
        assert!(lines[0].contains(&realm), "one quoted realm value");
    }

    /// Realm lines past the `is_matchable_realm` gate: a line break cannot
    /// reach them, a quote can, and it is logged escaped.
    #[test]
    fn matchable_realm_logs_escape_quotes() {
        use crate::log_escape::test_support::{capture_logs, lines_with};

        const NO_SERVER: &str = "No available servers in pool";
        let down = create_test_pool("down", "down_server");
        for server in &down.servers {
            server.mark_down();
        }
        let router = Router::new(
            vec![suffix_realm("down.test", "down.test", down, false)],
            DefaultRoute::Local,
        );
        for (user, message) in [
            ("u@x\"y.other.test", "Realm found but no matching"),
            ("u@x\"y.down.test", "Found matching realm"),
            ("u@x\"y.down.test", NO_SERVER),
        ] {
            let request = create_test_request(user);
            let (_, log) = capture_logs(|| router.route_request(&request));
            let lines = lines_with(&log, message);
            assert!(!lines.is_empty(), "expected log line missing: {message}");
            assert!(
                // Escaped quote inside the quoted (`?LogEscaped`) realm field.
                lines.iter().all(|l| l.contains(r#"realm="x\"y."#)),
                "realm not escaped and quoted on its log line: {message}"
            );
        }
    }

    /// The realm chooses the pool; the remembered server only counts in it.
    #[test]
    fn a_conversation_is_routed_to_its_server_within_the_pool_of_the_realm() {
        let two = |name: &str| {
            let servers = ["127.0.0.1:1", "127.0.0.1:2"]
                .map(|a| HomeServerConfig::udp(a, format!("{:016x}", rand::random::<u64>())));
            let config = HomeServerPoolConfig {
                name: name.to_string(),
                strategy: LoadBalanceStrategy::RoundRobin,
                servers: servers.to_vec(),
            };
            Arc::new(HomeServerPool::new(config).unwrap())
        };
        let (matched, default) = (two("matched"), two("default"));
        let router = Router::new(
            vec![suffix_realm("a.test", "a.test", matched.clone(), false)],
            DefaultRoute::Pool(default.clone()),
        );
        for (user, pool, other) in [
            ("u@a.test", &matched, &default),
            ("u@b.test", &default, &matched),
        ] {
            let request = create_test_request(user);
            let route = |remembered| match router.route_request_to(&request, remembered) {
                RoutingDecision::Proxy { home_server, .. } => home_server,
                _ => panic!("expected a home server"),
            };
            let holder = &pool.servers[1];
            for _ in 0..4 {
                assert!(Arc::ptr_eq(&route(Some(holder)), holder));
            }
            for _ in 0..4 {
                assert!(pool.contains(&route(Some(&other.servers[1]))));
            }
            for _ in 0..holder.max_outstanding {
                holder.stats().record_request();
            }
            assert!(matches!(
                router.route_request_to(&request, Some(holder)),
                RoutingDecision::NoServer
            ));
        }
    }
}
