//! Home server pools and load balancing
//!
//! This module implements server pools with multiple load balancing strategies:
//! - Round-robin: Distribute requests evenly across servers
//! - Least-outstanding: Send to server with fewest pending requests
//! - Failover: Primary server with fallback to backups
//! - Random: Random server selection
//!
//! The strategy chooses for new logins, and for a request that moves to
//! another server after a timeout (`failover_target`). The later requests of
//! a conversation go to the server that holds it (`select_server_for`).

use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::home_server::{HomeServer, HomeServerConfig};
use crate::proxy::identifiers::UdpIdentifiers;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Load balancing strategy
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    /// Round-robin selection
    #[default]
    RoundRobin,
    /// Select server with fewest outstanding requests
    LeastOutstanding,
    /// Failover (primary + backups)
    Failover,
    /// Random selection
    Random,
}

/// Home server pool configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomeServerPoolConfig {
    /// Pool name
    pub name: String,
    /// Load balancing strategy
    #[serde(default)]
    pub strategy: LoadBalanceStrategy,
    /// Servers in this pool
    pub servers: Vec<HomeServerConfig>,
}

impl HomeServerPoolConfig {
    /// Validate configuration
    pub fn validate(&self) -> ProxyResult<()> {
        if self.name.is_empty() {
            return Err(ProxyError::Configuration(
                "Pool name cannot be empty".to_string(),
            ));
        }

        if self.servers.is_empty() {
            return Err(ProxyError::Configuration(format!(
                "Pool '{}' has no servers configured",
                self.name
            )));
        }

        for server in &self.servers {
            server.validate()?;
        }

        Ok(())
    }
}

/// Home server pool
pub struct HomeServerPool {
    /// Pool name
    pub name: String,
    /// Servers in this pool
    pub servers: Vec<Arc<HomeServer>>,
    /// Load balancing strategy
    pub strategy: LoadBalanceStrategy,
    /// Round-robin counter (used for round-robin strategy)
    round_robin_counter: AtomicUsize,
    /// The same for [`Self::failover_target`]. With one counter for both, a
    /// failover in a pool of two would send the next login to the server that
    /// has just not answered.
    failover_counter: AtomicUsize,
}

/// `address` with an IPv4-mapped IPv6 address as the IPv4 one.
pub(super) fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

impl HomeServerPool {
    /// Create a new pool from configuration, whose UDP home servers are in no
    /// other pool. Otherwise use [`Self::with_identifiers`] for all of them.
    pub fn new(config: HomeServerPoolConfig) -> ProxyResult<Self> {
        Self::with_identifiers(config, &mut UdpIdentifiers::default())
    }

    /// Create one of several pools that send from the same UDP socket. Home
    /// servers with the same address share their Identifiers through `spaces`.
    pub fn with_identifiers(
        config: HomeServerPoolConfig,
        spaces: &mut UdpIdentifiers,
    ) -> ProxyResult<Self> {
        config.validate()?;

        // Create HomeServer instances from configuration
        let servers: Result<Vec<_>, _> = config
            .servers
            .into_iter()
            .map(|server_config| {
                let mut server = HomeServer::new(server_config)?;
                server.share_identifiers(spaces);
                Ok::<_, ProxyError>(Arc::new(server))
            })
            .collect();

        let servers = servers?;

        if servers.is_empty() {
            return Err(ProxyError::Configuration(format!(
                "Pool '{}' has no servers after initialization",
                config.name
            )));
        }

        Ok(HomeServerPool {
            name: config.name,
            servers,
            strategy: config.strategy,
            round_robin_counter: AtomicUsize::new(0),
            failover_counter: AtomicUsize::new(0),
        })
    }

    /// Select next server based on configured strategy
    ///
    /// Returns None if no servers are available or all servers are at capacity.
    pub fn select_server(&self) -> Option<Arc<HomeServer>> {
        self.select_where(&self.round_robin_counter, |_| true)
    }

    /// The server for a request whose conversation `remembered` holds, or for
    /// a new login if that is `None`.
    ///
    /// The State goes back to the server that sent it (RFC 2865 §5.24). So a
    /// remembered server of this pool that is up gets the request, and if it
    /// has no room the answer is `None`: the NAS's retransmission may find
    /// some, and another server normally does not know the State and would end
    /// the login. If it is not up or not in this pool, the strategy decides:
    /// servers that share their sessions can go on.
    pub(crate) fn select_server_for(
        &self,
        remembered: Option<&Arc<HomeServer>>,
    ) -> Option<Arc<HomeServer>> {
        match remembered.filter(|s| s.is_available() && self.contains(s)) {
            Some(server) => server.has_capacity().then(|| Arc::clone(server)),
            None => self.select_server(),
        }
    }

    /// Another server for a request that `from` has not answered, by the
    /// pool's strategy: up, with room, connected, and not at the address of
    /// `from`, under whatever name or transport (RFC 6613 §2.6.1 SHOULD NOT).
    pub(crate) fn failover_target(&self, from: &HomeServer) -> Option<Arc<HomeServer>> {
        let failed = canonical(from.address);
        self.select_where(&self.failover_counter, |s| {
            s.is_connected() && canonical(s.address) != failed
        })
    }

    /// Whether the pool has RadSec and plain UDP servers.
    pub(crate) fn mixes_transports(&self) -> bool {
        let mut transports = self.servers.iter().map(|s| s.transport());
        let first = transports.next();
        transports.any(|transport| Some(transport) != first)
    }

    /// Whether this very server is in the pool. Another pool can have one with
    /// the same address.
    pub(crate) fn contains(&self, server: &Arc<HomeServer>) -> bool {
        self.servers.iter().any(|s| Arc::ptr_eq(s, server))
    }

    /// Apply the strategy to the servers that are up, have room and pass
    /// `filter`. `counter` is the position for round-robin.
    fn select_where(
        &self,
        counter: &AtomicUsize,
        filter: impl Fn(&HomeServer) -> bool,
    ) -> Option<Arc<HomeServer>> {
        let mut usable = self
            .servers
            .iter()
            .filter(|s| s.is_available() && s.has_capacity() && filter(s));
        let selected = match self.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let usable: Vec<_> = usable.collect();
                if usable.is_empty() {
                    return None;
                }
                let index = counter.fetch_add(1, Ordering::Relaxed) % usable.len();
                usable.get(index).copied()
            }
            LoadBalanceStrategy::LeastOutstanding => usable.min_by_key(|s| s.stats().outstanding()),
            LoadBalanceStrategy::Failover => usable.next(),
            LoadBalanceStrategy::Random => {
                let usable: Vec<_> = usable.collect();
                if usable.is_empty() {
                    return None;
                }
                let index = rand::rng().random_range(0..usable.len());
                usable.get(index).copied()
            }
        };
        selected.map(Arc::clone)
    }

    /// Get pool statistics
    pub fn stats(&self) -> PoolStats {
        let total_servers = self.servers.len();
        let available_servers = self.servers.iter().filter(|s| s.is_available()).count();
        let servers_with_capacity = self
            .servers
            .iter()
            .filter(|s| s.is_available() && s.has_capacity())
            .count();
        let total_requests: u64 = self.servers.iter().map(|s| s.stats().requests_sent()).sum();
        let total_responses: u64 = self
            .servers
            .iter()
            .map(|s| s.stats().responses_received())
            .sum();
        let total_outstanding: u64 = self.servers.iter().map(|s| s.stats().outstanding()).sum();

        PoolStats {
            total_servers,
            available_servers,
            servers_with_capacity,
            total_requests,
            total_responses,
            total_outstanding,
        }
    }
}

/// Pool statistics
#[derive(Debug, Clone)]
pub struct PoolStats {
    /// Total number of servers in pool
    pub total_servers: usize,
    /// Number of available servers (not dead/unavailable)
    pub available_servers: usize,
    /// Number of servers with capacity for more requests
    pub servers_with_capacity: usize,
    /// Total requests sent to pool
    pub total_requests: u64,
    /// Total responses received from pool
    pub total_responses: u64,
    /// Total outstanding requests across all servers
    pub total_outstanding: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_pool_config(
        name: &str,
        num_servers: usize,
        strategy: LoadBalanceStrategy,
    ) -> HomeServerPoolConfig {
        let servers = (0..num_servers)
            .map(|i| HomeServerConfig {
                name: Some(format!("Server{}", i)),
                ..HomeServerConfig::udp(format!("127.0.0.1:180{}", i), format!("secret{}", i))
            })
            .collect();

        HomeServerPoolConfig {
            name: name.to_string(),
            strategy,
            servers,
        }
    }

    #[test]
    fn test_pool_creation() {
        let config = create_test_pool_config("test_pool", 3, LoadBalanceStrategy::RoundRobin);
        let pool = HomeServerPool::new(config).unwrap();

        assert_eq!(pool.name, "test_pool");
        assert_eq!(pool.servers.len(), 3);
        assert_eq!(pool.strategy, LoadBalanceStrategy::RoundRobin);
    }

    #[test]
    fn test_pool_config_validation_empty_name() {
        let config = HomeServerPoolConfig {
            name: "".to_string(),
            strategy: LoadBalanceStrategy::RoundRobin,
            servers: vec![],
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_pool_config_validation_no_servers() {
        let config = HomeServerPoolConfig {
            name: "test".to_string(),
            strategy: LoadBalanceStrategy::RoundRobin,
            servers: vec![],
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_round_robin_selection() {
        let config = create_test_pool_config("test_pool", 3, LoadBalanceStrategy::RoundRobin);
        let pool = HomeServerPool::new(config).unwrap();

        // Select servers multiple times and verify round-robin behavior
        let selections: Vec<_> = (0..9)
            .filter_map(|_| pool.select_server().map(|s| s.name.clone()))
            .collect();

        // Should cycle through all 3 servers
        assert_eq!(selections.len(), 9);
        // Pattern should repeat: Server0, Server1, Server2, Server0, Server1, Server2, ...
        for (i, selection) in selections.iter().enumerate() {
            let expected = format!("Server{}", i % 3);
            assert_eq!(*selection, expected);
        }
    }

    #[test]
    fn test_least_outstanding_selection() {
        let config = create_test_pool_config("test_pool", 3, LoadBalanceStrategy::LeastOutstanding);
        let pool = HomeServerPool::new(config).unwrap();

        // All servers start with 0 outstanding, should select first
        let server1 = pool.select_server().unwrap();
        assert_eq!(server1.name, "Server0");

        // Simulate request sent to server0
        server1.stats().record_request();

        // Next selection should prefer server with 0 outstanding (Server1 or Server2)
        let server2 = pool.select_server().unwrap();
        assert!(server2.name == "Server1" || server2.name == "Server2");
    }

    #[test]
    fn test_failover_selection() {
        let config = create_test_pool_config("test_pool", 3, LoadBalanceStrategy::Failover);
        let pool = HomeServerPool::new(config).unwrap();

        // Failover always selects first available server
        for _ in 0..5 {
            let server = pool.select_server().unwrap();
            assert_eq!(server.name, "Server0");
        }
    }

    #[test]
    fn test_random_selection() {
        let config = create_test_pool_config("test_pool", 3, LoadBalanceStrategy::Random);
        let pool = HomeServerPool::new(config).unwrap();

        // Select many times and verify all servers are eventually selected
        let mut selected_servers = std::collections::HashSet::new();
        for _ in 0..20 {
            if let Some(server) = pool.select_server() {
                selected_servers.insert(server.name.clone());
            }
        }

        // With 20 selections from 3 servers, we should hit all servers
        assert_eq!(selected_servers.len(), 3);
    }

    #[test]
    fn test_pool_stats() {
        let config = create_test_pool_config("test_pool", 3, LoadBalanceStrategy::RoundRobin);
        let pool = HomeServerPool::new(config).unwrap();

        let stats = pool.stats();
        assert_eq!(stats.total_servers, 3);
        assert_eq!(stats.available_servers, 3);
        assert_eq!(stats.servers_with_capacity, 3);
        assert_eq!(stats.total_requests, 0);
        assert_eq!(stats.total_responses, 0);
        assert_eq!(stats.total_outstanding, 0);
    }

    #[test]
    fn test_load_balance_strategy_default() {
        assert_eq!(
            LoadBalanceStrategy::default(),
            LoadBalanceStrategy::RoundRobin
        );
    }

    /// A home server sees one client address and port, whichever pool a
    /// request was routed through: two pools share its Identifiers, and a
    /// pool skips it when the other one holds them all.
    #[test]
    fn pools_with_the_same_udp_server_share_its_identifiers() {
        let config = |name: &str, addresses: &[&str]| HomeServerPoolConfig {
            name: name.to_string(),
            strategy: LoadBalanceStrategy::Failover,
            servers: addresses
                .iter()
                .map(|a| HomeServerConfig::udp(*a, "home_secret"))
                .collect(),
        };
        let mut spaces = UdpIdentifiers::default();
        let one = HomeServerPool::with_identifiers(config("one", &["10.0.0.1:1812"]), &mut spaces)
            .unwrap();
        let two = HomeServerPool::with_identifiers(
            config("two", &["[::ffff:10.0.0.1]:1812", "10.0.0.2:1812"]),
            &mut spaces,
        )
        .unwrap();
        let leases: Vec<_> =
            std::iter::from_fn(|| one.servers[0].identifiers().allocate()).collect();
        assert_eq!(leases.len(), 256);
        let selected = two.select_server().expect("the second server has room");
        assert!(Arc::ptr_eq(&selected, &two.servers[1]));
        drop(leases);
        let selected = two.select_server().unwrap();
        assert!(Arc::ptr_eq(&selected, &two.servers[0]));
    }

    const STRATEGIES: [LoadBalanceStrategy; 4] = [
        LoadBalanceStrategy::RoundRobin,
        LoadBalanceStrategy::LeastOutstanding,
        LoadBalanceStrategy::Failover,
        LoadBalanceStrategy::Random,
    ];

    fn pool_of(count: usize, strategy: LoadBalanceStrategy) -> HomeServerPool {
        HomeServerPool::new(create_test_pool_config("pool", count, strategy)).unwrap()
    }

    fn fill(server: &HomeServer) {
        for _ in 0..server.max_outstanding {
            server.stats().record_request();
        }
    }

    /// RFC 2865 §5.24: the State goes back to the server that sent it.
    #[test]
    fn a_conversation_stays_on_its_server_with_every_strategy() {
        for strategy in STRATEGIES {
            let pool = pool_of(3, strategy);
            for holder in &pool.servers {
                for _ in 0..20 {
                    let selected = pool.select_server_for(Some(holder)).unwrap();
                    assert!(Arc::ptr_eq(&selected, holder), "{strategy:?}");
                    // Not the server with the fewest requests any more.
                    selected.stats().record_request();
                }
            }
        }
    }

    #[test]
    fn a_remembered_server_that_is_full_is_not_replaced_and_one_that_is_down_is() {
        for strategy in STRATEGIES {
            let pool = pool_of(2, strategy);
            let holder = &pool.servers[0];
            fill(holder);
            assert!(pool.select_server_for(Some(holder)).is_none());
            assert!(pool.select_server_for(None).is_some());
            for state in [
                crate::proxy::HomeServerState::Down,
                crate::proxy::HomeServerState::Dead,
            ] {
                holder.set_state(state);
                let selected = pool.select_server_for(Some(holder)).unwrap();
                assert!(Arc::ptr_eq(&selected, &pool.servers[1]), "{strategy:?}");
            }
        }
    }

    #[test]
    fn a_remembered_server_of_another_pool_is_not_used() {
        let (pool, other) = (
            pool_of(1, LoadBalanceStrategy::Failover),
            pool_of(1, LoadBalanceStrategy::Failover),
        );
        let selected = pool.select_server_for(Some(&other.servers[0])).unwrap();
        assert!(Arc::ptr_eq(&selected, &pool.servers[0]), "same address");
    }

    #[test]
    fn a_failover_goes_to_a_usable_server_other_than_the_first() {
        for strategy in STRATEGIES {
            let pool = pool_of(4, strategy);
            let [first, down, full, usable] = &pool.servers[..] else {
                panic!("four servers");
            };
            for _ in 0..20 {
                let target = pool.failover_target(first).unwrap();
                assert!(!Arc::ptr_eq(&target, first), "{strategy:?}");
            }
            down.mark_down();
            fill(full);
            for _ in 0..20 {
                let target = pool.failover_target(first).unwrap();
                assert!(Arc::ptr_eq(&target, usable), "{strategy:?}");
            }
            let leases: Vec<_> = std::iter::from_fn(|| usable.identifiers().allocate()).collect();
            assert!(pool.failover_target(first).is_none(), "no Identifier");
            drop(leases);
            assert!(pool.failover_target(first).is_some());
            usable.mark_down();
            assert!(pool.failover_target(first).is_none());
        }
    }

    /// RFC 6613 §2.6.1: not to the same address and port again, however it is
    /// written and whatever the transport.
    #[test]
    fn a_failover_never_goes_to_the_same_address() {
        let config = HomeServerPoolConfig {
            name: "pool".to_string(),
            strategy: LoadBalanceStrategy::Failover,
            servers: ["10.0.0.1:1812", "10.0.0.1:1812", "[::ffff:10.0.0.1]:1812"]
                .map(|a| HomeServerConfig::udp(a, format!("{:016x}", rand::random::<u64>())))
                .to_vec(),
        };
        let pool = HomeServerPool::new(config).unwrap();
        for from in &pool.servers {
            assert!(pool.failover_target(from).is_none());
        }
    }

    /// A lone client in a pool of two whose first server is dead: the failover
    /// does not turn the next login back to the dead server.
    #[test]
    fn a_failover_does_not_move_the_round_robin_position() {
        let pool = pool_of(2, LoadBalanceStrategy::RoundRobin);
        let first = pool.select_server().unwrap();
        let target = pool.failover_target(&first).unwrap();
        let next = pool.select_server().unwrap();
        assert!(Arc::ptr_eq(&target, &next));
    }
}
