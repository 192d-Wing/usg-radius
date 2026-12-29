//! Proxy cache for request/response correlation
//!
//! Tracks in-flight proxied requests using Proxy-State attributes for correlation.
//! Similar to RequestCache but designed specifically for proxy operations.

use crate::cache::ReplySlot;
use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::home_server::HomeServer;
use crate::proxy::identifiers::IdentifierLease;
use dashmap::DashMap;
use radius_proto::Packet;
use radius_proto::attributes::Attribute;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Proxy-State key for correlation (16 bytes)
pub type ProxyStateKey = [u8; 16];

/// Generate a unique Proxy-State key
pub fn generate_proxy_state_key() -> ProxyStateKey {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;

    let mut key = [0u8; 16];
    key[0..8].copy_from_slice(&now.to_be_bytes());
    key[8..16].copy_from_slice(&counter.to_be_bytes());
    key
}

/// The home server that a failover left. Its late reply is verified with this.
#[derive(Clone)]
pub struct FirstAttempt {
    pub home_server: Arc<HomeServer>,
    /// The Identifier it got the request under. Only the number, so the lease
    /// ends with the attempt.
    pub identifier: u8,
}

/// Proxy cache entry
#[derive(Clone)]
pub struct ProxyCacheEntry {
    /// The request as forwarded to the home server: the NAS's packet with our
    /// Proxy-State appended, the proxy's own Identifier, and User-Password /
    /// Message-Authenticator re-keyed for the home server secret (see
    /// `rewrite_request_for_home_server`). Its Request Authenticator is the
    /// NAS's, unchanged, so the response leg can use it for both hops. Retries
    /// to the same server resend this packet as is, under the same Identifier
    /// (RFC 2865 §4.1). A failover replaces it, together with `home_server`,
    /// `identifier` and `sent_on_connection`.
    pub original_request: Packet,
    /// The Identifier the NAS used, restored in the reply to it.
    pub nas_identifier: u8,
    /// Holds `original_request.identifier` for as long as this entry or a
    /// copy of it exists, so no other request on the same path can use it.
    pub identifier: Arc<IdentifierLease>,
    /// Original source address (NAS)
    pub original_source: SocketAddr,
    /// Home server this request was last sent to; the only one whose reply is
    /// accepted
    pub home_server: Arc<HomeServer>,
    /// When the request was sent
    pub sent_at: Instant,
    /// Number of retry attempts, at any home server
    pub retry_count: u8,
    /// Where the request was first, if it has moved to another home server after
    /// a timeout. It does so once at most.
    pub moved_from: Option<FirstAttempt>,
    /// The User-Name the NAS sent, if `original_request` has another one because
    /// the realm was stripped.
    pub nas_user_name: Option<Attribute>,
    /// Attempts to send the NAS its Access-Reject that failed
    pub reject_failures: u8,
    /// Proxy-State key for correlation
    pub proxy_state: ProxyStateKey,
    /// Client secret for response authentication, wiped on drop
    pub client_secret: Zeroizing<Vec<u8>>,
    /// For a RadSec home server: the link's connection generation
    /// (`RadsecLinkHandle::connections()`) the request was last written on.
    /// RFC 6613 §2.6.1: a request MUST NOT be retransmitted over the TCP
    /// connection it was sent on, so the retry manager resends it only once
    /// the link is on a different connection. `None` for UDP (connectionless)
    /// and for a RadSec server without a link attached.
    pub sent_on_connection: Option<u64>,
    /// Where the answer goes for the NAS's retransmissions (RFC 5080 §2.2.2).
    /// Written by whoever took the entry, once the answer is final.
    pub reply_slot: ReplySlot,
}

/// Proxy cache for tracking in-flight requests
///
/// Thread-safe cache that stores proxied requests and correlates responses
/// using Proxy-State attributes.
///
/// Entries do not expire here. A pending request leaves the cache with the home
/// server's reply or through the retry manager, and whoever takes it answers
/// the NAS. So a [`RetryManager`](crate::proxy::RetryManager) must run on every
/// cache that is in use.
pub struct ProxyCache {
    /// Cache storage (Proxy-State → Entry)
    cache: DashMap<ProxyStateKey, ProxyCacheEntry>,
    /// Maximum number of entries
    max_entries: usize,
}

impl ProxyCache {
    /// Create a new proxy cache
    ///
    /// # Arguments
    /// * `max_entries` - Maximum number of in-flight requests (prevents memory exhaustion)
    pub fn new(max_entries: usize) -> Self {
        ProxyCache {
            cache: DashMap::new(),
            max_entries,
        }
    }

    /// Insert a new entry into the cache, or replace the entry with the same
    /// Proxy-State. To change an entry that is already in the cache use
    /// [`Self::update_if_unchanged`]: inserting a changed copy would bring back
    /// a request that was answered in the meantime.
    ///
    /// Returns error if cache is full (at max capacity) and the entry is new.
    pub fn insert(&self, entry: ProxyCacheEntry) -> ProxyResult<()> {
        // Check capacity (a replacement does not grow the cache)
        if self.cache.len() >= self.max_entries && !self.cache.contains_key(&entry.proxy_state) {
            return Err(ProxyError::CacheFull(self.cache.len()));
        }

        self.cache.insert(entry.proxy_state, entry);
        Ok(())
    }

    /// Put a claimed entry back whose request nobody has answered. It is not
    /// refused when the cache is full: the retry manager holds one claimed
    /// entry at a time, so the cache exceeds `max_entries` by one at most.
    pub(crate) fn put_back(&self, entry: ProxyCacheEntry) {
        self.cache.insert(entry.proxy_state, entry);
    }

    /// Lookup and remove an entry by Proxy-State key
    ///
    /// Returns None if not found
    pub fn remove(&self, proxy_state: &ProxyStateKey) -> Option<ProxyCacheEntry> {
        self.cache.remove(proxy_state).map(|(_, entry)| entry)
    }

    /// Remove the entry `snapshot` is a copy of, if it is still in the cache
    /// and was not resent or moved to another home server since. Only one
    /// caller gets the entry, and only that one may answer the NAS.
    pub fn claim_if_unchanged(&self, snapshot: &ProxyCacheEntry) -> Option<ProxyCacheEntry> {
        self.cache
            .remove_if(&snapshot.proxy_state, |_, entry| {
                is_unchanged(entry, snapshot)
            })
            .map(|(_, entry)| entry)
    }

    /// Remove the entry `snapshot` is a copy of, if it is still in the cache
    /// and still waits for the same home server under the same Identifier. For
    /// that server's verified reply: a resend since then changes nothing, but
    /// after a failover the reply is late, and taking the entry would settle
    /// the new server's Identifier while its request is in flight (RFC 6613
    /// §2.6.5).
    pub(crate) fn claim_same_attempt(&self, snapshot: &ProxyCacheEntry) -> Option<ProxyCacheEntry> {
        self.cache
            .remove_if(&snapshot.proxy_state, |_, entry| {
                // Every attempt at a server has a lease of its own.
                Arc::ptr_eq(&entry.identifier, &snapshot.identifier)
            })
            .map(|(_, entry)| entry)
    }

    /// Apply `update` to the entry `snapshot` is a copy of, if it is still in
    /// the cache and was not resent or moved since; returns whether it was
    /// applied. Never inserts. `update` runs under the map's lock: it must not
    /// use this cache.
    pub fn update_if_unchanged(
        &self,
        snapshot: &ProxyCacheEntry,
        update: impl FnOnce(&mut ProxyCacheEntry),
    ) -> bool {
        match self.cache.get_mut(&snapshot.proxy_state) {
            Some(mut entry) if is_unchanged(&entry, snapshot) => {
                update(&mut entry);
                true
            }
            _ => false,
        }
    }

    /// Lookup an entry without removing it
    pub fn get(&self, proxy_state: &ProxyStateKey) -> Option<ProxyCacheEntry> {
        self.cache.get(proxy_state).map(|entry| entry.clone())
    }

    /// Get all timed-out entries (for retry logic)
    pub fn get_timed_out(&self, timeout: Duration) -> Vec<ProxyCacheEntry> {
        let now = Instant::now();
        self.cache
            .iter()
            .filter(|entry| now.duration_since(entry.value().sent_at) > timeout)
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// The Proxy-States of all entries, for tests whose send fails.
    #[cfg(test)]
    pub(crate) fn cache_keys(&self) -> Vec<ProxyStateKey> {
        self.cache.iter().map(|entry| *entry.key()).collect()
    }

    /// Get number of entries in cache
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Check if cache is empty
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Clear all entries
    pub fn clear(&self) {
        self.cache.clear();
    }

    /// Get cache statistics
    pub fn stats(&self) -> ProxyCacheStats {
        ProxyCacheStats {
            entries: self.cache.len(),
            max_entries: self.max_entries,
        }
    }
}

/// Every resend and every failover changes both fields.
fn is_unchanged(entry: &ProxyCacheEntry, snapshot: &ProxyCacheEntry) -> bool {
    entry.retry_count == snapshot.retry_count && entry.sent_at == snapshot.sent_at
}

/// Proxy cache statistics
#[derive(Debug, Clone)]
pub struct ProxyCacheStats {
    /// Current number of in-flight requests
    pub entries: usize,
    /// Maximum capacity
    pub max_entries: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::home_server::HomeServerConfig;
    use radius_proto::Code;

    fn create_test_home_server() -> Arc<HomeServer> {
        let config = HomeServerConfig {
            name: Some("Test Server".to_string()),
            ..HomeServerConfig::udp("192.168.1.1:1812", "test_secret")
        };
        Arc::new(HomeServer::new(config).unwrap())
    }

    fn create_test_packet() -> Packet {
        Packet::new(Code::AccessRequest, 1, [0u8; 16])
    }

    fn create_test_entry(home_server: Arc<HomeServer>) -> ProxyCacheEntry {
        ProxyCacheEntry {
            original_request: create_test_packet(),
            nas_identifier: 1,
            identifier: home_server.identifiers().allocate().unwrap(),
            original_source: "192.168.1.100:12345".parse().unwrap(),
            home_server,
            sent_at: Instant::now(),
            retry_count: 0,
            moved_from: None,
            nas_user_name: None,
            reject_failures: 0,
            proxy_state: generate_proxy_state_key(),
            client_secret: b"test_secret".to_vec().into(),
            sent_on_connection: None,
            reply_slot: ReplySlot::default(),
        }
    }

    #[test]
    fn test_generate_proxy_state_key_uniqueness() {
        let key1 = generate_proxy_state_key();
        let key2 = generate_proxy_state_key();
        assert_ne!(key1, key2, "Proxy-State keys should be unique");
    }

    #[tokio::test]
    async fn test_proxy_cache_insert_and_remove() {
        let cache = ProxyCache::new(1000);
        let home_server = create_test_home_server();
        let entry = create_test_entry(home_server);
        let proxy_state = entry.proxy_state;

        // Insert entry
        assert!(cache.insert(entry.clone()).is_ok());
        assert_eq!(cache.len(), 1);

        // Lookup and remove
        let retrieved = cache.remove(&proxy_state);
        assert!(retrieved.is_some());
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test]
    async fn test_proxy_cache_get_without_remove() {
        let cache = ProxyCache::new(1000);
        let home_server = create_test_home_server();
        let entry = create_test_entry(home_server);
        let proxy_state = entry.proxy_state;

        cache.insert(entry.clone()).unwrap();

        // Get without removing
        let retrieved = cache.get(&proxy_state);
        assert!(retrieved.is_some());
        assert_eq!(cache.len(), 1); // Still in cache
    }

    #[tokio::test]
    async fn test_proxy_cache_full() {
        let cache = ProxyCache::new(2);
        let home_server = create_test_home_server();

        // Fill cache
        assert!(cache.insert(create_test_entry(home_server.clone())).is_ok());
        assert!(cache.insert(create_test_entry(home_server.clone())).is_ok());

        // Try to exceed capacity
        let result = cache.insert(create_test_entry(home_server));
        assert!(result.is_err());
        match result {
            Err(ProxyError::CacheFull(count)) => assert_eq!(count, 2),
            _ => panic!("Expected CacheFull error"),
        }
    }

    #[tokio::test]
    async fn test_proxy_cache_get_timed_out() {
        let cache = ProxyCache::new(1000);
        let home_server = create_test_home_server();

        // Add entry with modified sent_at (simulating old entry)
        let mut entry = create_test_entry(home_server);
        entry.sent_at = Instant::now() - Duration::from_secs(5);
        cache.insert(entry).unwrap();

        // Get entries timed out after 3 seconds
        let timed_out = cache.get_timed_out(Duration::from_secs(3));
        assert_eq!(timed_out.len(), 1);

        // Get entries timed out after 10 seconds (should be empty)
        let timed_out = cache.get_timed_out(Duration::from_secs(10));
        assert_eq!(timed_out.len(), 0);
    }

    #[tokio::test]
    async fn test_proxy_cache_stats() {
        let cache = ProxyCache::new(1000);
        let home_server = create_test_home_server();

        let stats = cache.stats();
        assert_eq!(stats.entries, 0);
        assert_eq!(stats.max_entries, 1000);

        cache.insert(create_test_entry(home_server)).unwrap();

        let stats = cache.stats();
        assert_eq!(stats.entries, 1);
    }

    #[tokio::test]
    async fn test_proxy_cache_clear() {
        let cache = ProxyCache::new(1000);
        let home_server = create_test_home_server();

        cache
            .insert(create_test_entry(home_server.clone()))
            .unwrap();
        cache.insert(create_test_entry(home_server)).unwrap();
        assert_eq!(cache.len(), 2);

        cache.clear();
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
    }

    /// Of two parties with a copy of the same entry, one gets it.
    #[test]
    fn an_entry_is_claimed_once_and_only_unchanged() {
        let cache = ProxyCache::new(1000);
        let snapshot = create_test_entry(create_test_home_server());
        cache.insert(snapshot.clone()).unwrap();

        assert!(cache.update_if_unchanged(&snapshot, |entry| entry.retry_count += 1));
        assert!(cache.claim_if_unchanged(&snapshot).is_none(), "resent");
        assert!(!cache.update_if_unchanged(&snapshot, |_| panic!("stale snapshot")));

        let resent = cache.get(&snapshot.proxy_state).unwrap();
        assert_eq!(resent.retry_count, 1);
        assert!(cache.claim_if_unchanged(&resent).is_some());
        assert!(cache.claim_if_unchanged(&resent).is_none(), "claimed");
        assert!(!cache.update_if_unchanged(&resent, |_| panic!("absent entry")));
        assert!(cache.is_empty(), "an update never inserts");
    }

    /// The retry manager puts an unanswered request back even if another one
    /// took its place meanwhile. New requests are still refused.
    #[test]
    fn a_claimed_entry_goes_back_into_a_full_cache() {
        let cache = ProxyCache::new(1);
        let home_server = create_test_home_server();
        let snapshot = create_test_entry(home_server.clone());
        cache.insert(snapshot.clone()).unwrap();
        let claimed = cache.claim_if_unchanged(&snapshot).unwrap();
        let other = create_test_entry(home_server.clone());
        cache.insert(other.clone()).unwrap();

        cache.put_back(claimed);
        assert!(cache.get(&snapshot.proxy_state).is_some());
        assert!(cache.get(&other.proxy_state).is_some());

        for _ in 0..2 {
            let refused = cache.insert(create_test_entry(home_server.clone()));
            assert!(matches!(refused, Err(ProxyError::CacheFull(_))));
            cache.remove(&other.proxy_state);
        }
        assert_eq!(cache.len(), 1, "full again without the extra entry");
    }

    /// A verified reply takes the entry after a resend, but not once another
    /// home server has the request, and never twice.
    #[test]
    fn a_reply_claims_only_the_attempt_it_answers() {
        let cache = ProxyCache::new(1000);
        let first = create_test_entry(create_test_home_server());
        let second = create_test_home_server();
        cache.insert(first.clone()).unwrap();
        assert!(cache.update_if_unchanged(&first, |entry| {
            entry.retry_count += 1;
            entry.sent_at = Instant::now();
        }));
        let resent = cache.claim_same_attempt(&first).expect("only resent");
        assert!(cache.claim_same_attempt(&first).is_none(), "claimed");

        cache.insert(resent.clone()).unwrap();
        assert!(cache.update_if_unchanged(&resent, |entry| {
            entry.home_server = second.clone();
            entry.identifier = second.identifiers().allocate().unwrap();
        }));
        assert!(cache.claim_same_attempt(&resent).is_none(), "moved");
        let moved = cache.get(&first.proxy_state).expect("still pending");
        assert!(cache.claim_same_attempt(&moved).is_some());
    }
}
