//! Proxy cache for request/response correlation
//!
//! Tracks in-flight proxied requests using Proxy-State attributes for correlation.
//! Similar to RequestCache but designed specifically for proxy operations.

use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::home_server::HomeServer;
use crate::proxy::identifiers::IdentifierLease;
use dashmap::DashMap;
use radius_proto::Packet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::time;
use tracing::debug;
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

/// Proxy cache entry
#[derive(Clone)]
pub struct ProxyCacheEntry {
    /// The request as forwarded to the home server: the NAS's packet with our
    /// Proxy-State appended, the proxy's own Identifier, and User-Password /
    /// Message-Authenticator re-keyed for the home server secret (see
    /// `rewrite_request_for_home_server`). Its Request Authenticator is the
    /// NAS's, unchanged, so the response leg can use it for both hops. Retries
    /// resend this packet as is, under the same Identifier (RFC 2865 §4.1).
    pub original_request: Packet,
    /// The Identifier the NAS used, restored in the reply to it.
    pub nas_identifier: u8,
    /// Holds `original_request.identifier` for as long as this entry or a
    /// copy of it exists, so no other request on the same path can use it.
    pub identifier: Arc<IdentifierLease>,
    /// Original source address (NAS)
    pub original_source: SocketAddr,
    /// Home server this request was sent to
    pub home_server: Arc<HomeServer>,
    /// When the request was sent
    pub sent_at: Instant,
    /// Number of retry attempts
    pub retry_count: u8,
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
}

/// Proxy cache for tracking in-flight requests
///
/// Thread-safe cache that stores proxied requests and correlates responses
/// using Proxy-State attributes. Automatically expires old entries via background task.
pub struct ProxyCache {
    /// Cache storage (Proxy-State → Entry)
    cache: Arc<DashMap<ProxyStateKey, ProxyCacheEntry>>,
    /// Maximum age of cache entries before expiry
    ttl: Duration,
    /// Maximum number of entries
    max_entries: usize,
    /// Flag to stop background cleanup task
    cleanup_running: Arc<AtomicBool>,
}

impl ProxyCache {
    /// Create a new proxy cache
    ///
    /// # Arguments
    /// * `ttl` - Time-to-live for cache entries (typically 30-60 seconds)
    /// * `max_entries` - Maximum number of in-flight requests (prevents memory exhaustion)
    ///
    /// Starts a background task that periodically cleans up expired entries.
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self::new_internal(ttl, max_entries, true)
    }

    /// Create a new proxy cache without background cleanup (for testing)
    #[cfg(test)]
    pub fn new_no_background(ttl: Duration, max_entries: usize) -> Self {
        Self::new_internal(ttl, max_entries, false)
    }

    /// Internal constructor with optional background task
    fn new_internal(ttl: Duration, max_entries: usize, start_background: bool) -> Self {
        let cache: Arc<DashMap<ProxyStateKey, ProxyCacheEntry>> = Arc::new(DashMap::new());
        let cleanup_running = Arc::new(AtomicBool::new(start_background));

        // Spawn background cleanup task
        if start_background {
            let cache_clone = Arc::clone(&cache);
            let cleanup_flag = Arc::clone(&cleanup_running);
            // 4x per TTL period; a zero period would panic the task.
            let cleanup_interval = (ttl / 4).max(Duration::from_millis(1));

            tokio::spawn(async move {
                let mut interval = time::interval(cleanup_interval);
                interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

                while cleanup_flag.load(Ordering::Relaxed) {
                    interval.tick().await;

                    let now = Instant::now();
                    let expired = expired_keys(&cache_clone, ttl, now);
                    let removed = remove_expired(&cache_clone, &expired, ttl, now);

                    if removed > 0 {
                        debug!(
                            removed = removed,
                            remaining = cache_clone.len(),
                            "Proxy cache cleanup completed (timeouts recorded)"
                        );
                    }
                }

                debug!("Proxy cache cleanup task stopped");
            });
        }

        ProxyCache {
            cache,
            ttl,
            max_entries,
            cleanup_running,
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

    /// Lookup and remove an entry by Proxy-State key
    ///
    /// Returns None if not found or expired
    pub fn remove(&self, proxy_state: &ProxyStateKey) -> Option<ProxyCacheEntry> {
        self.cache.remove(proxy_state).map(|(_, entry)| entry)
    }

    /// Remove the entry `snapshot` is a copy of, if it is still in the cache
    /// and was not resent since. Only one caller gets the entry, and only that
    /// one may answer the NAS.
    pub fn claim_if_unchanged(&self, snapshot: &ProxyCacheEntry) -> Option<ProxyCacheEntry> {
        self.cache
            .remove_if(&snapshot.proxy_state, |_, entry| {
                is_unchanged(entry, snapshot)
            })
            .map(|(_, entry)| entry)
    }

    /// Apply `update` to the entry `snapshot` is a copy of, if it is still in
    /// the cache and was not resent since; returns whether it was applied.
    /// Never inserts. `update` runs under the map's lock: it must not use this
    /// cache.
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
            ttl_seconds: self.ttl.as_secs(),
        }
    }
}

/// Every resend changes both fields.
fn is_unchanged(entry: &ProxyCacheEntry, snapshot: &ProxyCacheEntry) -> bool {
    entry.retry_count == snapshot.retry_count && entry.sent_at == snapshot.sent_at
}

fn is_expired(entry: &ProxyCacheEntry, ttl: Duration, now: Instant) -> bool {
    now.saturating_duration_since(entry.sent_at) > ttl
}

/// First half of the cleanup: the keys of the entries older than `ttl`.
fn expired_keys(
    cache: &DashMap<ProxyStateKey, ProxyCacheEntry>,
    ttl: Duration,
    now: Instant,
) -> Vec<ProxyStateKey> {
    cache
        .iter()
        .filter(|entry| is_expired(entry.value(), ttl, now))
        .map(|entry| *entry.key())
        .collect()
}

/// Second half: remove them and count the timeouts. The age is checked again,
/// because the retry manager may have resent a request since.
fn remove_expired(
    cache: &DashMap<ProxyStateKey, ProxyCacheEntry>,
    keys: &[ProxyStateKey],
    ttl: Duration,
    now: Instant,
) -> usize {
    keys.iter()
        .filter_map(|key| cache.remove_if(key, |_, entry| is_expired(entry, ttl, now)))
        .inspect(|(_, entry)| entry.home_server.stats().record_timeout())
        .count()
}

impl Drop for ProxyCache {
    fn drop(&mut self) {
        // Signal background cleanup task to stop
        self.cleanup_running.store(false, Ordering::Relaxed);
        debug!("Proxy cache dropped, cleanup task will stop");
    }
}

/// Proxy cache statistics
#[derive(Debug, Clone)]
pub struct ProxyCacheStats {
    /// Current number of in-flight requests
    pub entries: usize,
    /// Maximum capacity
    pub max_entries: usize,
    /// TTL in seconds
    pub ttl_seconds: u64,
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
            proxy_state: generate_proxy_state_key(),
            client_secret: b"test_secret".to_vec().into(),
            sent_on_connection: None,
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
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 1000);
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
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 1000);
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
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 2);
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
    async fn test_proxy_cache_expiry() {
        // Use real background task for this test
        let cache = ProxyCache::new(Duration::from_millis(100), 1000);
        let home_server = create_test_home_server();
        let entry = create_test_entry(home_server);
        let proxy_state = entry.proxy_state;

        cache.insert(entry).unwrap();

        // Should be in cache immediately
        assert!(cache.get(&proxy_state).is_some());

        // Wait for expiry + cleanup
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Should be expired and removed
        assert!(cache.get(&proxy_state).is_none());
    }

    #[tokio::test]
    async fn test_proxy_cache_get_timed_out() {
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 1000);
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
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 1000);
        let home_server = create_test_home_server();

        let stats = cache.stats();
        assert_eq!(stats.entries, 0);
        assert_eq!(stats.max_entries, 1000);
        assert_eq!(stats.ttl_seconds, 60);

        cache.insert(create_test_entry(home_server)).unwrap();

        let stats = cache.stats();
        assert_eq!(stats.entries, 1);
    }

    #[tokio::test]
    async fn test_proxy_cache_clear() {
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 1000);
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
        let cache = ProxyCache::new_no_background(Duration::from_secs(60), 1000);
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

    /// The cleanup finds two old entries; the retry manager resends one of
    /// them before the cleanup removes them.
    #[test]
    fn an_entry_resent_before_the_cleanup_removes_it_is_kept() {
        let ttl = Duration::from_secs(60);
        let cache = ProxyCache::new_no_background(ttl, 1000);
        let home_server = create_test_home_server();
        let resent = create_test_entry(home_server.clone());
        let expired = create_test_entry(home_server.clone());
        for entry in [&resent, &expired] {
            cache.insert(entry.clone()).unwrap();
            home_server.stats().record_request();
        }

        let now = Instant::now() + ttl * 2;
        let keys = expired_keys(&cache.cache, ttl, now);
        assert_eq!(keys.len(), 2);
        assert!(cache.update_if_unchanged(&resent, |entry| {
            entry.retry_count += 1;
            entry.sent_at = now;
        }));

        assert_eq!(remove_expired(&cache.cache, &keys, ttl, now), 1);
        assert!(cache.get(&resent.proxy_state).is_some());
        assert!(cache.get(&expired.proxy_state).is_none());
        assert_eq!(home_server.stats().timeouts(), 1);
        assert_eq!(home_server.stats().outstanding(), 1);
    }
}
