//! OCSP response caching with TTL
//!
//! This module provides efficient caching of OCSP responses with time-to-live (TTL)
//! to avoid repeated HTTP requests to OCSP responders.
//!
//! # Overview
//!
//! The cache uses DashMap for thread-safe concurrent access without locks.
//! Each cached OCSP response has:
//!
//! - **TTL (Time-To-Live)**: Based on nextUpdate or configurable default
//! - **Cached timestamp**: When the response was cached
//! - **LRU eviction**: When cache is full, oldest entries are evicted
//!
//! # Thread Safety
//!
//! The cache is fully thread-safe and can be shared across multiple threads
//! without additional synchronization. DashMap provides lock-free reads and
//! fine-grained write locking.
//!
//! # Example
//!
//! ```no_run
//! use radius_proto::revocation::ocsp_cache::OcspCache;
//! use std::time::Duration;
//! use std::sync::Arc;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create cache with max 100 entries
//! let cache = OcspCache::new(100);
//!
//! // Cache is wrapped in Arc for sharing across threads
//! let cache_clone = Arc::clone(&cache);
//!
//! // Get cached OCSP response (returns None if expired or not present)
//! if let Some(response) = cache.get(b"certificate_serial_number") {
//!     println!("Found cached OCSP response");
//! }
//! # Ok(())
//! # }
//! ```

use super::ocsp::{CertificateStatus, OcspResponse};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// OCSP response cache entry with TTL metadata
#[derive(Debug, Clone)]
struct CachedOcspResponse {
    /// Parsed OCSP response
    response: OcspResponse,

    /// Time when this response was cached
    cached_at: Instant,

    /// Time-to-live for this cache entry
    ttl: Duration,
}

impl CachedOcspResponse {
    /// Check if this cache entry has expired
    fn is_expired(&self) -> bool {
        self.cached_at.elapsed() > self.ttl
    }

    /// Whether this entry can still answer: neither its TTL nor the
    /// response's nextUpdate has passed.
    fn is_usable(&self) -> bool {
        !self.is_expired() && self.response.is_fresh()
    }

    /// Whether this entry must not be replaced by `response`: it can still
    /// be used and is more recent (RFC 6960 §2.4, thisUpdate), or as recent
    /// and says "revoked".
    fn outranks(&self, response: &OcspResponse) -> bool {
        if !self.is_usable() {
            return false;
        }
        let revoked = matches!(
            self.response.cert_status,
            Some(CertificateStatus::Revoked { .. })
        );
        self.response.this_update > response.this_update
            || (self.response.this_update == response.this_update && revoked)
    }
}

/// Thread-safe OCSP response cache with TTL and LRU eviction
///
/// This cache provides:
/// - Thread-safe concurrent access via DashMap
/// - TTL-based automatic expiration (from OCSP nextUpdate)
/// - LRU eviction when max_entries is reached
/// - O(1) lookups, inserts, and removals
///
/// # Cache Key
///
/// OCSP responses are cached by certificate serial number (as bytes).
/// This allows fast lookup when checking a specific certificate.
///
/// # Example
///
/// ```no_run
/// use radius_proto::revocation::ocsp_cache::OcspCache;
/// use std::time::Duration;
///
/// let cache = OcspCache::new(100);
///
/// // Insert is handled by OCSP client, but you can also insert manually
/// // cache.insert(serial_number, response);
///
/// // Get cached response
/// if let Some(response) = cache.get(b"serial") {
///     println!("Cache hit!");
/// }
/// ```
#[derive(Debug, Clone)]
pub struct OcspCache {
    /// The actual cache storage (serial number -> CachedOcspResponse)
    cache: Arc<DashMap<Vec<u8>, CachedOcspResponse>>,

    /// Maximum number of cache entries
    max_entries: usize,

    /// Upper bound on how long any response is cached (the configured
    /// `cache_ttl_secs`); `None` = until nextUpdate
    max_ttl: Option<Duration>,
}

impl OcspCache {
    /// Create a new OCSP response cache
    ///
    /// # Arguments
    ///
    /// * `max_entries` - Maximum number of OCSP responses to cache (LRU eviction when full)
    ///
    /// # Returns
    ///
    /// Arc-wrapped cache ready for sharing across threads
    pub fn new(max_entries: usize) -> Arc<Self> {
        Arc::new(Self {
            cache: Arc::new(DashMap::new()),
            max_entries,
            max_ttl: None,
        })
    }

    /// Like [`OcspCache::new`], but no response is cached for longer than
    /// `max_ttl`, even if its nextUpdate is later.
    pub fn with_max_ttl(max_entries: usize, max_ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            cache: Arc::new(DashMap::new()),
            max_entries,
            max_ttl: Some(max_ttl),
        })
    }

    /// Get an OCSP response from cache by certificate serial number
    ///
    /// Returns `None` if:
    /// - Response not in cache
    /// - Response has expired (TTL exceeded)
    /// - Response is no longer fresh (past nextUpdate)
    ///
    /// # Arguments
    ///
    /// * `serial` - Certificate serial number (as bytes)
    ///
    /// # Returns
    ///
    /// * `Some(OcspResponse)` - Cached response (not expired and fresh)
    /// * `None` - Not cached, expired, or stale
    pub fn get(&self, serial: &[u8]) -> Option<OcspResponse> {
        // Get entry from cache
        let entry = self.cache.get(serial)?;

        if !entry.is_usable() {
            // Drop the read lock before removing
            drop(entry);
            self.remove_unusable(serial);
            return None;
        }

        // Return cloned response
        Some(entry.response.clone())
    }

    /// Remove the entry of `serial` if it can no longer answer; whether it
    /// did. Another thread may have replaced it since the caller looked, and
    /// a fresh one must stay.
    fn remove_unusable(&self, serial: &[u8]) -> bool {
        self.cache
            .remove_if(serial, |_, entry| !entry.is_usable())
            .is_some()
    }

    /// Insert an OCSP response into the cache
    ///
    /// The TTL is automatically calculated from the response's nextUpdate field.
    /// If the cache is full, the oldest entry (by insertion time) is evicted.
    ///
    /// Checks of one certificate can overlap, so their responses can arrive
    /// out of order. A usable entry is kept when its thisUpdate is later than
    /// that of `response`, or the same and its status is "revoked": a late
    /// "good" does not hide a revocation that is already known.
    ///
    /// # Arguments
    ///
    /// * `serial` - Certificate serial number (cache key)
    /// * `response` - OCSP response to cache
    ///
    /// # Cache Eviction
    ///
    /// When the cache reaches max_entries, this performs a simple scan to find
    /// and remove the oldest entry. This is O(n) but only happens when the cache
    /// is full, which should be rare with appropriate sizing.
    pub fn insert(&self, serial: Vec<u8>, response: OcspResponse) {
        // Evict oldest entry if cache is full. Not when this serial has an
        // entry: no room is needed, and the evicted entry could be that one.
        // Done before `entry` below, whose guard would deadlock the scan.
        if self.cache.len() >= self.max_entries && !self.cache.contains_key(&serial) {
            self.evict_oldest();
        }

        // Until nextUpdate (or the default), capped by the configured TTL
        let ttl = match self.max_ttl {
            Some(max) => response.cache_ttl().min(max),
            None => response.cache_ttl(),
        };

        let cached = CachedOcspResponse {
            response,
            cached_at: Instant::now(),
            ttl,
        };

        // The guard makes the comparison and the replacement one step.
        match self.cache.entry(serial) {
            Entry::Occupied(entry) if entry.get().outranks(&cached.response) => {}
            Entry::Occupied(mut entry) => {
                entry.insert(cached);
            }
            Entry::Vacant(entry) => {
                entry.insert(cached);
            }
        }
    }

    /// Evict the oldest cache entry (LRU)
    ///
    /// This scans all entries to find the one with the oldest cached_at timestamp.
    /// While O(n), this only runs when the cache is full.
    fn evict_oldest(&self) {
        let mut oldest_serial: Option<Vec<u8>> = None;
        let mut oldest_time = Instant::now();

        // Find the oldest entry
        for entry in self.cache.iter() {
            if entry.value().cached_at < oldest_time {
                oldest_time = entry.value().cached_at;
                oldest_serial = Some(entry.key().clone());
            }
        }

        // Remove the oldest entry
        if let Some(serial) = oldest_serial {
            self.cache.remove(&serial);
        }
    }

    /// Evict all expired entries from the cache
    ///
    /// This performs a full scan of the cache to remove expired entries.
    /// Useful for periodic cleanup to free memory.
    ///
    /// # Returns
    ///
    /// Number of entries evicted
    pub fn evict_expired(&self) -> usize {
        let mut evicted = 0;

        // Collect keys to remove (can't remove while iterating)
        let to_remove: Vec<Vec<u8>> = self
            .cache
            .iter()
            .filter(|entry| !entry.value().is_usable())
            .map(|entry| entry.key().clone())
            .collect();

        // Remove expired entries
        for serial in to_remove {
            if self.remove_unusable(&serial) {
                evicted += 1;
            }
        }

        evicted
    }

    /// Get current cache size
    ///
    /// # Returns
    ///
    /// Number of entries currently in cache (including expired)
    pub fn size(&self) -> usize {
        self.cache.len()
    }

    /// Clear all entries from the cache
    pub fn clear(&self) {
        self.cache.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::ocsp::OcspResponseStatus;
    use std::time::SystemTime;

    fn create_test_response(next_update_secs: Option<u64>) -> OcspResponse {
        let next_update =
            next_update_secs.map(|secs| SystemTime::now() + Duration::from_secs(secs));

        OcspResponse {
            status: OcspResponseStatus::Successful,
            cert_status: Some(CertificateStatus::Good),
            produced_at: SystemTime::now(),
            this_update: SystemTime::now(),
            next_update,
            nonce: None,
            raw_bytes: vec![],
        }
    }

    #[test]
    fn test_ocsp_cache_insert_and_get() {
        let cache = OcspCache::new(10);
        let serial = vec![0x01, 0x02, 0x03];
        let response = create_test_response(Some(3600));

        // Insert response
        cache.insert(serial.clone(), response);

        // Get response
        let cached = cache.get(&serial);
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().status, OcspResponseStatus::Successful);
    }

    /// `get` or `evict_expired` finds an entry unusable, by its TTL or its
    /// nextUpdate, and before it removes it another thread stores a fresh
    /// response: that one stays.
    #[test]
    fn unusable_entry_is_removed_but_not_its_fresh_replacement() {
        let serial = vec![0x01, 0x02, 0x03];
        let mut past_next_update = create_test_response(None);
        past_next_update.next_update = Some(SystemTime::now() - Duration::from_secs(1));
        for (ttl, unusable) in [
            (Duration::ZERO, create_test_response(Some(3600))),
            (Duration::from_secs(3600), past_next_update),
        ] {
            let entry = |response, ttl| CachedOcspResponse {
                response,
                cached_at: Instant::now(),
                ttl,
            };
            let cache = OcspCache::new(10);
            let old = entry(unusable, ttl);
            while old.is_usable() {
                std::thread::yield_now();
            }
            cache.cache.insert(serial.clone(), old.clone());
            let fresh = entry(create_test_response(Some(3600)), Duration::from_secs(3600));
            cache.cache.insert(serial.clone(), fresh);
            // What both do after they saw the old entry.
            assert!(!cache.remove_unusable(&serial));
            assert!(cache.get(&serial).is_some());

            cache.cache.insert(serial.clone(), old);
            assert!(cache.remove_unusable(&serial));
            assert!(cache.cache.is_empty());
        }
    }

    #[test]
    fn test_ocsp_cache_expiry() {
        let cache = OcspCache::new(10);
        let serial = vec![0x01, 0x02, 0x03];

        // Create response with very short TTL (nextUpdate in the past)
        let response = create_test_response(None); // No nextUpdate = 1 hour default

        cache.insert(serial.clone(), response);

        // Should be cached
        assert!(cache.get(&serial).is_some());

        // Manually expire by creating a response with past nextUpdate
        let expired_response = OcspResponse {
            status: OcspResponseStatus::Successful,
            cert_status: Some(CertificateStatus::Good),
            produced_at: SystemTime::now() - Duration::from_secs(7200),
            this_update: SystemTime::now() - Duration::from_secs(7200),
            next_update: Some(SystemTime::now() - Duration::from_secs(3600)), // 1 hour ago
            nonce: None,
            raw_bytes: vec![],
        };

        // It is older than the cached one, which would be kept.
        cache.clear();
        cache.insert(serial.clone(), expired_response);

        // Should not be cached (expired)
        assert!(cache.get(&serial).is_none());
    }

    /// Of two overlapping checks' responses the more recent one stays,
    /// whichever is stored last; of two equally recent ones, "revoked". Also
    /// in a full cache, where storing the late one must not evict the other.
    #[test]
    fn late_response_does_not_replace_a_more_recent_one() {
        let now = SystemTime::now();
        let revoked = CertificateStatus::Revoked {
            revocation_time: now,
            reason: None,
        };
        let response = |status: &CertificateStatus, age_secs| OcspResponse {
            cert_status: Some(status.clone()),
            this_update: now - Duration::from_secs(age_secs),
            ..create_test_response(Some(3600))
        };
        let good = CertificateStatus::Good;
        // (kept, other), as (status, age of thisUpdate)
        for ((kept, kept_age), (other, other_age)) in [
            ((&revoked, 10), (&good, 60)),
            ((&good, 10), (&revoked, 60)),
            ((&revoked, 10), (&good, 10)),
        ] {
            for max_entries in [1, 10] {
                for kept_first in [true, false] {
                    let mut responses = [response(kept, kept_age), response(other, other_age)];
                    if !kept_first {
                        responses.reverse();
                    }
                    let cache = OcspCache::new(max_entries);
                    for response in responses {
                        cache.insert(vec![1], response);
                    }
                    assert_eq!(
                        cache.get(&[1]).unwrap().cert_status.as_ref(),
                        Some(kept),
                        "{kept:?} over {other:?}, stored first: {kept_first}, room: {max_entries}"
                    );
                    assert_eq!(cache.size(), 1);
                }
            }
        }
    }

    /// An entry that can no longer be used is replaced, however recent and
    /// whatever its status: past its nextUpdate, or past the configured TTL.
    #[test]
    fn unusable_entry_is_always_replaced() {
        let now = SystemTime::now();
        let revoked = |next_update| OcspResponse {
            cert_status: Some(CertificateStatus::Revoked {
                revocation_time: now,
                reason: None,
            }),
            this_update: now - Duration::from_secs(10),
            next_update: Some(next_update),
            ..create_test_response(None)
        };
        let older_good = OcspResponse {
            this_update: now - Duration::from_secs(60),
            ..create_test_response(Some(3600))
        };
        let stored_status = |cache: &OcspCache| {
            let entry = cache.cache.get(&vec![1]).unwrap();
            entry.response.cert_status.clone()
        };

        let stale = OcspCache::new(10);
        stale.insert(vec![1], revoked(now - Duration::from_secs(5)));
        stale.insert(vec![1], older_good.clone());
        assert_eq!(stored_status(&stale), Some(CertificateStatus::Good));

        let expired = OcspCache::with_max_ttl(10, Duration::ZERO);
        expired.insert(vec![1], revoked(now + Duration::from_secs(3600)));
        while !expired.cache.get(&vec![1]).unwrap().is_expired() {
            std::thread::yield_now();
        }
        expired.insert(vec![1], older_good);
        assert_eq!(stored_status(&expired), Some(CertificateStatus::Good));
    }

    #[test]
    fn test_ocsp_cache_max_entries() {
        let cache = OcspCache::new(3);

        // Insert 4 responses (exceeds max)
        for i in 0..4 {
            let serial = vec![i];
            let response = create_test_response(Some(3600));
            cache.insert(serial, response);
        }

        // Cache should have exactly 3 entries (oldest evicted)
        assert_eq!(cache.size(), 3);

        // First entry should have been evicted
        assert!(cache.get(&[0]).is_none());

        // Others should be present
        assert!(cache.get(&[1]).is_some());
        assert!(cache.get(&[2]).is_some());
        assert!(cache.get(&[3]).is_some());
    }

    #[test]
    fn test_ocsp_cache_evict_expired() {
        let cache = OcspCache::new(10);

        // Insert fresh response
        let serial1 = vec![0x01];
        let response1 = create_test_response(Some(3600));
        cache.insert(serial1.clone(), response1);

        // Insert expired response
        let serial2 = vec![0x02];
        let expired_response = OcspResponse {
            status: OcspResponseStatus::Successful,
            cert_status: Some(CertificateStatus::Good),
            produced_at: SystemTime::now() - Duration::from_secs(7200),
            this_update: SystemTime::now() - Duration::from_secs(7200),
            next_update: Some(SystemTime::now() - Duration::from_secs(3600)),
            nonce: None,
            raw_bytes: vec![],
        };
        cache.insert(serial2.clone(), expired_response);

        assert_eq!(cache.size(), 2);

        // Evict expired
        let evicted = cache.evict_expired();
        assert_eq!(evicted, 1);
        assert_eq!(cache.size(), 1);

        // Fresh response should still be there
        assert!(cache.get(&serial1).is_some());

        // Expired should be gone
        assert!(cache.get(&serial2).is_none());
    }

    #[test]
    fn test_ocsp_cache_clear() {
        let cache = OcspCache::new(10);

        // Insert multiple responses
        for i in 0..5 {
            let serial = vec![i];
            let response = create_test_response(Some(3600));
            cache.insert(serial, response);
        }

        assert_eq!(cache.size(), 5);

        // Clear cache
        cache.clear();
        assert_eq!(cache.size(), 0);
    }
}
