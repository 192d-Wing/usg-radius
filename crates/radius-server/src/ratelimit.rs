//! Rate limiting for RADIUS requests
//!
//! Implements token bucket rate limiting to prevent abuse and DoS attacks
//! (NIST SP 800-53 SC-5). Both transports admit traffic through one
//! [`RateLimiter`]:
//!
//! - **Request rate**: a per-source token bucket, then a global token bucket.
//!   A source over its own limit never drains the global bucket.
//! - **Concurrency**: [`RateLimiter::try_acquire_connection`] hands out an RAII
//!   [`ConnectionGuard`] per unit of work (a UDP request in flight, or an open
//!   RadSec TCP/TLS connection), capped per source IP.
//!
//! The per-source bucket map is bounded. A bucket that has refilled to
//! capacity carries no information (a new source starts with a full bucket),
//! so [`RateLimiter::sweep_idle`] removes exactly those, periodically and
//! inline when the map is at its cap. If the map is still full, a new source
//! is denied ([`RateLimitDecision::TrackerFull`]): admitting it untracked
//! would fail open on the per-source limit.

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// How often the background sweeper removes idle (full) buckets.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Minimum interval between two inline sweeps triggered by an insert that
/// finds the map at its cap, so a flood of new sources cannot make every
/// packet pay an O(n) scan.
const INLINE_SWEEP_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Default cap on the number of per-source buckets (about 6.5 MiB worst case).
pub const DEFAULT_MAX_TRACKED_SOURCES: usize = 65_536;

/// Requests dropped because the source exceeded its own rate.
pub static REQUESTS_DROPPED_PER_SOURCE_RATE: AtomicU64 = AtomicU64::new(0);
/// Requests dropped because the global rate was exceeded.
pub static REQUESTS_DROPPED_GLOBAL_RATE: AtomicU64 = AtomicU64::new(0);
/// Requests from a new source dropped because the bucket map was full.
pub static REQUESTS_DROPPED_TRACKER_FULL: AtomicU64 = AtomicU64::new(0);
/// UDP requests dropped because the source had too many in flight.
pub static REQUESTS_DROPPED_INFLIGHT: AtomicU64 = AtomicU64::new(0);
/// RadSec TCP connections refused at accept by the per-peer-IP cap.
pub static RADSEC_CONNECTIONS_REFUSED: AtomicU64 = AtomicU64::new(0);
/// RadSec TCP connections refused at accept by the global connection cap
/// (`radsec_max_connections`).
pub static RADSEC_CONNECTIONS_REFUSED_GLOBAL: AtomicU64 = AtomicU64::new(0);
/// RadSec handshakes that did not finish within the handshake timeout.
pub static RADSEC_HANDSHAKE_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
/// RadSec handshakes that failed with a TLS error (bad or revoked
/// certificate, no common parameters, non-TLS bytes, I/O error).
pub static RADSEC_HANDSHAKE_TLS_ERRORS: AtomicU64 = AtomicU64::new(0);
/// RadSec handshakes that completed with parameters outside the FIPS/PQ
/// allow-list and were closed.
pub static RADSEC_HANDSHAKE_FIPS_PARAMS: AtomicU64 = AtomicU64::new(0);
/// RadSec handshakes that completed without a client certificate.
pub static RADSEC_HANDSHAKE_NO_CLIENT_CERT: AtomicU64 = AtomicU64::new(0);
/// RadSec request frames admitted only after waiting for a token
/// (TCP backpressure instead of a discard).
pub static RADSEC_FRAMES_DELAYED: AtomicU64 = AtomicU64::new(0);
/// RadSec connections closed because a request frame could not be admitted
/// by the per-source or global rate limit within the backpressure bound.
pub static RADSEC_CLOSED_RATE_LIMIT: AtomicU64 = AtomicU64::new(0);
/// RadSec connections closed because the peer is a new source and the
/// rate limiter's source map was full.
pub static RADSEC_CLOSED_TRACKER_FULL: AtomicU64 = AtomicU64::new(0);
/// RadSec connections closed after the post-handshake idle timeout.
pub static RADSEC_CLOSED_IDLE: AtomicU64 = AtomicU64::new(0);
/// RadSec connections closed because a write to the peer (a response or a
/// server-originated CoA/Disconnect) did not complete within the write
/// timeout: the peer stopped reading.
pub static RADSEC_CLOSED_WRITE_TIMEOUT: AtomicU64 = AtomicU64::new(0);
/// RadSec connections closed because an Accounting-Request's record could
/// not be stored (no Accounting-Response): RFC 6613 §2.6.1 lets the NAS
/// resend it only on a new connection.
pub static RADSEC_CLOSED_ACCOUNTING_NOT_STORED: AtomicU64 = AtomicU64::new(0);
/// RadSec connections closed because the peer sent a packet for which RFC 6613
/// §2.6.4 requires it: malformed, or with an authenticator that is wrong.
pub static RADSEC_CLOSED_PROTOCOL_FAULT: AtomicU64 = AtomicU64::new(0);
/// Inline sweeps run because an insert found the bucket map at its cap.
pub static RATE_LIMIT_INLINE_SWEEPS: AtomicU64 = AtomicU64::new(0);
/// Number of tracked sources as of the last sweep (gauge).
pub static RATE_LIMIT_TRACKED_SOURCES: AtomicUsize = AtomicUsize::new(0);

/// Rate limiter bucket for a single client or global limit
#[derive(Debug, Clone)]
struct Bucket {
    /// Number of tokens currently available
    tokens: f64,
    /// Maximum tokens the bucket can hold
    capacity: f64,
    /// Tokens added per second
    refill_rate: f64,
    /// Last time tokens were added
    last_refill: Instant,
}

impl Bucket {
    /// Create a new (full) bucket
    fn new(capacity: f64, refill_rate: f64) -> Self {
        Self::new_at(capacity, refill_rate, Instant::now())
    }

    fn new_at(capacity: f64, refill_rate: f64, now: Instant) -> Self {
        Bucket {
            tokens: capacity,
            capacity,
            refill_rate,
            last_refill: now,
        }
    }

    /// Try to consume a token from the bucket
    ///
    /// Returns true if a token was available and consumed, false otherwise.
    #[cfg(test)]
    fn try_consume(&mut self) -> bool {
        self.try_consume_at(Instant::now())
    }

    /// [`Bucket::try_consume`] at an explicit time. A `now` earlier than the
    /// last refill adds nothing and does not move the refill mark backwards.
    fn try_consume_at(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.capacity);
        if now > self.last_refill {
            self.last_refill = now;
        }

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether the bucket will have refilled to capacity at `now`. Such a
    /// bucket is indistinguishable from a missing one, so removing it changes
    /// no rate decision.
    fn is_full_at(&self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens + elapsed * self.refill_rate >= self.capacity
    }

    /// Time until one token is available at `now`, without consuming it:
    /// zero if one is available, `None` if one never will be (a capacity
    /// below one token, or no refill).
    fn time_to_token_at(&self, now: Instant) -> Option<Duration> {
        if self.capacity < 1.0 {
            return None;
        }
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        let available = (self.tokens + elapsed * self.refill_rate).min(self.capacity);
        if available >= 1.0 {
            return Some(Duration::ZERO);
        }
        if self.refill_rate <= 0.0 {
            return None;
        }
        Duration::try_from_secs_f64((1.0 - available) / self.refill_rate).ok()
    }

    /// Get current token count
    fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// Rate limiter configuration
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum requests per second per client (0 = unlimited)
    pub per_client_rps: u32,
    /// Burst capacity per client (allows temporary spikes)
    pub per_client_burst: u32,
    /// Maximum requests per second globally (0 = unlimited)
    pub global_rps: u32,
    /// Global burst capacity
    pub global_burst: u32,
    /// Maximum concurrent units of work per source IP (0 = unlimited):
    /// UDP requests in flight, or open RadSec TCP/TLS connections counted
    /// from accept.
    pub max_concurrent_connections: u32,
    /// Maximum number of source IPs with a per-source bucket. New sources
    /// beyond it are denied until idle buckets are swept. Values below 1 are
    /// treated as 1.
    pub max_tracked_sources: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            per_client_rps: 100,             // 100 requests/sec per client
            per_client_burst: 200,           // Allow bursts up to 200
            global_rps: 1000,                // 1000 requests/sec globally
            global_burst: 2000,              // Allow bursts up to 2000
            max_concurrent_connections: 100, // 100 concurrent units of work per source IP
            max_tracked_sources: DEFAULT_MAX_TRACKED_SOURCES,
        }
    }
}

/// Outcome of [`RateLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Within every limit.
    Allowed,
    /// The source exceeded its own rate.
    PerSource,
    /// The global rate was exceeded.
    Global,
    /// A new source could not be tracked because the bucket map is full.
    TrackerFull,
}

impl RateLimitDecision {
    /// Metric / audit label for a denial (`"allowed"` for [`Self::Allowed`]).
    pub fn reason_label(self) -> &'static str {
        match self {
            RateLimitDecision::Allowed => "allowed",
            RateLimitDecision::PerSource => "per_source_rate",
            RateLimitDecision::Global => "global_rate",
            RateLimitDecision::TrackerFull => "tracker_full",
        }
    }
}

/// A held concurrency slot for one source IP. Dropping it releases the slot
/// (on normal return, `?` early return, and panic unwind alike), so no code
/// path can leak one.
pub struct ConnectionGuard {
    /// `None` when concurrency is unlimited (nothing is tracked).
    trackers: Option<Arc<DashMap<IpAddr, u32>>>,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let Some(trackers) = self.trackers.take() else {
            return;
        };
        // The entry exists only while a guard for it is alive, so the map is
        // bounded by live requests / connections and needs no sweep.
        if let Entry::Occupied(mut o) = trackers.entry(self.ip) {
            let n = o.get().saturating_sub(1);
            if n == 0 {
                o.remove();
            } else {
                *o.get_mut() = n;
            }
        }
    }
}

impl std::fmt::Debug for ConnectionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionGuard")
            .field("ip", &self.ip)
            .field("tracked", &self.trackers.is_some())
            .finish()
    }
}

/// Token bucket rate limiter
///
/// Per-source and global token buckets with a bounded source map, plus
/// per-source concurrency slots. See the module documentation.
pub struct RateLimiter {
    /// Per-client rate limit buckets
    client_buckets: DashMap<IpAddr, Bucket>,
    /// Entries reserved in `client_buckets`; reserved under the shard lock on
    /// insert and released on removal, so it never exceeds the cap.
    tracked: AtomicUsize,
    /// Global rate limit bucket
    global_bucket: Option<tokio::sync::Mutex<Bucket>>,
    /// Per-client concurrency counts (entries live only while a guard does)
    connection_trackers: Arc<DashMap<IpAddr, u32>>,
    /// When the last inline (at-capacity) sweep ran.
    last_inline_sweep: std::sync::Mutex<Option<Instant>>,
    /// Configuration
    config: RateLimitConfig,
}

impl RateLimiter {
    /// Create a new rate limiter
    pub fn new(mut config: RateLimitConfig) -> Self {
        config.max_tracked_sources = config.max_tracked_sources.max(1);
        // Create global bucket if global rate limiting is enabled
        let global_bucket = if config.global_rps > 0 {
            Some(tokio::sync::Mutex::new(Bucket::new(
                config.global_burst as f64,
                config.global_rps as f64,
            )))
        } else {
            None
        };

        RateLimiter {
            client_buckets: DashMap::new(),
            tracked: AtomicUsize::new(0),
            global_bucket,
            connection_trackers: Arc::new(DashMap::new()),
            last_inline_sweep: std::sync::Mutex::new(None),
            config,
        }
    }

    /// Check if a request from the given IP should be allowed
    ///
    /// Returns true if the request is within rate limits, false otherwise.
    pub async fn check_rate_limit(&self, client_ip: IpAddr) -> bool {
        self.check(client_ip).await == RateLimitDecision::Allowed
    }

    /// Admit or deny one request from `client_ip` against the per-source and
    /// global buckets.
    pub async fn check(&self, client_ip: IpAddr) -> RateLimitDecision {
        self.check_at(client_ip, Instant::now()).await
    }

    async fn check_at(&self, ip: IpAddr, now: Instant) -> RateLimitDecision {
        if self.config.per_client_rps == 0 {
            return self.global_decision(now).await;
        }

        // Known source: its own bucket first, so a source over its own limit
        // never drains the global bucket. The shard guard is dropped at the
        // end of this statement, before any `.await`.
        let existing = self
            .client_buckets
            .get_mut(&ip)
            .map(|mut b| b.try_consume_at(now));
        match existing {
            Some(false) => return RateLimitDecision::PerSource,
            Some(true) => return self.global_decision(now).await,
            None => {}
        }

        // New source. Reserve a map slot first, so a source denied for a
        // full map spends no global token (a flood of new sources at the cap
        // cannot drain the budget of tracked NASes). The reservation is
        // released if the global token is refused or another task inserts
        // the same source first, so the cap stays exact and fails closed.
        let cap = self.config.max_tracked_sources;
        if self.tracked.load(Ordering::Acquire) >= cap {
            // No shard guard is held here.
            self.maybe_sweep_at_capacity(now);
        }
        // (A CAS loop rather than `fetch_update`, which newer toolchains
        // deprecate in favour of an API the MSRV lacks.)
        let mut n = self.tracked.load(Ordering::Acquire);
        loop {
            if n >= cap {
                return RateLimitDecision::TrackerFull;
            }
            match self
                .tracked
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(current) => n = current,
            }
        }

        // Then the global token, before any state is created (a new
        // source's own bucket would be full, so the order gives the same
        // decision). This caps map growth by the global rate.
        let global = self.global_decision(now).await;
        if global != RateLimitDecision::Allowed {
            self.tracked.fetch_sub(1, Ordering::AcqRel);
            return global;
        }

        match self.client_buckets.entry(ip) {
            // Raced with another task inserting the same source: it holds
            // the slot, so give ours back. The global token is already taken.
            Entry::Occupied(mut o) => {
                self.tracked.fetch_sub(1, Ordering::AcqRel);
                if o.get_mut().try_consume_at(now) {
                    RateLimitDecision::Allowed
                } else {
                    RateLimitDecision::PerSource
                }
            }
            // The reserved slot now backs this entry.
            Entry::Vacant(v) => {
                let mut bucket = Bucket::new_at(
                    self.config.per_client_burst as f64,
                    self.config.per_client_rps as f64,
                    now,
                );
                let allowed = bucket.try_consume_at(now);
                v.insert(bucket);
                if allowed {
                    RateLimitDecision::Allowed
                } else {
                    RateLimitDecision::PerSource
                }
            }
        }
    }

    /// How long until [`Self::check`] could next admit a request from
    /// `client_ip`, without consuming any token: the longer of the
    /// per-source and global waits. `None` if no token will ever be
    /// available (a zero burst). The RadSec listener uses it to apply TCP
    /// backpressure instead of discarding a frame. Under contention the
    /// token may be taken by another request first, so callers re-check.
    pub async fn time_until_admissible(&self, client_ip: IpAddr) -> Option<Duration> {
        self.time_until_admissible_at(client_ip, Instant::now())
            .await
    }

    async fn time_until_admissible_at(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let per_source = if self.config.per_client_rps == 0 {
            Some(Duration::ZERO)
        } else {
            // The shard guard is dropped at the end of this statement,
            // before the global lock is awaited.
            let tracked = self
                .client_buckets
                .get(&ip)
                .map(|b| b.time_to_token_at(now));
            // An untracked source would start with a full bucket.
            tracked.unwrap_or_else(|| {
                Bucket::new_at(
                    self.config.per_client_burst as f64,
                    self.config.per_client_rps as f64,
                    now,
                )
                .time_to_token_at(now)
            })
        }?;
        let global = match self.global_bucket {
            Some(ref global) => global.lock().await.time_to_token_at(now)?,
            None => Duration::ZERO,
        };
        Some(per_source.max(global))
    }

    /// Take one global token (`Allowed` when global limiting is off).
    async fn global_decision(&self, now: Instant) -> RateLimitDecision {
        match self.global_bucket {
            Some(ref global) => {
                if global.lock().await.try_consume_at(now) {
                    RateLimitDecision::Allowed
                } else {
                    RateLimitDecision::Global
                }
            }
            None => RateLimitDecision::Allowed,
        }
    }

    /// Run [`Self::sweep_idle`] inline, at most once per
    /// `INLINE_SWEEP_MIN_INTERVAL`; skipped while another task holds the lock.
    fn maybe_sweep_at_capacity(&self, now: Instant) {
        let Ok(mut last) = self.last_inline_sweep.try_lock() else {
            return;
        };
        let due = match *last {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= INLINE_SWEEP_MIN_INTERVAL,
        };
        if due {
            *last = Some(now);
            drop(last);
            RATE_LIMIT_INLINE_SWEEPS.fetch_add(1, Ordering::Relaxed);
            self.sweep_idle_at(now);
        }
    }

    /// Remove every bucket that has refilled to capacity. Such a bucket is
    /// indistinguishable from a missing one, so no rate decision changes.
    /// Returns the number removed.
    pub fn sweep_idle(&self) -> usize {
        self.sweep_idle_at(Instant::now())
    }

    fn sweep_idle_at(&self, now: Instant) -> usize {
        let mut removed = 0usize;
        self.client_buckets.retain(|_, b| {
            let keep = !b.is_full_at(now);
            if !keep {
                removed += 1;
                self.tracked.fetch_sub(1, Ordering::AcqRel);
            }
            keep
        });
        RATE_LIMIT_TRACKED_SOURCES.store(self.client_buckets.len(), Ordering::Relaxed);
        removed
    }

    /// Spawn a task that runs [`Self::sweep_idle`] every `period`. It holds
    /// only a weak reference and ends once the limiter is dropped.
    pub fn spawn_sweeper(self: &Arc<Self>, period: Duration) -> tokio::task::JoinHandle<()> {
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick completes immediately.
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(limiter) = weak.upgrade() else {
                    return;
                };
                limiter.sweep_idle();
            }
        })
    }

    /// Get statistics for a specific client
    pub fn get_client_stats(&self, client_ip: IpAddr) -> Option<ClientStats> {
        self.client_buckets.get(&client_ip).map(|entry| {
            let bucket = entry.value();
            ClientStats {
                current_tokens: bucket.tokens(),
                capacity: bucket.capacity,
                refill_rate: bucket.refill_rate,
            }
        })
    }

    /// Get global rate limiter statistics
    ///
    /// Note: This method requires async access to read current token count.
    /// Use try_get_global_stats_sync() for a non-blocking alternative.
    pub async fn get_global_stats(&self) -> Option<GlobalStats> {
        if let Some(ref global_bucket) = self.global_bucket {
            let bucket = global_bucket.lock().await;
            Some(GlobalStats {
                enabled: true,
                current_tokens: bucket.tokens(),
                capacity: self.config.global_burst as f64,
                refill_rate: self.config.global_rps as f64,
            })
        } else {
            None
        }
    }

    /// Try to get global rate limiter statistics without blocking
    ///
    /// Returns basic stats without current token count to avoid async lock contention.
    /// Use this in performance-critical paths where you don't need exact token counts.
    pub fn try_get_global_stats_sync(&self) -> Option<GlobalStatsBasic> {
        if self.global_bucket.is_some() {
            Some(GlobalStatsBasic {
                enabled: true,
                capacity: self.config.global_burst as f64,
                refill_rate: self.config.global_rps as f64,
            })
        } else {
            None
        }
    }

    /// Take a concurrency slot for `client_ip`, or `None` if it already holds
    /// `max_concurrent_connections`. The slot is released when the returned
    /// guard is dropped. With a limit of 0 the guard is inert (unlimited).
    pub fn try_acquire_connection(&self, client_ip: IpAddr) -> Option<ConnectionGuard> {
        let max = self.config.max_concurrent_connections;
        if max == 0 {
            return Some(ConnectionGuard {
                trackers: None,
                ip: client_ip,
            });
        }

        let acquired = match self.connection_trackers.entry(client_ip) {
            Entry::Occupied(mut o) => {
                if *o.get() >= max {
                    false
                } else {
                    *o.get_mut() += 1;
                    true
                }
            }
            Entry::Vacant(v) => {
                v.insert(1);
                true
            }
        };
        // The entry guard is released above; the new guard may be dropped
        // (and re-lock the shard) safely from here on.
        acquired.then(|| ConnectionGuard {
            trackers: Some(Arc::clone(&self.connection_trackers)),
            ip: client_ip,
        })
    }

    /// Get current connection count for a client
    pub fn get_connection_count(&self, client_ip: IpAddr) -> u32 {
        self.connection_trackers
            .get(&client_ip)
            .map(|entry| *entry.value())
            .unwrap_or(0)
    }

    /// Remove client buckets whose last refill is older than `max_age`.
    ///
    /// Unlike [`Self::sweep_idle`] this can drop a bucket that has not
    /// refilled, which resets that source's limit, so it is test-only; the
    /// server uses `sweep_idle`.
    #[cfg(test)]
    pub(crate) fn cleanup_old_buckets(&self, max_age: Duration) {
        let now = Instant::now();
        self.client_buckets.retain(|_, b| {
            let keep = now.saturating_duration_since(b.last_refill) <= max_age;
            if !keep {
                self.tracked.fetch_sub(1, Ordering::AcqRel);
            }
            keep
        });
        RATE_LIMIT_TRACKED_SOURCES.store(self.client_buckets.len(), Ordering::Relaxed);
    }

    /// The limits in force.
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Get the number of tracked clients
    pub fn client_count(&self) -> usize {
        self.client_buckets.len()
    }

    /// Reserved-slot count, for the cap invariant tests.
    #[cfg(test)]
    pub(crate) fn tracked_count(&self) -> usize {
        self.tracked.load(Ordering::Acquire)
    }

    /// Drop `ip`'s bucket. Equivalent to the bucket having refilled (a new
    /// source starts full), so tests use it instead of sleeping for a refill.
    #[cfg(test)]
    pub(crate) fn forget_source(&self, ip: IpAddr) {
        if self.client_buckets.remove(&ip).is_some() {
            self.tracked.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Get comprehensive rate limiter statistics
    ///
    /// This provides a snapshot of the rate limiter state including:
    /// - Number of tracked clients
    /// - Total active connections across all clients
    /// - Configuration settings
    pub fn get_stats(&self) -> RateLimiterStats {
        // Count total active connections
        let active_connections: usize = self
            .connection_trackers
            .iter()
            .map(|entry| *entry.value() as usize)
            .sum();

        RateLimiterStats {
            tracked_clients: self.client_buckets.len(),
            active_connections,
            per_client_config: ClientRateLimitConfig {
                rps: self.config.per_client_rps,
                burst: self.config.per_client_burst,
                max_connections: self.config.max_concurrent_connections,
            },
            global_config: GlobalRateLimitConfig {
                enabled: self.global_bucket.is_some(),
                rps: self.config.global_rps,
                burst: self.config.global_burst,
            },
        }
    }

    /// Get list of all tracked client IPs
    ///
    /// Useful for monitoring and debugging rate limit state.
    pub fn get_tracked_clients(&self) -> Vec<IpAddr> {
        self.client_buckets
            .iter()
            .map(|entry| *entry.key())
            .collect()
    }

    /// Get detailed statistics for all tracked clients
    ///
    /// Returns a map of IP addresses to their current rate limit stats.
    /// This can be expensive for many clients, use sparingly.
    pub fn get_all_client_stats(&self) -> Vec<(IpAddr, ClientStats)> {
        self.client_buckets
            .iter()
            .map(|entry| {
                let ip = *entry.key();
                let bucket = entry.value();
                let stats = ClientStats {
                    current_tokens: bucket.tokens(),
                    capacity: bucket.capacity,
                    refill_rate: bucket.refill_rate,
                };
                (ip, stats)
            })
            .collect()
    }
}

/// Client rate limit statistics
#[derive(Debug, Clone)]
pub struct ClientStats {
    pub current_tokens: f64,
    pub capacity: f64,
    pub refill_rate: f64,
}

/// Global rate limit statistics (with current token count)
#[derive(Debug, Clone)]
pub struct GlobalStats {
    pub enabled: bool,
    pub current_tokens: f64,
    pub capacity: f64,
    pub refill_rate: f64,
}

/// Basic global rate limit statistics (without current token count)
#[derive(Debug, Clone)]
pub struct GlobalStatsBasic {
    pub enabled: bool,
    pub capacity: f64,
    pub refill_rate: f64,
}

/// Comprehensive rate limiter statistics
#[derive(Debug, Clone)]
pub struct RateLimiterStats {
    pub tracked_clients: usize,
    pub active_connections: usize,
    pub per_client_config: ClientRateLimitConfig,
    pub global_config: GlobalRateLimitConfig,
}

/// Per-client rate limit configuration
#[derive(Debug, Clone)]
pub struct ClientRateLimitConfig {
    pub rps: u32,
    pub burst: u32,
    pub max_connections: u32,
}

/// Global rate limit configuration
#[derive(Debug, Clone)]
pub struct GlobalRateLimitConfig {
    pub enabled: bool,
    pub rps: u32,
    pub burst: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::thread;

    fn cfg(per_rps: u32, per_burst: u32, g_rps: u32, g_burst: u32) -> RateLimitConfig {
        RateLimitConfig {
            per_client_rps: per_rps,
            per_client_burst: per_burst,
            global_rps: g_rps,
            global_burst: g_burst,
            max_concurrent_connections: 0,
            max_tracked_sources: DEFAULT_MAX_TRACKED_SOURCES,
        }
    }

    /// The `n`th distinct test source: IPv4 for even `n`, IPv6 for odd.
    fn source(n: u32) -> IpAddr {
        if n.is_multiple_of(2) {
            IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | n))
        } else {
            IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_0000_0000_0000_0000_0000_0000u128 | n as u128,
            ))
        }
    }

    #[test]
    fn test_bucket_creation() {
        let bucket = Bucket::new(100.0, 10.0);
        assert_eq!(bucket.capacity, 100.0);
        assert_eq!(bucket.refill_rate, 10.0);
        assert_eq!(bucket.tokens, 100.0);
    }

    #[test]
    fn test_bucket_consume() {
        let mut bucket = Bucket::new(10.0, 1.0);
        assert!(bucket.try_consume());
        assert!((bucket.tokens() - 9.0).abs() < 0.1); // Allow for time-based refill
        assert!(bucket.try_consume());
        assert!((bucket.tokens() - 8.0).abs() < 0.1); // Allow for time-based refill
    }

    #[test]
    fn test_bucket_empty() {
        let mut bucket = Bucket::new(2.0, 1.0);
        assert!(bucket.try_consume());
        assert!(bucket.try_consume());
        assert!(!bucket.try_consume()); // Should fail - bucket empty
    }

    #[test]
    fn test_bucket_refill() {
        let mut bucket = Bucket::new(10.0, 10.0); // 10 tokens/sec
        bucket.try_consume();
        assert!(bucket.tokens() >= 8.9 && bucket.tokens() <= 9.1);

        // Wait 100ms = 0.1 sec = 1 token
        thread::sleep(Duration::from_millis(110));

        bucket.try_consume();
        // Should have refilled ~1 token, so should have ~9 tokens after consuming
        assert!(bucket.tokens() >= 8.5 && bucket.tokens() <= 9.5);
    }

    #[test]
    fn test_bucket_max_capacity() {
        let t0 = Instant::now();
        let mut bucket = Bucket::new_at(10.0, 100.0, t0);
        // Far more than enough time to overfill: still capped.
        bucket.try_consume_at(t0 + Duration::from_secs(60));
        assert!(bucket.tokens() <= 10.0);
    }

    #[test]
    fn bucket_is_full_at_accounts_for_refill() {
        let t0 = Instant::now();
        let mut bucket = Bucket::new_at(2.0, 10.0, t0);
        assert!(bucket.is_full_at(t0));
        assert!(bucket.try_consume_at(t0));
        assert!(!bucket.is_full_at(t0));
        assert!(!bucket.is_full_at(t0 + Duration::from_millis(50)));
        assert!(bucket.is_full_at(t0 + Duration::from_millis(100)));
    }

    #[tokio::test]
    async fn test_rate_limiter_per_client() {
        let limiter = RateLimiter::new(cfg(10, 5, 0, 0));
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        // Should allow 5 requests (burst capacity)
        for _ in 0..5 {
            assert!(limiter.check_rate_limit(ip).await);
        }

        // 6th request should be denied
        assert_eq!(limiter.check(ip).await, RateLimitDecision::PerSource);
    }

    #[tokio::test]
    async fn test_rate_limiter_different_clients() {
        let limiter = RateLimiter::new(cfg(10, 2, 0, 0));
        let ip1: IpAddr = "192.168.1.1".parse().unwrap();
        let ip2: IpAddr = "192.168.1.2".parse().unwrap();

        // Each client should have independent limits
        assert!(limiter.check_rate_limit(ip1).await);
        assert!(limiter.check_rate_limit(ip1).await);
        assert!(!limiter.check_rate_limit(ip1).await); // ip1 exhausted

        assert!(limiter.check_rate_limit(ip2).await);
        assert!(limiter.check_rate_limit(ip2).await);
        assert!(!limiter.check_rate_limit(ip2).await); // ip2 exhausted
    }

    #[tokio::test]
    async fn test_rate_limiter_global() {
        let limiter = RateLimiter::new(cfg(100, 100, 10, 3));
        let ip1: IpAddr = "192.168.1.1".parse().unwrap();
        let ip2: IpAddr = "192.168.1.2".parse().unwrap();

        // Global limit should apply across all clients
        assert!(limiter.check_rate_limit(ip1).await);
        assert!(limiter.check_rate_limit(ip2).await);
        assert!(limiter.check_rate_limit(ip1).await);

        // 4th request should hit global limit
        assert_eq!(limiter.check(ip2).await, RateLimitDecision::Global);
    }

    #[tokio::test]
    async fn test_rate_limiter_no_limits() {
        let limiter = RateLimiter::new(cfg(0, 0, 0, 0));
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        // Should allow unlimited requests
        for _ in 0..100 {
            assert!(limiter.check_rate_limit(ip).await);
        }
        // Nothing is tracked when per-source limiting is off.
        assert_eq!(limiter.client_count(), 0);
    }

    #[test]
    fn test_rate_limiter_client_stats() {
        let limiter = RateLimiter::new(cfg(10, 20, 0, 0));
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        // Before any requests
        assert!(limiter.get_client_stats(ip).is_none());

        // After a request (using tokio::runtime::Runtime for sync test)
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            limiter.check_rate_limit(ip).await;
        });

        // Should have stats now
        let stats = limiter.get_client_stats(ip).unwrap();
        assert_eq!(stats.capacity, 20.0);
        assert_eq!(stats.refill_rate, 10.0);
        assert!(stats.current_tokens < 20.0); // One consumed
    }

    #[test]
    fn test_rate_limiter_cleanup() {
        let config = RateLimitConfig::default();
        let limiter = RateLimiter::new(config);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let ip1: IpAddr = "192.168.1.1".parse().unwrap();
            let ip2: IpAddr = "192.168.1.2".parse().unwrap();

            limiter.check_rate_limit(ip1).await;
            limiter.check_rate_limit(ip2).await;

            assert_eq!(limiter.client_count(), 2);

            // Cleanup should remove nothing (buckets are fresh)
            limiter.cleanup_old_buckets(Duration::from_secs(60));
            assert_eq!(limiter.client_count(), 2);
            assert_eq!(limiter.tracked_count(), 2);

            // Cleanup with 0 duration removes every bucket older than now
            thread::sleep(Duration::from_millis(2));
            limiter.cleanup_old_buckets(Duration::from_secs(0));
            assert_eq!(limiter.client_count(), 0);
            assert_eq!(limiter.tracked_count(), 0);
        });
    }

    // --- Bounded source map ---

    #[tokio::test]
    async fn cap_bounds_map_under_many_sources() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 1_000,
            ..cfg(1, 1, 0, 0)
        });
        let t0 = Instant::now();
        for n in 0..10_000u32 {
            let d = limiter.check_at(source(n), t0).await;
            if n < 1_000 {
                assert_eq!(d, RateLimitDecision::Allowed, "source {n}");
            } else {
                // Every tracked bucket is drained at t0, so nothing sweeps.
                assert_eq!(d, RateLimitDecision::TrackerFull, "source {n}");
            }
        }
        assert!(limiter.client_count() <= 1_000);
        assert_eq!(limiter.tracked_count(), limiter.client_count());
    }

    #[test]
    fn cap_holds_under_concurrent_inserts() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .build()
            .unwrap();
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 500,
            // A long refill period: no bucket becomes full (sweepable)
            // during the test, so the cap is what bounds the map.
            ..cfg(1, 2, 0, 0)
        }));
        rt.block_on(async {
            let mut tasks = Vec::new();
            for t in 0..16u32 {
                let limiter = Arc::clone(&limiter);
                tasks.push(tokio::spawn(async move {
                    for i in 0..2_000u32 {
                        limiter.check(source(t * 2_000 + i)).await;
                    }
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });
        assert!(limiter.client_count() <= 500);
        assert_eq!(limiter.tracked_count(), limiter.client_count());
    }

    #[tokio::test]
    async fn sweep_removes_only_full_buckets() {
        let limiter = RateLimiter::new(cfg(1000, 1, 0, 0));
        let a = source(0);
        let t0 = Instant::now();
        assert_eq!(limiter.check_at(a, t0).await, RateLimitDecision::Allowed);
        // A drained its burst; it has not refilled at t0.
        assert_eq!(limiter.sweep_idle_at(t0), 0);
        assert_eq!(limiter.client_count(), 1);
        assert_eq!(limiter.tracked_count(), 1);
        // 1000 rps refills one token in 1 ms.
        assert_eq!(limiter.sweep_idle_at(t0 + Duration::from_millis(5)), 1);
        assert_eq!(limiter.client_count(), 0);
        assert_eq!(limiter.tracked_count(), 0);
    }

    #[tokio::test]
    async fn inline_sweep_at_capacity_admits_new_source() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 3,
            ..cfg(1000, 1, 0, 0)
        });
        let t0 = Instant::now();
        for n in 0..3 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Allowed
            );
        }
        assert_eq!(
            limiter.check_at(source(3), t0).await,
            RateLimitDecision::TrackerFull,
            "nothing is sweepable at t0"
        );
        let before = RATE_LIMIT_INLINE_SWEEPS.load(Ordering::Relaxed);
        // 1 s later (the throttle interval) every bucket has refilled.
        let t1 = t0 + INLINE_SWEEP_MIN_INTERVAL;
        assert_eq!(
            limiter.check_at(source(3), t1).await,
            RateLimitDecision::Allowed
        );
        assert!(RATE_LIMIT_INLINE_SWEEPS.load(Ordering::Relaxed) > before);
        assert_eq!(limiter.client_count(), 1);
        assert_eq!(limiter.tracked_count(), 1);
    }

    #[tokio::test]
    async fn inline_sweep_is_throttled() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 2,
            ..cfg(1000, 1, 0, 0)
        });
        let t0 = Instant::now();
        assert_eq!(
            limiter.check_at(source(0), t0).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at(source(1), t0).await,
            RateLimitDecision::Allowed
        );
        // First at-cap miss: the sweep runs (finds nothing full at t0).
        assert_eq!(
            limiter.check_at(source(2), t0).await,
            RateLimitDecision::TrackerFull
        );
        let first = *limiter.last_inline_sweep.lock().unwrap();
        assert_eq!(first, Some(t0));
        // Second miss 500 ms later: the buckets have refilled, but the sweep
        // is throttled, so the new source is still refused.
        let t_half = t0 + Duration::from_millis(500);
        assert_eq!(
            limiter.check_at(source(3), t_half).await,
            RateLimitDecision::TrackerFull
        );
        assert_eq!(*limiter.last_inline_sweep.lock().unwrap(), Some(t0));
        assert_eq!(limiter.client_count(), 2);
    }

    #[tokio::test]
    async fn new_source_needs_global_token() {
        let limiter = RateLimiter::new(cfg(10, 10, 1, 1));
        let t0 = Instant::now();
        assert_eq!(
            limiter.check_at(source(0), t0).await,
            RateLimitDecision::Allowed
        );
        for n in 1..26 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Global
            );
        }
        assert_eq!(limiter.client_count(), 1);
    }

    #[tokio::test]
    async fn over_limit_source_does_not_drain_global() {
        let limiter = RateLimiter::new(cfg(1, 1, 1, 10));
        let t0 = Instant::now();
        let a = source(0);
        let mut allowed = 0;
        let mut per_source = 0;
        for _ in 0..100 {
            match limiter.check_at(a, t0).await {
                RateLimitDecision::Allowed => allowed += 1,
                RateLimitDecision::PerSource => per_source += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!((allowed, per_source), (1, 99));
        // Nine global tokens remain for other sources.
        for n in 1..10 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Allowed,
                "source {n}"
            );
        }
        assert_eq!(
            limiter.check_at(source(10), t0).await,
            RateLimitDecision::Global
        );
    }

    #[test]
    fn decision_labels() {
        assert_eq!(
            RateLimitDecision::PerSource.reason_label(),
            "per_source_rate"
        );
        assert_eq!(RateLimitDecision::Global.reason_label(), "global_rate");
        assert_eq!(
            RateLimitDecision::TrackerFull.reason_label(),
            "tracker_full"
        );
    }

    #[test]
    fn zero_cap_is_raised_to_one() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 0,
            ..cfg(1, 1, 0, 0)
        });
        assert_eq!(limiter.config.max_tracked_sources, 1);
    }

    // --- Concurrency slots ---

    #[test]
    fn connection_guard_limits_and_releases() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: 2,
            ..cfg(10, 10, 0, 0)
        });
        let ip = source(0);
        let g1 = limiter.try_acquire_connection(ip).expect("first slot");
        let g2 = limiter.try_acquire_connection(ip).expect("second slot");
        assert!(limiter.try_acquire_connection(ip).is_none());
        assert_eq!(limiter.get_connection_count(ip), 2);
        // Another source is independent.
        assert!(limiter.try_acquire_connection(source(1)).is_some());

        drop(g1);
        assert_eq!(limiter.get_connection_count(ip), 1);
        let g3 = limiter.try_acquire_connection(ip).expect("slot freed");
        drop(g2);
        drop(g3);
        assert_eq!(limiter.get_connection_count(ip), 0);
        assert!(limiter.connection_trackers.is_empty());
        assert_eq!(limiter.get_stats().active_connections, 0);
    }

    #[tokio::test]
    async fn guard_released_on_panic_and_error() {
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: 1,
            ..cfg(10, 10, 0, 0)
        }));
        let ip = source(0);

        let l = Arc::clone(&limiter);
        let res = tokio::spawn(async move {
            let _guard = l.try_acquire_connection(ip).unwrap();
            assert_eq!(l.get_connection_count(ip), 1);
            panic!("handler panicked while holding the slot");
        })
        .await;
        assert!(res.unwrap_err().is_panic());
        assert_eq!(limiter.get_connection_count(ip), 0);
        assert!(limiter.connection_trackers.is_empty());

        fn failing(l: &RateLimiter, ip: IpAddr) -> Result<(), &'static str> {
            let _guard = l.try_acquire_connection(ip).ok_or("refused")?;
            Err("processing failed")
        }
        assert_eq!(failing(&limiter, ip), Err("processing failed"));
        assert_eq!(limiter.get_connection_count(ip), 0);
        assert!(limiter.connection_trackers.is_empty());
    }

    #[test]
    fn zero_limit_means_unlimited_connections() {
        let limiter = RateLimiter::new(cfg(10, 10, 0, 0));
        let ip = source(0);
        let guards: Vec<_> = (0..1_000)
            .map(|_| limiter.try_acquire_connection(ip).expect("unlimited"))
            .collect();
        assert_eq!(guards.len(), 1_000);
        assert!(limiter.connection_trackers.is_empty());
        assert_eq!(limiter.get_connection_count(ip), 0);
    }

    #[test]
    fn connection_guard_debug_shows_only_ip() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: 1,
            ..cfg(10, 10, 0, 0)
        });
        let g = limiter.try_acquire_connection(source(0)).unwrap();
        let s = format!("{g:?}");
        assert!(s.contains("10.0.0.0"));
        assert!(s.contains("tracked: true"));
    }

    // --- QA: boundaries, fail-secure, concurrency ---

    /// Cap = 1: the single tracked source keeps being served (and limited);
    /// every other new source is denied without creating state.
    #[tokio::test]
    async fn qa_cap_of_one_serves_tracked_source_and_denies_others() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 1,
            ..cfg(1, 3, 0, 0)
        });
        let t0 = Instant::now();
        let a = source(0);
        assert_eq!(limiter.check_at(a, t0).await, RateLimitDecision::Allowed);
        for n in 1..50 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::TrackerFull,
                "source {n}"
            );
        }
        // The tracked source is unaffected by the full map: its own burst
        // (3) still applies, then its own per-source limit.
        assert_eq!(limiter.check_at(a, t0).await, RateLimitDecision::Allowed);
        assert_eq!(limiter.check_at(a, t0).await, RateLimitDecision::Allowed);
        assert_eq!(limiter.check_at(a, t0).await, RateLimitDecision::PerSource);
        assert_eq!(limiter.client_count(), 1);
        assert_eq!(limiter.tracked_count(), 1);
        assert_eq!(limiter.get_tracked_clients(), vec![a]);
    }

    /// The cap is reached exactly (not one below, not one above), and freeing
    /// exactly one slot admits exactly one new source.
    #[tokio::test]
    async fn qa_cap_exactly_reached_then_one_slot_freed() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 3,
            ..cfg(1, 1, 0, 0)
        });
        let t0 = Instant::now();
        for n in 0..3 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Allowed,
                "source {n} fits under the cap"
            );
        }
        assert_eq!(limiter.tracked_count(), 3);
        assert_eq!(
            limiter.check_at(source(3), t0).await,
            RateLimitDecision::TrackerFull
        );
        limiter.forget_source(source(1));
        assert_eq!(limiter.tracked_count(), 2);
        assert_eq!(
            limiter.check_at(source(3), t0).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at(source(4), t0).await,
            RateLimitDecision::TrackerFull
        );
        assert_eq!(limiter.client_count(), 3);
        assert_eq!(limiter.tracked_count(), 3);
    }

    /// `per_client_rps = 0`: per-source limiting is off, so no bucket is ever
    /// created (the map cannot grow), but the global limit still applies.
    #[tokio::test]
    async fn qa_per_client_rps_zero_is_global_only_and_tracks_nothing() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 1,
            ..cfg(0, 5, 1, 3)
        });
        let t0 = Instant::now();
        for n in 0..3 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Allowed
            );
        }
        for n in 3..20 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Global
            );
        }
        assert_eq!(limiter.client_count(), 0);
        assert_eq!(limiter.tracked_count(), 0);
    }

    /// `global_rps = 0`: no global bucket, so only the per-source limit (and
    /// the cap) apply, regardless of `global_burst`.
    #[tokio::test]
    async fn qa_global_rps_zero_disables_global_limit() {
        let limiter = RateLimiter::new(cfg(1, 1, 0, 1));
        assert!(limiter.get_global_stats().await.is_none());
        assert!(limiter.try_get_global_stats_sync().is_none());
        assert!(!limiter.get_stats().global_config.enabled);
        let t0 = Instant::now();
        for n in 0..500 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Allowed
            );
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::PerSource
            );
        }
        assert_eq!(limiter.client_count(), 500);
    }

    /// `per_client_burst = 0` with a non-zero rate: the source can never be
    /// admitted (fail closed, no division by zero / NaN admits), and its
    /// empty-capacity bucket is sweepable so it does not pin a slot.
    #[tokio::test]
    async fn qa_zero_burst_denies_and_is_sweepable() {
        let limiter = RateLimiter::new(cfg(10, 0, 0, 0));
        let t0 = Instant::now();
        for _ in 0..5 {
            assert_eq!(
                limiter.check_at(source(0), t0).await,
                RateLimitDecision::PerSource
            );
        }
        assert_eq!(
            limiter
                .check_at(source(0), t0 + Duration::from_secs(60))
                .await,
            RateLimitDecision::PerSource
        );
        assert_eq!(limiter.sweep_idle_at(t0 + Duration::from_secs(61)), 1);
        assert_eq!(limiter.tracked_count(), 0);
    }

    /// Fail-secure: while the map is full and nothing is sweepable, every new
    /// source is denied on every attempt (no attempt "slips through" once the
    /// throttled inline sweep has run), and the denial creates no state.
    #[tokio::test]
    async fn qa_tracker_full_denies_repeatedly_without_state() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 2,
            ..cfg(1, 1, 0, 0)
        });
        let t0 = Instant::now();
        assert!(limiter.check_at(source(0), t0).await == RateLimitDecision::Allowed);
        assert!(limiter.check_at(source(1), t0).await == RateLimitDecision::Allowed);
        // Keep the tracked buckets drained so no sweep can free a slot, even
        // as time passes past the inline-sweep throttle.
        for step in 0..20u64 {
            let now = t0 + Duration::from_millis(250 * step);
            let _ = limiter.check_at(source(0), now).await;
            let _ = limiter.check_at(source(1), now).await;
            assert_eq!(
                limiter.check_at(source(100 + step as u32), now).await,
                RateLimitDecision::TrackerFull,
                "step {step}"
            );
            assert_eq!(limiter.client_count(), 2);
            assert_eq!(limiter.tracked_count(), 2);
        }
    }

    /// Many tasks hammer `check` over distinct IPs while another thread
    /// sweeps continuously (buckets refill in 1 ms, so sweeps really remove
    /// entries). The reserved-slot counter never exceeds the cap at any
    /// observed instant, and once quiescent it equals the map length.
    #[test]
    fn qa_cap_and_counter_hold_under_concurrent_inserts_and_sweeps() {
        use std::sync::atomic::AtomicBool;
        const CAP: usize = 200;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .build()
            .unwrap();
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
            max_tracked_sources: CAP,
            ..cfg(1000, 1, 0, 0)
        }));
        let done = Arc::new(AtomicBool::new(false));

        let sweeper = {
            let limiter = Arc::clone(&limiter);
            let done = Arc::clone(&done);
            thread::spawn(move || {
                let mut max_seen = 0usize;
                let mut sweeps = 0u64;
                while !done.load(Ordering::Acquire) {
                    max_seen = max_seen.max(limiter.tracked_count());
                    limiter.sweep_idle();
                    sweeps += 1;
                    max_seen = max_seen.max(limiter.tracked_count());
                }
                (max_seen, sweeps)
            })
        };

        let (allowed, full) = rt.block_on(async {
            let mut tasks = Vec::new();
            for t in 0..16u32 {
                let limiter = Arc::clone(&limiter);
                tasks.push(tokio::spawn(async move {
                    let (mut allowed, mut full) = (0u64, 0u64);
                    for i in 0..3_000u32 {
                        // Distinct per task, and revisit some sources so the
                        // Occupied / known-source paths race with sweeps too.
                        let ip = source(t * 1_000 + (i % 1_000));
                        match limiter.check(ip).await {
                            RateLimitDecision::Allowed => allowed += 1,
                            RateLimitDecision::TrackerFull => full += 1,
                            RateLimitDecision::PerSource => {}
                            RateLimitDecision::Global => {
                                panic!("global limiting is off")
                            }
                        }
                        assert!(limiter.tracked_count() <= CAP);
                    }
                    (allowed, full)
                }));
            }
            let mut sum = (0u64, 0u64);
            for task in tasks {
                let (a, f) = task.await.unwrap();
                sum.0 += a;
                sum.1 += f;
            }
            sum
        });
        done.store(true, Ordering::Release);
        let (max_seen, sweeps) = sweeper.join().unwrap();

        assert!(max_seen <= CAP, "counter reached {max_seen} > cap {CAP}");
        assert!(sweeps > 0);
        assert!(allowed > 0);
        // 16 000 distinct sources against a cap of 200: the cap must have bitten.
        assert!(full > 0, "the cap was never reached");
        // Quiescent: counter and map agree, before and after a final sweep.
        assert_eq!(limiter.tracked_count(), limiter.client_count());
        assert!(limiter.client_count() <= CAP);
        thread::sleep(Duration::from_millis(5));
        limiter.sweep_idle();
        assert_eq!(limiter.tracked_count(), limiter.client_count());
        assert_eq!(limiter.client_count(), 0, "every bucket has refilled");
        assert_eq!(limiter.tracked_count(), 0);
    }

    /// Many threads contend for a few slots on one IP: no more than the limit
    /// is ever held at once, and the tracker entry is gone afterwards.
    #[test]
    fn qa_connection_slots_never_exceed_limit_under_contention() {
        const MAX: u32 = 4;
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: MAX,
            ..cfg(10, 10, 0, 0)
        }));
        let ip = source(0);
        let live = Arc::new(AtomicUsize::new(0));
        let max_live = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (limiter, live, max_live, refused, barrier) = (
                    Arc::clone(&limiter),
                    Arc::clone(&live),
                    Arc::clone(&max_live),
                    Arc::clone(&refused),
                    Arc::clone(&barrier),
                );
                thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..2_000 {
                        match limiter.try_acquire_connection(ip) {
                            Some(g) => {
                                let n = live.fetch_add(1, Ordering::AcqRel) + 1;
                                max_live.fetch_max(n, Ordering::AcqRel);
                                assert!(limiter.get_connection_count(ip) <= MAX);
                                thread::yield_now();
                                live.fetch_sub(1, Ordering::AcqRel);
                                drop(g);
                            }
                            None => {
                                refused.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(max_live.load(Ordering::Acquire) <= MAX as usize);
        assert_eq!(limiter.get_connection_count(ip), 0);
        assert!(limiter.connection_trackers.is_empty());
        assert_eq!(limiter.get_stats().active_connections, 0);
    }

    /// The slot is released when the future holding it is cancelled (task
    /// aborted, or dropped by a timeout), not only on return or panic.
    #[tokio::test]
    async fn qa_guard_released_when_future_is_cancelled() {
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: 1,
            ..cfg(10, 10, 0, 0)
        }));
        let ip = source(0);

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let l = Arc::clone(&limiter);
        let task = tokio::spawn(async move {
            let _guard = l.try_acquire_connection(ip).unwrap();
            let _ = tx.send(());
            std::future::pending::<()>().await;
        });
        rx.await.unwrap();
        assert_eq!(limiter.get_connection_count(ip), 1);
        assert!(limiter.try_acquire_connection(ip).is_none());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(limiter.get_connection_count(ip), 0);
        assert!(limiter.connection_trackers.is_empty());

        let l = Arc::clone(&limiter);
        let timed_out = tokio::time::timeout(Duration::from_millis(10), async move {
            let _guard = l.try_acquire_connection(ip).unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(timed_out.is_err());
        assert_eq!(limiter.get_connection_count(ip), 0);
        assert!(limiter.try_acquire_connection(ip).is_some());
    }

    /// The slot is released when the guarded async work returns an error
    /// through `?` part-way (the shape of `handle_request`).
    #[tokio::test]
    async fn qa_guard_released_on_async_error_return() {
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: 1,
            ..cfg(10, 10, 0, 0)
        }));
        let ip = source(0);
        async fn step(fail: bool) -> Result<(), &'static str> {
            tokio::task::yield_now().await;
            if fail { Err("decode failed") } else { Ok(()) }
        }
        async fn guarded(l: &RateLimiter, ip: IpAddr) -> Result<(), &'static str> {
            let _g = l.try_acquire_connection(ip).ok_or("refused")?;
            step(false).await?;
            step(true).await?;
            unreachable!()
        }
        for _ in 0..3 {
            assert_eq!(guarded(&limiter, ip).await, Err("decode failed"));
            assert_eq!(limiter.get_connection_count(ip), 0);
        }
    }

    /// Distinct IPs have independent slots, and IPv4 / IPv6 keys never alias.
    #[test]
    fn qa_connection_slots_are_per_ip() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_concurrent_connections: 1,
            ..cfg(10, 10, 0, 0)
        });
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let _a = limiter.try_acquire_connection(v4).unwrap();
        assert!(limiter.try_acquire_connection(v4).is_none());
        // The limiter keys on the address it is given; canonicalisation is
        // the transports' job (server.rs / radsec.rs call `to_canonical`).
        assert_eq!(mapped.to_canonical(), v4);
        assert!(
            limiter
                .try_acquire_connection(mapped.to_canonical())
                .is_none()
        );
        let _b = limiter.try_acquire_connection(source(1)).unwrap();
        assert_eq!(limiter.get_stats().active_connections, 2);
    }

    /// The periodic sweeper really removes refilled buckets (and keeps the
    /// counter in step), not only that it exits with the limiter.
    #[tokio::test]
    async fn qa_spawned_sweeper_removes_idle_buckets() {
        let limiter = Arc::new(RateLimiter::new(cfg(1000, 1, 0, 0)));
        for n in 0..50 {
            assert!(limiter.check_rate_limit(source(n)).await);
        }
        assert_eq!(limiter.client_count(), 50);
        let handle = limiter.spawn_sweeper(Duration::from_millis(10));
        let mut swept = false;
        for _ in 0..500 {
            if limiter.client_count() == 0 {
                swept = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(swept, "the sweeper never removed the idle buckets");
        assert_eq!(limiter.tracked_count(), 0);
        handle.abort();
    }

    #[tokio::test]
    async fn sweeper_task_ends_when_limiter_dropped() {
        let limiter = Arc::new(RateLimiter::new(cfg(1000, 1, 0, 0)));
        assert!(limiter.check_rate_limit(source(0)).await);
        let handle = limiter.spawn_sweeper(Duration::from_millis(10));
        drop(limiter);
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("sweeper ends once the limiter is gone")
            .unwrap();
    }

    /// QA-001: a new source denied because the map is full spends no global
    /// token, and leaves no reservation behind.
    #[tokio::test]
    async fn tracker_full_spends_no_global_token() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 1,
            ..cfg(1, 1, 1, 3)
        });
        let t0 = Instant::now();
        assert_eq!(
            limiter.check_at(source(0), t0).await,
            RateLimitDecision::Allowed
        );
        for n in 1..20 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::TrackerFull
            );
        }
        let global = limiter.get_global_stats().await.unwrap();
        assert!(
            (global.current_tokens - 2.0).abs() < f64::EPSILON,
            "TrackerFull must not spend global tokens: {}",
            global.current_tokens
        );
        assert_eq!(limiter.tracked_count(), 1);
        assert_eq!(limiter.client_count(), 1);
    }

    /// A new source refused a global token gives its map reservation back.
    #[tokio::test]
    async fn global_denial_releases_reservation() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_tracked_sources: 2,
            ..cfg(10, 10, 1, 1)
        });
        let t0 = Instant::now();
        assert_eq!(
            limiter.check_at(source(0), t0).await,
            RateLimitDecision::Allowed
        );
        for n in 1..10 {
            assert_eq!(
                limiter.check_at(source(n), t0).await,
                RateLimitDecision::Global
            );
        }
        assert_eq!(limiter.tracked_count(), 1);
        // The second slot is still free once a global token refills.
        assert_eq!(
            limiter
                .check_at(source(1), t0 + Duration::from_secs(1))
                .await,
            RateLimitDecision::Allowed
        );
        assert_eq!(limiter.tracked_count(), 2);
    }

    #[tokio::test]
    async fn time_until_admissible_reports_without_consuming() {
        // Per-source: 2 rps, burst 1.
        let limiter = RateLimiter::new(cfg(2, 1, 0, 0));
        let ip = source(0);
        let t0 = Instant::now();
        assert_eq!(
            limiter.time_until_admissible_at(ip, t0).await,
            Some(Duration::ZERO),
            "an untracked source starts full"
        );
        assert_eq!(limiter.check_at(ip, t0).await, RateLimitDecision::Allowed);
        assert_eq!(limiter.check_at(ip, t0).await, RateLimitDecision::PerSource);
        let wait = limiter.time_until_admissible_at(ip, t0).await.unwrap();
        assert!(
            (wait.as_secs_f64() - 0.5).abs() < 1e-6,
            "half a second at 2 rps: {wait:?}"
        );
        // Asking again changes nothing (no token consumed).
        assert_eq!(limiter.time_until_admissible_at(ip, t0).await, Some(wait));
        let later = t0 + wait;
        assert_eq!(
            limiter.time_until_admissible_at(ip, later).await,
            Some(Duration::ZERO)
        );
        assert_eq!(
            limiter.check_at(ip, later).await,
            RateLimitDecision::Allowed
        );

        // Global: 4 rps, burst 1; the longer of the two waits is reported.
        let limiter = RateLimiter::new(cfg(0, 0, 4, 1));
        assert_eq!(limiter.check_at(ip, t0).await, RateLimitDecision::Allowed);
        assert_eq!(limiter.check_at(ip, t0).await, RateLimitDecision::Global);
        let wait = limiter.time_until_admissible_at(ip, t0).await.unwrap();
        assert!((wait.as_secs_f64() - 0.25).abs() < 1e-6, "{wait:?}");

        // A zero burst never admits.
        let limiter = RateLimiter::new(cfg(10, 0, 0, 0));
        assert_eq!(limiter.time_until_admissible_at(ip, t0).await, None);
    }
}
