//! Retry and timeout handling
//!
//! This module implements retry logic and timeout detection for proxy requests.
//!
//! ## Retry Strategy
//! - Detects timed-out requests by scanning ProxyCache
//! - Resends to the same home server, or moves the request to another one of
//!   the pool (failover)
//! - Sends Access-Reject to NAS after max retries exhausted
//!
//! ## Failover
//! With `failover_on_timeout`, a request that has timed out goes to another
//! usable home server of its pool ([`HomeServerPool::failover_target`]):
//! - at the second timeout, so that one lost packet or a slow server does not
//!   get a login processed twice. At the first one if `max_retries` is 1, or if
//!   the server's RadSec link is down
//! - once per request, and never back
//! - never with a State, which goes back to the server that sent it
//! - as one of the `max_retries`, so the time until the Access-Reject and the
//!   largest number of transmissions stay the same
//!
//! RFC 2865 §2 allows an "alternate server" after a number of tries. RFC 6613
//! §2.6.1 lets a request go to another server of the pool while the first
//! connection is up, and §2.6.6 applies its rules to EAP.
//!
//! The first server's late reply is dropped; if it verifies, it still counts as a
//! sign of life of that server (RFC 5997 §4.5). Without another usable server the
//! request is resent to the same one, and the next timeout looks again.
//!
//! [`HomeServerPool::failover_target`]: crate::proxy::HomeServerPool
//!
//! ## Timeout Monitoring
//! - Background task periodically scans for timed-out requests
//! - Configurable scan interval (default: every second)
//! - The only expiry of pending requests: every scan resends, moves or rejects
//!   each request that has timed out, however late the scan runs

use crate::eap_reply::{has_eap_message, reject_eap_message, remove_reply_message};
use crate::proxy::cache::{FirstAttempt, ProxyCache, ProxyCacheEntry};
use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::handler::{ProxyHandler, rekey_request};
use crate::proxy::home_server::{HomeServer, HomeServerTransport};
use crate::proxy::identifiers::IdentifierLease;
use crate::server::add_message_authenticator;
use radius_proto::attributes::{Attribute, AttributeType};
use radius_proto::auth::calculate_response_authenticator;
use radius_proto::{Code, Packet};
use serde::{Deserialize, Serialize};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::time;
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

/// Longest time between two scans in seconds (one day), so that a huge
/// `retry_interval` does not mean that no scan runs again.
pub(crate) const MAX_SCAN_INTERVAL: u64 = 86_400;

/// How often the Access-Reject for one request is tried, once per scan. A
/// count and not a time, so that a late scan cannot use it up.
const MAX_REJECT_SENDS: u8 = 5;

/// Retry configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryConfig {
    /// Maximum number of retries
    #[serde(default = "default_max_retries")]
    pub max_retries: u8,
    /// Retry interval in seconds (how often to check for timeouts)
    #[serde(default = "default_retry_interval")]
    pub retry_interval: u64,
    /// Move a request that times out to another home server of its pool, once
    /// and not in the middle of a conversation (see the module documentation).
    /// `false`: every retry goes to the same home server
    #[serde(default = "default_failover_on_timeout")]
    pub failover_on_timeout: bool,
}

/// Together with `proxy_timeout`, see there for the time until the reject
/// (RFC 5080 §2.2.1, §2.2.2).
fn default_max_retries() -> u8 {
    2
}

/// Every wait for a home server can be longer by this much.
fn default_retry_interval() -> u64 {
    1
}

fn default_failover_on_timeout() -> bool {
    true
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_retries: default_max_retries(),
            retry_interval: default_retry_interval(),
            failover_on_timeout: default_failover_on_timeout(),
        }
    }
}

/// The output of `future`, or `None` if it panicked. It runs in the caller's
/// task, so aborting that task ends it too.
async fn catch_panic<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    std::future::poll_fn(|cx| {
        // Unwind safe: a future that panicked is not polled again, and what it
        // shares with others are atomics, and maps and locks that an unwind
        // releases.
        match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Some),
            Err(_) => Poll::Ready(None),
        }
    })
    .await
}

/// A request made ready for another home server. Nothing is sent or counted
/// yet; dropping this gives the Identifier back.
struct Failover {
    home_server: Arc<HomeServer>,
    identifier: Arc<IdentifierLease>,
    request: Packet,
    /// Wiped, because towards a RadSec server the User-Password is hidden with
    /// a public secret, so this is as good as plaintext.
    encoded: Zeroizing<Vec<u8>>,
}

/// Retry manager for timeout and retry orchestration
pub struct RetryManager {
    /// Proxy cache for finding timed-out requests
    cache: Arc<ProxyCache>,
    /// Proxy handler for re-forwarding requests
    handler: Arc<ProxyHandler>,
    /// Retry configuration
    config: RetryConfig,
    /// Request timeout duration
    timeout: Duration,
    /// Running flag for background task
    running: Arc<AtomicBool>,
}

impl RetryManager {
    /// Create a new retry manager
    pub fn new(
        cache: Arc<ProxyCache>,
        handler: Arc<ProxyHandler>,
        config: RetryConfig,
        timeout: Duration,
    ) -> Self {
        RetryManager {
            cache,
            handler,
            config,
            timeout,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Start background retry/timeout monitoring task
    ///
    /// This task periodically scans the cache for timed-out requests
    /// and either retries them or sends Access-Reject if max retries exceeded.
    ///
    /// Nothing else frees a pending request that gets no reply, so the task
    /// goes on after a panic: with the next request, or with the next scan.
    pub fn start(&self) -> tokio::task::JoinHandle<()> {
        let cache = Arc::clone(&self.cache);
        let handler = Arc::clone(&self.handler);
        let config = self.config.clone();
        let timeout = self.timeout;
        let running = Arc::clone(&self.running);

        running.store(true, Ordering::Relaxed);

        tokio::spawn(async move {
            // `time::interval` panics on 0.
            let retry_interval = config.retry_interval.clamp(1, MAX_SCAN_INTERVAL);
            let mut interval = time::interval(Duration::from_secs(retry_interval));
            // No burst after a long scan: it would use up the reject attempts.
            interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

            info!(
                retry_interval,
                max_retries = config.max_retries,
                failover_on_timeout = config.failover_on_timeout,
                timeout_secs = timeout.as_secs(),
                "Retry manager started"
            );

            while running.load(Ordering::Relaxed) {
                interval.tick().await;
                let scan = Self::scan(&cache, &handler, &config, timeout);
                if catch_panic(scan).await.is_none() {
                    error!("Scan for timed-out requests panicked; going on with the next one");
                }
            }

            info!("Retry manager stopped");
        })
    }

    /// Stop the background retry task
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }

    /// Handle every request that has waited longer than `timeout`
    async fn scan(
        cache: &Arc<ProxyCache>,
        handler: &Arc<ProxyHandler>,
        config: &RetryConfig,
        timeout: Duration,
    ) {
        #[cfg(test)]
        assert!(cache.remove(&tests::PANIC_IN_SCAN).is_none(), "injected");

        let timed_out = cache.get_timed_out(timeout);

        debug!(
            timed_out_count = timed_out.len(),
            "Checking for timed-out requests"
        );

        for entry in timed_out {
            let snapshot = entry.clone();
            match catch_panic(Self::handle_timeout(cache, handler, config, entry)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => warn!(error = %e, "Failed to handle timeout"),
                None => {
                    error!(
                        nas = %snapshot.original_source,
                        "Handling a timed-out request panicked"
                    );
                    Self::count_panic(cache, config, &snapshot);
                }
            }
        }
    }

    /// Handling `snapshot` panicked: count the attempt, so that a request that
    /// always panics still ends. One with a retry left is as after a resend
    /// that was not sent; the last one is as after a reject that was not sent,
    /// and is given up at the same limit. If the entry has changed, the attempt
    /// was counted before the panic, or the request was answered.
    fn count_panic(cache: &ProxyCache, config: &RetryConfig, snapshot: &ProxyCacheEntry) {
        if snapshot.retry_count < config.max_retries {
            // Not applied to a changed entry, see above.
            cache.update_if_unchanged(snapshot, |entry| {
                entry.retry_count += 1;
                entry.sent_at = std::time::Instant::now();
                entry.home_server.stats().record_timeout();
                entry.home_server.stats().record_request();
            });
            return;
        }
        let failures = snapshot.reject_failures.saturating_add(1);
        if failures < MAX_REJECT_SENDS {
            cache.update_if_unchanged(snapshot, |entry| entry.reject_failures = failures);
        } else if let Some(entry) = cache.claim_if_unchanged(snapshot) {
            entry.home_server.stats().record_timeout();
            warn!(
                nas = %entry.original_source,
                identifier = entry.nas_identifier,
                attempts = failures,
                "Timed-out request always panics, giving up without an Access-Reject"
            );
        }
    }

    /// Handle a timed-out request: move it to another home server of the pool
    /// ([`Self::prepare_failover`]), resend it over the home server's transport
    /// (UDP socket or RadSec link), or reject it to the NAS once `max_retries`
    /// is exhausted.
    ///
    /// `entry` is a copy, and the home server's reply may consume the request
    /// at any time. So the cache entry is claimed (reject) or updated (resend,
    /// failover) atomically first, and if it is gone or changed nothing is sent
    /// or counted: the NAS gets one answer.
    ///
    /// The cache entry (bumped `retry_count`, fresh `sent_at`) is updated
    /// **before** the resend, so a failed send — a RadSec link that is down, a
    /// socket error — still counts as an attempt and the request still reaches
    /// the reject after `max_retries`. A reply that arrives between the update
    /// and the resend is relayed, and the home server gets one copy too many.
    ///
    /// Every call for a pending request raises `retry_count` or
    /// `reject_failures`, or ends the request, so none waits forever. If a call
    /// panics before that, [`Self::count_panic`] does it.
    async fn handle_timeout(
        cache: &Arc<ProxyCache>,
        handler: &Arc<ProxyHandler>,
        config: &RetryConfig,
        entry: ProxyCacheEntry,
    ) -> ProxyResult<()> {
        #[cfg(test)]
        assert!(entry.proxy_state != tests::PANIC_IN_REQUEST, "injected");

        // Check if max retries exceeded
        if entry.retry_count >= config.max_retries {
            // Before the claim: a panic here must find the entry in the cache.
            let reject = Self::build_reject(&entry);
            let Some(mut entry) = cache.claim_if_unchanged(&entry) else {
                Self::log_not_pending(&entry);
                return Ok(());
            };

            warn!(
                nas = %entry.original_source,
                identifier = entry.nas_identifier,
                retry_count = entry.retry_count,
                max_retries = config.max_retries,
                "Max retries exceeded, sending Access-Reject"
            );

            // Send Access-Reject to NAS, from the socket it sent to.
            let (reject, sent) = Self::send_reject(handler, &entry, reject).await;
            match sent {
                Ok(_) => info!(
                    nas = %entry.original_source,
                    identifier = entry.nas_identifier,
                    "Sent Access-Reject due to timeout"
                ),
                Err(e) => {
                    entry.reject_failures = entry.reject_failures.saturating_add(1);
                    if entry.reject_failures < MAX_REJECT_SENDS {
                        // Nobody has answered the NAS, and its retransmissions
                        // are dropped as duplicates: the next scan tries again.
                        cache.put_back(entry);
                        return Err(e);
                    }
                    warn!(
                        nas = %entry.original_source,
                        identifier = entry.nas_identifier,
                        attempts = entry.reject_failures,
                        error = %e,
                        "Access-Reject cannot be sent, giving up"
                    );
                }
            }

            // Final now, sent or given up. Not before a `put_back`, after which
            // the home server's reply could still be the answer.
            if let Some(reject) = &reject {
                entry.reply_slot.store(reject);
            }

            // Record timeout in home server stats
            entry.home_server.stats().record_timeout();

            return Ok(());
        }

        if let Some(failover) = Self::prepare_failover(handler, config, &entry) {
            Self::fail_over(cache, handler, &entry, failover).await;
            return Ok(());
        }
        let home_server = Arc::clone(&entry.home_server);

        // RFC 6613 §2.6.1: a request MUST NOT be retransmitted over the TCP
        // connection it was sent on; a request on a connection that was
        // broken or closed MAY go out over a new one. Over UDP every retry is
        // a retransmission. Over RadSec the request is written again only
        // when the link is down (the send then fails fast and the entry just
        // waits) or when it is on a different connection from the one the
        // request was last written on; otherwise the deadline keeps running
        // and the Access-Reject follows after `max_retries` as before. The
        // generation is read just before the frame is queued, so a reconnect
        // that lands in that window records N while the frame goes out on
        // N+1 and the next timeout writes one extra copy on N+1 — a bounded
        // duplicate the home server's duplicate detection absorbs, accepted.
        let resend = Self::may_resend(&home_server, entry.sent_on_connection);

        // In the cache ⇒ in flight, whatever the send below does (and whether
        // or not it happens): one timeout and one request are counted. Counted
        // under the entry's lock, because a reply right after it releases the
        // outstanding slot and must find the new one.
        let updated = cache.update_if_unchanged(&entry, |entry| {
            entry.retry_count += 1;
            entry.sent_at = std::time::Instant::now();
            if resend {
                entry.sent_on_connection = home_server.link_generation();
            }
            home_server.stats().record_timeout();
            home_server.stats().record_request();
        });
        if !updated {
            Self::log_not_pending(&entry);
            return Ok(());
        }

        info!(
            nas = %entry.original_source,
            identifier = entry.nas_identifier,
            upstream_identifier = entry.original_request.identifier,
            retry_count = entry.retry_count + 1,
            home_server = %home_server.name,
            "Retrying timed-out request"
        );

        if !resend {
            debug!(
                home_server = %home_server.name,
                "not retransmitting over the same RadSec connection (RFC 6613 §2.6.1)"
            );
            return Ok(());
        }

        // Re-forward the same bytes: Identifier, Proxy-State and the re-keying
        // for the home server secret are already in the packet.
        let sent = match entry.original_request.encode() {
            Ok(request_data) => {
                handler
                    .send_leased(&request_data, &home_server, &entry.identifier)
                    .await
            }
            Err(e) => Err(e.into()),
        };
        if let Err(e) = sent {
            debug!(
                home_server = %home_server.name,
                error = %e,
                "Resend failed; the request will time out again"
            );
        }

        Ok(())
    }

    /// Send the NAS its Access-Reject, if it could be built. Returns it with
    /// the result.
    async fn send_reject(
        handler: &ProxyHandler,
        entry: &ProxyCacheEntry,
        reject: ProxyResult<Vec<u8>>,
    ) -> (Option<Vec<u8>>, ProxyResult<usize>) {
        match reject {
            Ok(reject) => {
                let socket = handler.nas_socket();
                let sent = socket.send_to(&reject, entry.original_source).await;
                (Some(reject), sent.map_err(ProxyError::from))
            }
            Err(e) => (None, Err(e)),
        }
    }

    /// Whether `entry`, which has timed out and has a retry left, should move
    /// to another home server now. See the module documentation.
    fn is_failover_due(config: &RetryConfig, entry: &ProxyCacheEntry) -> bool {
        let request = &entry.original_request;
        config.failover_on_timeout
            && entry.moved_from.is_none()
            && request.code == Code::AccessRequest
            // The State goes back to the server that sent it (RFC 2865 §5.24).
            && request.find_attribute(AttributeType::State as u8).is_none()
            && (entry.retry_count >= 1
                || config.max_retries == 1
                || !entry.home_server.is_connected())
    }

    /// Choose another home server for `entry`, take one of its Identifiers and
    /// re-key a copy of the request for its secret. `None` if the request stays
    /// where it is; nothing has changed then.
    fn prepare_failover(
        handler: &ProxyHandler,
        config: &RetryConfig,
        entry: &ProxyCacheEntry,
    ) -> Option<Failover> {
        if !Self::is_failover_due(config, entry) {
            return None;
        }
        #[cfg(test)]
        assert!(entry.proxy_state != tests::PANIC_IN_FAILOVER, "injected");

        let target = handler
            .failover_target(&entry.home_server)
            .and_then(|server| Some((server.identifiers().allocate()?, server)));
        let Some((identifier, home_server)) = target else {
            debug!(
                home_server = %entry.home_server.name,
                "No other usable home server in the pool; the request stays"
            );
            return None;
        };

        let mut request = entry.original_request.clone();
        let encoded = rekey_request(
            &mut request,
            identifier.identifier(),
            entry.home_server.secret(),
            home_server.secret(),
        )
        .and_then(|()| Ok(Zeroizing::new(request.encode()?)));
        match encoded {
            Ok(encoded) => Some(Failover {
                home_server,
                identifier,
                request,
                encoded,
            }),
            Err(e) => {
                warn!(
                    nas = %entry.original_source,
                    home_server = %home_server.name,
                    error = %e,
                    "Cannot rewrite the request for another home server; it stays"
                );
                None
            }
        }
    }

    /// Move the request `snapshot` is a copy of to the home server it was
    /// prepared for, and send it there.
    ///
    /// Server, packet, Identifier and link generation change in one update, so
    /// a reply is always checked against the server that has the request, and
    /// under the entry's lock both servers' counters change with them. The old
    /// Identifier is not settled: over RadSec it stays out of use for
    /// `UNANSWERED_QUARANTINE`, because the request may still be in flight (RFC
    /// 6613 §2.6.5).
    ///
    /// A failed send leaves the request pending at the new server, as in
    /// [`Self::handle_timeout`].
    async fn fail_over(
        cache: &ProxyCache,
        handler: &ProxyHandler,
        snapshot: &ProxyCacheEntry,
        failover: Failover,
    ) {
        let Failover {
            home_server,
            identifier,
            request,
            encoded,
        } = failover;
        let updated = cache.update_if_unchanged(snapshot, |entry| {
            entry.retry_count += 1;
            entry.sent_at = std::time::Instant::now();
            entry.home_server.stats().record_timeout();
            let first = std::mem::replace(&mut entry.home_server, Arc::clone(&home_server));
            entry.moved_from = Some(FirstAttempt {
                home_server: first,
                identifier: entry.original_request.identifier,
            });
            entry.original_request = request;
            // `snapshot` still holds the old lease, so it is not dropped here,
            // under the map's lock.
            entry.identifier = Arc::clone(&identifier);
            entry.sent_on_connection = home_server.link_generation();
            home_server.stats().record_request();
        });
        if !updated {
            Self::log_not_pending(snapshot);
            return;
        }

        Self::log_failover(snapshot, &home_server, &identifier);
        if let Err(e) = handler
            .send_leased(&encoded, &home_server, &identifier)
            .await
        {
            debug!(
                home_server = %home_server.name,
                error = %e,
                "Send after the failover failed; the request will time out again"
            );
        }
    }

    /// The request `snapshot` is a copy of goes to `to` now. From TLS to plain
    /// UDP is a warning: only the shared secret protects the login there.
    fn log_failover(snapshot: &ProxyCacheEntry, to: &HomeServer, identifier: &IdentifierLease) {
        let from = &snapshot.home_server;
        let transports = (from.transport(), to.transport());
        if transports == (HomeServerTransport::Radsec, HomeServerTransport::Udp) {
            warn!(
                nas = %snapshot.original_source,
                identifier = snapshot.nas_identifier,
                retry_count = snapshot.retry_count + 1,
                from = %from.name,
                from_transport = %from.transport(),
                from_identifier = snapshot.original_request.identifier,
                home_server = %to.name,
                transport = %to.transport(),
                upstream_identifier = identifier.identifier(),
                "Home server did not answer, sending the request to another one, without TLS"
            );
        } else {
            info!(
                nas = %snapshot.original_source,
                identifier = snapshot.nas_identifier,
                retry_count = snapshot.retry_count + 1,
                from = %from.name,
                from_transport = %from.transport(),
                from_identifier = snapshot.original_request.identifier,
                home_server = %to.name,
                transport = %to.transport(),
                upstream_identifier = identifier.identifier(),
                "Home server did not answer, sending the request to another one"
            );
        }
    }

    fn log_not_pending(entry: &ProxyCacheEntry) {
        debug!(
            nas = %entry.original_source,
            identifier = entry.nas_identifier,
            "Timed-out request was answered or updated in the meantime"
        );
    }

    /// Whether a timed-out request to `home_server`, last written on link
    /// connection `sent_on`, may be written again now (RFC 6613 §2.6.1): always
    /// over UDP; over RadSec only when the link is down or has moved to a new
    /// connection since.
    fn may_resend(home_server: &HomeServer, sent_on: Option<u64>) -> bool {
        match home_server.transport() {
            HomeServerTransport::Udp => true,
            HomeServerTransport::Radsec => {
                #[cfg(feature = "tls")]
                {
                    match home_server.link() {
                        // No link: the send fails with `LinkDown`, as today.
                        None => true,
                        Some(link) => !link.is_connected() || Some(link.connections()) != sent_on,
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    let _ = sent_on;
                    true
                }
            }
        }
    }

    /// The signed and encoded Access-Reject for the NAS
    fn build_reject(entry: &ProxyCacheEntry) -> ProxyResult<Vec<u8>> {
        #[cfg(test)]
        assert!(entry.proxy_state != tests::PANIC_IN_REJECT, "injected");

        let mut reject = Packet::new(
            Code::AccessReject,
            entry.nas_identifier,
            entry.original_request.authenticator,
        );

        // Add Reply-Message explaining timeout
        reject.add_attribute(
            Attribute::string(
                AttributeType::ReplyMessage as u8,
                "Request timed out after maximum retries",
            )
            .map_err(|e| {
                ProxyError::Configuration(format!("Failed to create Reply-Message: {}", e))
            })?,
        );

        // RFC 3579 §2.6.3: EAP-Failure, or the supplicant waits for its own
        // timeout.
        if let Some(eap) = reject_eap_message(&entry.original_request)? {
            reject.add_attribute(eap);
        }

        // RFC 2865 §5.33: return the Proxy-States of the request, in order and
        // without the one we added. Another proxy in front of us needs its own
        // to match the reply, and may require a Message-Authenticator, as we do.
        for attr in entry.original_request.attributes.iter().filter(|a| {
            a.attr_type == AttributeType::ProxyState as u8 && a.value != entry.proxy_state
        }) {
            reject.add_attribute(attr.clone());
        }
        // Before the Message-Authenticator, which covers what is sent.
        remove_reply_message(&mut reject, has_eap_message(&entry.original_request));
        add_message_authenticator(
            &mut reject,
            &entry.original_request.authenticator,
            &entry.client_secret,
        )?;

        // Sign under the NAS's shared secret: the NAS verifies the Response
        // Authenticator with the secret it shares with us, so a reject signed
        // with anything else is silently discarded and the NAS keeps waiting.
        let response_auth = calculate_response_authenticator(
            &reject,
            &entry.original_request.authenticator,
            &entry.client_secret,
        );
        reject.authenticator = response_auth;

        Ok(reject.encode()?)
    }
}

impl Drop for RetryManager {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::ReplySlot;
    use crate::proxy::ProxyConfig;
    use crate::proxy::cache::ProxyStateKey;
    use crate::proxy::home_server::HomeServerConfig;
    use crate::proxy::identifiers::test_lease;
    use crate::server::{MessageAuthenticatorCheck, check_message_authenticator};
    use radius_proto::auth::verify_response_authenticator;
    use std::net::SocketAddr;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    /// An entry with this Proxy-State makes every attempt to handle it panic.
    pub(super) const PANIC_IN_REQUEST: ProxyStateKey = [0xf1; 16];
    /// An entry with this Proxy-State is removed by the next scan, which panics.
    pub(super) const PANIC_IN_SCAN: ProxyStateKey = [0xf2; 16];

    /// The preparation of a failover panics for an entry with this Proxy-State.
    pub(super) const PANIC_IN_FAILOVER: ProxyStateKey = [0xf3; 16];
    /// An Access-Reject for an entry with this Proxy-State panics.
    pub(super) const PANIC_IN_REJECT: ProxyStateKey = [0xf4; 16];

    const CLIENT_SECRET: &[u8] = b"test_secret";
    /// The NAS's Identifier; the request goes upstream under 7.
    const NAS_IDENTIFIER: u8 = 0x2a;
    const REQUEST_AUTH: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];

    fn create_test_config() -> RetryConfig {
        RetryConfig {
            max_retries: 2,
            retry_interval: 1, // 1 second for faster tests
            failover_on_timeout: true,
        }
    }

    #[test]
    fn test_retry_config_defaults() {
        let config = RetryConfig::default();
        assert_eq!(config.max_retries, 2);
        assert_eq!(config.retry_interval, 1);
        assert!(config.failover_on_timeout);
    }

    #[test]
    fn test_retry_config_serialization() {
        let config = create_test_config();
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: RetryConfig = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.max_retries, config.max_retries);
        assert_eq!(deserialized.retry_interval, config.retry_interval);
        assert_eq!(deserialized.failover_on_timeout, config.failover_on_timeout);
    }

    #[tokio::test]
    async fn test_retry_manager_creation() {
        let cache = Arc::new(ProxyCache::new(100));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let config = create_test_config();
        let timeout = Duration::from_secs(30);

        let manager = RetryManager::new(cache, Arc::new(handler), config, timeout);
        assert_eq!(manager.config.max_retries, 2);
        assert_eq!(manager.config.retry_interval, 1);
        assert_eq!(manager.timeout, timeout);
    }

    #[tokio::test]
    async fn test_retry_manager_start_stop() {
        let cache = Arc::new(ProxyCache::new(100));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let config = create_test_config();
        let timeout = Duration::from_secs(30);

        let manager = RetryManager::new(cache, Arc::new(handler), config, timeout);

        // Start background task
        let handle = manager.start();
        assert!(manager.running.load(Ordering::Relaxed));

        // Give it a moment to run
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Stop it
        manager.stop();
        assert!(!manager.running.load(Ordering::Relaxed));

        // Wait for task to finish
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    /// Cache entry for a request the proxy forwarded on behalf of `source`,
    /// authenticated by `REQUEST_AUTH` under `CLIENT_SECRET`.
    fn create_test_entry(source: SocketAddr) -> ProxyCacheEntry {
        let config = HomeServerConfig {
            name: Some("Test Server".to_string()),
            ..HomeServerConfig::udp("127.0.0.1:11812", "home_secret")
        };
        entry_for(source, Arc::new(HomeServer::new(config).unwrap()))
    }

    fn entry_for(source: SocketAddr, home_server: Arc<HomeServer>) -> ProxyCacheEntry {
        let mut request = Packet::new(Code::AccessRequest, 7, REQUEST_AUTH);
        request
            .add_attribute(Attribute::string(AttributeType::UserName as u8, "testuser").unwrap());
        ProxyCacheEntry {
            original_request: request,
            nas_identifier: NAS_IDENTIFIER,
            identifier: test_lease(7),
            original_source: source,
            home_server,
            sent_at: Instant::now(),
            retry_count: 0,
            moved_from: None,
            nas_user_name: None,
            reject_failures: 0,
            proxy_state: [0x50; 16],
            client_secret: CLIENT_SECRET.to_vec().into(),
            sent_on_connection: None,
            reply_slot: ReplySlot::default(),
        }
    }

    /// Drive `handle_timeout` for `entry`'s home server until the NAS gets its
    /// Access-Reject: `max_retries` resends (each of which fails, since nothing
    /// answers at `home_server`) and then the reject. Checks the counters at
    /// every step and returns the reject the NAS received.
    async fn retry_to_exhaustion(home_server: Arc<HomeServer>, max_retries: u8) -> Packet {
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cache = Arc::new(ProxyCache::new(100));
        let handler = Arc::new(
            ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap(),
        );
        let config = RetryConfig {
            max_retries,
            retry_interval: 1,
            failover_on_timeout: true,
        };

        // As forward_request leaves it: cached and counted once.
        let entry = entry_for(nas.local_addr().unwrap(), Arc::clone(&home_server));
        let proxy_state = entry.proxy_state;
        cache.insert(entry).unwrap();
        home_server.stats().record_request();
        assert_eq!(home_server.stats().outstanding(), 1);

        for expected_retry in 1..=max_retries {
            let entry = cache.get(&proxy_state).expect("entry still cached");
            RetryManager::handle_timeout(&cache, &handler, &config, entry)
                .await
                .unwrap();
            let entry = cache.get(&proxy_state).expect("entry still cached");
            assert_eq!(
                entry.retry_count, expected_retry,
                "retry_count must advance even though the resend failed"
            );
            assert_eq!(
                home_server.stats().outstanding(),
                1,
                "one request in flight throughout"
            );
            assert_eq!(home_server.stats().timeouts(), expected_retry as u64);
        }

        // One more timeout: max_retries reached ⇒ reject, entry gone.
        let entry = cache.get(&proxy_state).unwrap();
        RetryManager::handle_timeout(&cache, &handler, &config, entry)
            .await
            .unwrap();
        assert!(cache.get(&proxy_state).is_none(), "entry removed");
        assert_eq!(home_server.stats().outstanding(), 0, "gauge back to zero");
        assert_eq!(home_server.stats().timeouts(), max_retries as u64 + 1);

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("reject within 5s")
            .unwrap();
        Packet::decode(&buf[..len]).unwrap()
    }

    #[tokio::test]
    async fn failed_udp_resend_still_counts_as_a_retry_and_ends_in_a_reject() {
        // An IPv6 home server behind an IPv4 upstream socket: every send_to
        // fails synchronously, the way an unroutable address does. Before the
        // fix the error returned before the entry was updated, so
        // retry_count never advanced and the request was retried forever.
        let home_server = Arc::new(
            HomeServer::new(HomeServerConfig {
                name: Some("unroutable".to_string()),
                ..HomeServerConfig::udp("[::1]:1812", "home_secret")
            })
            .unwrap(),
        );
        let reject = retry_to_exhaustion(home_server, 2).await;
        assert_eq!(reject.code, Code::AccessReject);
        assert_eq!(reject.identifier, NAS_IDENTIFIER);
        assert!(verify_response_authenticator(
            &reject,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn timed_out_request_on_a_down_radsec_link_ends_in_a_signed_reject() {
        use crate::proxy::home_server::HomeServerTlsConfig;

        // A RadSec home server with no link attached: every resend is
        // `LinkDown`, nothing is queued, and after max_retries the NAS gets
        // an Access-Reject signed with its own secret.
        let home_server = Arc::new(
            HomeServer::new(HomeServerConfig {
                name: Some("home-radsec".to_string()),
                ..HomeServerConfig::radsec(
                    "127.0.0.1:12083",
                    HomeServerTlsConfig {
                        ca_path: "/nonexistent/ca.pem".to_string(),
                        cert_path: "/nonexistent/proxy.pem".to_string(),
                        key_path: "/nonexistent/proxy.key".to_string(),
                        server_name: "home.test".to_string(),
                        revocation: None,
                    },
                )
            })
            .unwrap(),
        );
        let reject = retry_to_exhaustion(home_server, 3).await;
        assert_eq!(reject.code, Code::AccessReject);
        assert_eq!(reject.identifier, NAS_IDENTIFIER);
        assert!(
            verify_response_authenticator(&reject, &REQUEST_AUTH, CLIENT_SECRET),
            "reject must verify under the NAS's shared secret"
        );
        assert!(!verify_response_authenticator(
            &reject,
            &REQUEST_AUTH,
            b"radsec"
        ));
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn timed_out_request_is_not_retransmitted_over_the_same_radsec_connection() {
        // RFC 6613 §2.6.1: a request MUST NOT be retransmitted over the TCP
        // connection it was sent on, and MAY be sent over a new one. The fake
        // home server counts the frames it receives and never answers.
        use crate::proxy::home_server::HomeServerTlsConfig;
        use crate::proxy::radsec_client::{LinkParams, spawn_link};
        use crate::test_pki::{FakeAction, gen_chain, spawn_fake_tls_home};
        use std::sync::atomic::AtomicUsize;

        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let frames = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&frames);
        let addr = spawn_fake_tls_home(&chain, move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            FakeAction::Reply(vec![])
        })
        .await;
        let home_server = Arc::new(
            HomeServer::new(HomeServerConfig {
                name: Some("home-radsec".to_string()),
                timeout: 2,
                ..HomeServerConfig::radsec(
                    addr.to_string(),
                    HomeServerTlsConfig {
                        ca_path: paths.ca.clone(),
                        cert_path: paths.client_cert.clone(),
                        key_path: paths.client_key.clone(),
                        server_name: "localhost".to_string(),
                        revocation: None,
                    },
                )
            })
            .unwrap(),
        );
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let params = LinkParams {
            connect_timeout: Duration::from_secs(2),
            initial_backoff: Duration::from_millis(40),
            max_backoff: Duration::from_millis(160),
            ..LinkParams::default()
        };
        let link = spawn_link(Arc::clone(&home_server), tx, params).unwrap();
        home_server.attach_link(link.clone());
        async fn wait_for(mut cond: impl FnMut() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !cond() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        wait_for(|| link.is_connected()).await;
        assert_eq!(link.connections(), 1);

        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cache = Arc::new(ProxyCache::new(100));
        let handler = Arc::new(
            ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap(),
        );
        let config = RetryConfig {
            max_retries: 5,
            retry_interval: 1,
            failover_on_timeout: true,
        };

        // As forward_request left it: written on connection 1, cached, counted.
        let mut entry = entry_for(nas.local_addr().unwrap(), Arc::clone(&home_server));
        entry.sent_on_connection = Some(link.connections());
        let proxy_state = entry.proxy_state;
        cache.insert(entry).unwrap();
        home_server.stats().record_request();

        // Timed out on the same connection: the attempt is counted, nothing
        // is written.
        let entry = cache.get(&proxy_state).unwrap();
        RetryManager::handle_timeout(&cache, &handler, &config, entry)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            frames.load(Ordering::SeqCst),
            0,
            "no retransmission over the connection the request went out on"
        );
        let entry = cache.get(&proxy_state).expect("entry still cached");
        assert_eq!(entry.retry_count, 1);
        assert_eq!(entry.sent_on_connection, Some(1));
        assert_eq!(home_server.stats().outstanding(), 1);

        // The link moves to a new connection: the next timeout resends once.
        link.reset(link.connections(), "test");
        wait_for(|| link.connections() == 2 && link.is_connected()).await;
        assert_eq!(link.connections(), 2);
        RetryManager::handle_timeout(&cache, &handler, &config, entry)
            .await
            .unwrap();
        wait_for(|| frames.load(Ordering::SeqCst) == 1).await;
        assert_eq!(
            frames.load(Ordering::SeqCst),
            1,
            "resent on the new connection"
        );
        let entry = cache.get(&proxy_state).unwrap();
        assert_eq!(entry.retry_count, 2);
        assert_eq!(entry.sent_on_connection, Some(2));

        // And not again while the link stays on connection 2.
        RetryManager::handle_timeout(&cache, &handler, &config, entry)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(frames.load(Ordering::SeqCst), 1);
        assert_eq!(cache.get(&proxy_state).unwrap().retry_count, 3);
        assert_eq!(home_server.stats().outstanding(), 1);
    }

    /// RFC 2865 §4.1 / RFC 5080 §2.2.1: a retransmission is the same packet,
    /// Identifier included, and the Identifier stays taken while the request
    /// waits. Giving the request up returns it.
    #[tokio::test]
    async fn a_retry_resends_the_same_bytes_and_keeps_the_identifier() {
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let home_server = Arc::new(
            HomeServer::new(HomeServerConfig::udp(
                home.local_addr().unwrap().to_string(),
                "home_secret",
            ))
            .unwrap(),
        );
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cache = Arc::new(ProxyCache::new(100));
        let handler = Arc::new(
            ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap(),
        );
        let config = RetryConfig {
            max_retries: 2,
            ..create_test_config()
        };
        let request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        let proxy_state = handler
            .forward_request(
                request,
                nas.local_addr().unwrap(),
                Arc::clone(&home_server),
                CLIENT_SECRET.to_vec(),
                ReplySlot::default(),
            )
            .await
            .unwrap();
        assert_eq!(home_server.identifiers().available(), 255);

        for _ in 0..2 {
            let entry = cache.get(&proxy_state).unwrap();
            RetryManager::handle_timeout(&cache, &handler, &config, entry)
                .await
                .unwrap();
            assert_eq!(home_server.identifiers().available(), 255);
        }
        let mut frames = Vec::new();
        for _ in 0..3 {
            let mut buf = [0u8; 4096];
            let (len, _) = tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
                .await
                .expect("home server receives every transmission")
                .unwrap();
            frames.push(buf[..len].to_vec());
        }
        assert!(frames.iter().all(|f| *f == frames[0]), "same bytes");

        let entry = cache.get(&proxy_state).unwrap();
        RetryManager::handle_timeout(&cache, &handler, &config, entry)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("Access-Reject within 5 s")
            .unwrap();
        let reject = Packet::decode(&buf[..len]).unwrap();
        assert_eq!(reject.code, Code::AccessReject);
        assert_eq!(reject.identifier, NAS_IDENTIFIER);
        assert_eq!(home_server.identifiers().available(), 256, "given back");
    }

    fn nas_address() -> SocketAddr {
        "127.0.0.1:50000".parse().unwrap()
    }

    #[test]
    fn reject_is_signed_with_the_client_secret() {
        let mut entry = create_test_entry(nas_address());
        let proxy_state =
            |value: &[u8]| Attribute::new(AttributeType::ProxyState as u8, value.to_vec()).unwrap();
        entry
            .original_request
            .attributes
            .retain(|a| a.attr_type != AttributeType::ProxyState as u8);
        for value in [&[1u8, 1][..], &[2], &entry.proxy_state] {
            entry.original_request.add_attribute(proxy_state(value));
        }

        let reject = Packet::decode(&RetryManager::build_reject(&entry).unwrap()).unwrap();

        assert_eq!(reject.code, Code::AccessReject);
        assert_eq!(reject.identifier, NAS_IDENTIFIER);
        assert!(
            verify_response_authenticator(&reject, &REQUEST_AUTH, CLIENT_SECRET),
            "reject must verify under the NAS's shared secret"
        );
        assert!(
            !verify_response_authenticator(&reject, &REQUEST_AUTH, b""),
            "reject must not be signed with an empty secret"
        );
        let returned: Vec<Attribute> = reject
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::ProxyState as u8)
            .cloned()
            .collect();
        assert_eq!(returned, [proxy_state(&[1, 1]), proxy_state(&[2])]);
        assert!(matches!(
            check_message_authenticator(&reject, &REQUEST_AUTH, CLIENT_SECRET),
            Ok(MessageAuthenticatorCheck::Valid)
        ));
        assert_eq!(
            reject
                .find_all_attributes(AttributeType::ReplyMessage as u8)
                .len(),
            1
        );
    }

    /// The attributes of the reject for a request with these EAP-Messages and
    /// another proxy's Proxy-State, without the Message-Authenticator, which
    /// is checked together with the Response Authenticator.
    fn reject_attributes(eap_messages: &[&[u8]]) -> Vec<(u8, Vec<u8>)> {
        let mut entry = create_test_entry(nas_address());
        let own = entry.proxy_state;
        let attributes = eap_messages
            .iter()
            .map(|value| (AttributeType::EapMessage, *value))
            .chain([
                (AttributeType::ProxyState, &[1u8, 1][..]),
                (AttributeType::ProxyState, &own),
            ]);
        for (attr_type, value) in attributes {
            entry
                .original_request
                .add_attribute(Attribute::new(attr_type as u8, value.to_vec()).unwrap());
        }
        let reject = Packet::decode(&RetryManager::build_reject(&entry).unwrap()).unwrap();
        assert_eq!(reject.code, Code::AccessReject);
        assert_eq!(reject.identifier, NAS_IDENTIFIER);
        // First, as a protection for a NAS that does not verify it (CVE-2024-3596).
        assert_eq!(
            reject.attributes[0].attr_type,
            AttributeType::MessageAuthenticator as u8
        );
        assert!(matches!(
            check_message_authenticator(&reject, &REQUEST_AUTH, CLIENT_SECRET),
            Ok(MessageAuthenticatorCheck::Valid)
        ));
        assert!(verify_response_authenticator(
            &reject,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        reject
            .attributes
            .into_iter()
            .filter(|a| a.attr_type != AttributeType::MessageAuthenticator as u8)
            .map(|a| (a.attr_type, a.value))
            .collect()
    }

    /// RFC 3579 §2.6.3, §2.6.5: EAP-Failure for the peer, and no text for a
    /// NAS that waits in an EAP conversation. §2.6.2: Nak on role reversal.
    #[test]
    fn reject_of_an_eap_request_ends_the_eap_conversation() {
        let proxy_state = (AttributeType::ProxyState as u8, vec![1, 1]);
        let eap = |value: &[u8]| (AttributeType::EapMessage as u8, value.to_vec());

        let failure = [eap(&[4, 9, 0, 4]), proxy_state.clone()];
        assert_eq!(reject_attributes(&[&[2, 9, 0, 6, 1, b'a']]), failure);
        assert_eq!(reject_attributes(&[&[2], &[9, 0, 6], &[1, b'a']]), failure);
        assert_eq!(reject_attributes(&[&[2, 9, 0xff, 0xff]]), failure);
        assert_eq!(
            reject_attributes(&[&[1, 9, 0, 5, 1]]),
            [eap(&[2, 9, 0, 6, 3, 0]), proxy_state.clone()]
        );
        // No Identifier to answer.
        let no_eap = std::slice::from_ref(&proxy_state);
        assert_eq!(reject_attributes(&[&[]]), no_eap);
        assert_eq!(reject_attributes(&[&[2]]), no_eap);

        let not_eap = reject_attributes(&[]);
        assert_eq!(not_eap[0].0, AttributeType::ReplyMessage as u8);
        assert_eq!(not_eap[1..], [proxy_state]);
    }

    /// The cached request still has the NAS's EAP-Messages: the Identifier in
    /// the second one is the one answered.
    #[tokio::test]
    async fn the_eap_failure_answers_the_request_as_the_nas_sent_it() {
        let p = Pending::new().await;
        let mut request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        let fragments = [vec![2], vec![0x77, 0, 6], vec![1, b'a']]
            .map(|value| Attribute::new(AttributeType::EapMessage as u8, value).unwrap());
        for fragment in &fragments {
            request.add_attribute(fragment.clone());
        }
        add_message_authenticator(&mut request, &REQUEST_AUTH, CLIENT_SECRET).unwrap();
        let proxy_state = p
            .handler
            .forward_request(
                request,
                p.nas.local_addr().unwrap(),
                Arc::clone(&p.home_server),
                CLIENT_SECRET.to_vec(),
                ReplySlot::default(),
            )
            .await
            .unwrap();

        for _ in 0..=p.config.max_retries {
            let entry = p.cache.get(&proxy_state).unwrap();
            let cached: Vec<_> = entry
                .original_request
                .find_all_attributes(AttributeType::EapMessage as u8)
                .into_iter()
                .cloned()
                .collect();
            assert_eq!(cached, fragments);
            p.handle_timeout(&entry).await.unwrap();
        }

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), p.nas.recv_from(&mut buf))
            .await
            .expect("reject within 5 s")
            .unwrap();
        let reject = Packet::decode(&buf[..len]).unwrap();
        assert_eq!(reject.code, Code::AccessReject);
        let eap = reject.find_all_attributes(AttributeType::EapMessage as u8);
        assert_eq!(eap.len(), 1);
        assert_eq!(eap[0].value, [4, 0x77, 0, 4]);
    }

    // ---- The home server's reply against the retry manager ------------------

    /// A forwarded request that is pending at `home`, and the three parties.
    struct Pending {
        nas: UdpSocket,
        home: UdpSocket,
        cache: Arc<ProxyCache>,
        handler: Arc<ProxyHandler>,
        home_server: Arc<HomeServer>,
        config: RetryConfig,
    }

    impl Pending {
        async fn new() -> Self {
            let socket = async || UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let home = socket().await;
            let secret = format!("home-{:016x}", rand::random::<u64>());
            let home_server = Arc::new(
                HomeServer::new(HomeServerConfig::udp(
                    home.local_addr().unwrap().to_string(),
                    secret,
                ))
                .unwrap(),
            );
            let cache = Arc::new(ProxyCache::new(1));
            let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap()
                .with_nas_socket(Arc::new(socket().await));
            Self {
                nas: socket().await,
                home,
                cache,
                handler: Arc::new(handler),
                home_server,
                config: create_test_config(),
            }
        }

        /// Cache the request as `source`'s after `retry_count` resends and
        /// return the copy that the retry manager got from the cache.
        fn time_out(&self, source: SocketAddr, retry_count: u8) -> ProxyCacheEntry {
            let mut entry = entry_for(source, Arc::clone(&self.home_server));
            entry.retry_count = retry_count;
            self.cache.insert(entry.clone()).unwrap();
            self.home_server.stats().record_request();
            entry
        }

        async fn handle_timeout(&self, snapshot: &ProxyCacheEntry) -> ProxyResult<()> {
            RetryManager::handle_timeout(&self.cache, &self.handler, &self.config, snapshot.clone())
                .await
        }

        async fn scan(&self, timeout: Duration) {
            RetryManager::scan(&self.cache, &self.handler, &self.config, timeout).await;
        }

        /// Make the last send of a pending request `age` old.
        fn age(&self, state: &ProxyStateKey, age: Duration) {
            let snapshot = self.cache.get(state).expect("still pending");
            assert!(self.cache.update_if_unchanged(&snapshot, |entry| {
                entry.sent_at = Instant::now() - age;
            }));
        }

        /// The last send of a pending request was `by` longer ago.
        fn advance(&self, state: &ProxyStateKey, by: Duration) {
            let snapshot = self.cache.get(state).expect("still pending");
            assert!(
                self.cache
                    .update_if_unchanged(&snapshot, |entry| entry.sent_at -= by)
            );
        }

        /// The home server's genuine Access-Accept arrives.
        async fn reply(&self, entry: &ProxyCacheEntry) -> ProxyResult<()> {
            let secret = self.home_server.secret();
            let mut reply = Packet::new(
                Code::AccessAccept,
                entry.original_request.identifier,
                [0u8; 16],
            );
            reply.add_attribute(
                Attribute::new(AttributeType::ProxyState as u8, entry.proxy_state.to_vec())
                    .unwrap(),
            );
            add_message_authenticator(&mut reply, &REQUEST_AUTH, secret).unwrap();
            reply.authenticator = calculate_response_authenticator(&reply, &REQUEST_AUTH, secret);
            self.handler
                .handle_response(reply, self.home_server.address)
                .await
        }

        /// The codes of the packets the NAS and the home server got.
        async fn received(&self) -> (Vec<Code>, Vec<Code>) {
            (
                drain(&self.nas, &self.handler.nas_socket()).await,
                drain(&self.home, &self.handler.socket()).await,
            )
        }

        /// (requests sent, outstanding, timeouts, responses)
        fn counters(&self) -> (u64, u64, u64, u64) {
            let stats = self.home_server.stats();
            (
                stats.requests_sent(),
                stats.outstanding(),
                stats.timeouts(),
                stats.responses_received(),
            )
        }
    }

    /// The codes of all packets `from` has sent to `to`: whatever arrives
    /// before a last datagram on the same path.
    async fn drain(to: &UdpSocket, from: &UdpSocket) -> Vec<Code> {
        const LAST: &[u8] = b"last";
        from.send_to(LAST, to.local_addr().unwrap()).await.unwrap();
        let mut codes = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let (len, source) =
                tokio::time::timeout(Duration::from_secs(5), to.recv_from(&mut buf))
                    .await
                    .expect("last datagram within 5 s")
                    .unwrap();
            assert_eq!(source, from.local_addr().unwrap());
            if &buf[..len] == LAST {
                return codes;
            }
            codes.push(Packet::decode(&buf[..len]).unwrap().code);
        }
    }

    #[tokio::test]
    async fn a_reply_before_the_reject_is_the_only_answer() {
        let p = Pending::new().await;
        let snapshot = p.time_out(p.nas.local_addr().unwrap(), p.config.max_retries);
        p.reply(&snapshot).await.unwrap();
        p.handle_timeout(&snapshot).await.unwrap();
        assert_eq!(p.received().await, (vec![Code::AccessAccept], vec![]));
        assert_eq!(p.counters(), (1, 0, 0, 1));
    }

    #[tokio::test]
    async fn a_reply_before_the_resend_ends_the_request() {
        let p = Pending::new().await;
        let snapshot = p.time_out(p.nas.local_addr().unwrap(), 0);
        p.reply(&snapshot).await.unwrap();
        p.handle_timeout(&snapshot).await.unwrap();
        assert!(p.cache.is_empty(), "not brought back");
        assert_eq!(p.received().await, (vec![Code::AccessAccept], vec![]));
        assert_eq!(p.counters(), (1, 0, 0, 1));
    }

    #[tokio::test]
    async fn a_reply_after_the_reject_is_dropped() {
        let p = Pending::new().await;
        let snapshot = p.time_out(p.nas.local_addr().unwrap(), p.config.max_retries);
        p.handle_timeout(&snapshot).await.unwrap();
        assert!(matches!(
            p.reply(&snapshot).await,
            Err(ProxyError::CorrelationFailed)
        ));
        assert_eq!(p.received().await, (vec![Code::AccessReject], vec![]));
        assert_eq!(p.counters(), (1, 0, 1, 0));
    }

    #[tokio::test]
    async fn a_reply_after_the_resend_is_relayed() {
        let p = Pending::new().await;
        let snapshot = p.time_out(p.nas.local_addr().unwrap(), 0);
        p.handle_timeout(&snapshot).await.unwrap();
        // The copy from before the resend is no longer good for another one.
        p.handle_timeout(&snapshot).await.unwrap();
        p.reply(&snapshot).await.unwrap();
        assert_eq!(
            p.received().await,
            (vec![Code::AccessAccept], vec![Code::AccessRequest])
        );
        assert_eq!(p.counters(), (2, 0, 1, 1));
    }

    /// Wherever the two tasks switch, one of them answers.
    #[tokio::test]
    async fn a_reply_during_the_reject_leaves_one_answer() {
        let p = Pending::new().await;
        let snapshot = p.time_out(p.nas.local_addr().unwrap(), p.config.max_retries);
        let (timeout, reply) = tokio::join!(p.handle_timeout(&snapshot), p.reply(&snapshot));
        timeout.unwrap();
        let (nas, home) = p.received().await;
        assert_eq!((nas.len(), home.len()), (1, 0));
        assert_eq!(reply.is_ok(), nas == [Code::AccessAccept]);
        let rejected = u64::from(nas == [Code::AccessReject]);
        assert_eq!(p.counters(), (1, 0, rejected, 1 - rejected));
    }

    /// The same two parties on several threads, for the reject and for the
    /// resend. Which one wins varies; what is checked holds either way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_replies_and_timeouts_leave_one_answer_per_request() {
        let p = Arc::new(Pending::new().await);
        let nas = p.nas.local_addr().unwrap();
        for round in 0..400 {
            let last_try = round % 2 == 0;
            let retry_count = if last_try { p.config.max_retries } else { 0 };
            let snapshot = p.time_out(nas, retry_count);
            let before = p.counters();
            let start = Arc::new(tokio::sync::Barrier::new(2));
            let timeout = tokio::spawn({
                let (p, start, snapshot) = (p.clone(), start.clone(), snapshot.clone());
                async move {
                    start.wait().await;
                    p.handle_timeout(&snapshot).await
                }
            });
            let reply = tokio::spawn({
                let (p, snapshot) = (p.clone(), snapshot.clone());
                async move {
                    start.wait().await;
                    p.reply(&snapshot).await
                }
            });
            timeout.await.unwrap().unwrap();
            let replied = reply.await.unwrap().is_ok();

            let (nas_got, home_got) = p.received().await;
            let answer = if replied {
                Code::AccessAccept
            } else {
                Code::AccessReject
            };
            assert_eq!(nas_got, [answer], "round {round}");
            assert!(replied || last_try, "a resend never answers the NAS");
            assert!(p.cache.is_empty(), "round {round}");

            let after = p.counters();
            let resent = after.0 - before.0;
            assert_eq!(home_got.len() as u64, resent, "round {round}");
            assert_eq!(after.1, 0, "round {round}: nothing outstanding");
            let timeouts = if last_try {
                u64::from(!replied)
            } else {
                resent
            };
            assert_eq!(after.2 - before.2, timeouts, "round {round}");
            assert_eq!(after.3 - before.3, u64::from(replied), "round {round}");
        }
    }

    /// The home server's reply, the reject and the NAS's retransmissions at the
    /// same time, for a request admitted longer than the request cache's TTL
    /// ago. The NAS gets one answer, a retransmission gets the bytes of that
    /// answer, and the request is never admitted (forwarded) a second time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_retransmissions_get_the_one_answer() {
        use crate::cache::{Admission, RequestCache, RequestFingerprint, request_digest};

        let p = Arc::new(Pending::new().await);
        let nas = p.nas.local_addr().unwrap();
        let requests = Arc::new(RequestCache::new(Duration::from_secs(60), 1000));
        let mut buf = [0u8; 4096];
        for round in 0..200u8 {
            let fingerprint = RequestFingerprint::new(nas.ip(), round, &REQUEST_AUTH);
            let digest = request_digest(CLIENT_SECRET, &[round]);
            let mut entry = entry_for(nas, Arc::clone(&p.home_server));
            entry.retry_count = p.config.max_retries;
            let slot = &entry.reply_slot;
            let first = requests.admit_with(fingerprint.clone(), nas, digest, slot);
            assert!(first == Admission::New, "round {round}");
            slot.defer();
            requests.backdate(Duration::from_secs(61));
            p.cache.insert(entry.clone()).unwrap();
            p.home_server.stats().record_request();

            let start = Arc::new(tokio::sync::Barrier::new(3));
            let timeout = tokio::spawn({
                let (p, start, entry) = (p.clone(), start.clone(), entry.clone());
                async move {
                    start.wait().await;
                    p.handle_timeout(&entry).await
                }
            });
            let reply = tokio::spawn({
                let (p, start) = (p.clone(), start.clone());
                async move {
                    start.wait().await;
                    p.reply(&entry).await
                }
            });
            let retransmissions = tokio::spawn({
                let requests = requests.clone();
                async move {
                    start.wait().await;
                    loop {
                        match requests.admit(fingerprint.clone(), nas, digest) {
                            Admission::Replay(bytes) => return Some(bytes),
                            Admission::InProgress => tokio::task::yield_now().await,
                            Admission::New | Admission::Conflict => return None,
                        }
                    }
                }
            });
            timeout.await.unwrap().unwrap();
            let replied = reply.await.unwrap().is_ok();
            let replayed = tokio::time::timeout(Duration::from_secs(5), retransmissions)
                .await
                .expect("an answer is kept")
                .unwrap()
                .expect("still remembered");

            let (len, _) = tokio::time::timeout(Duration::from_secs(5), p.nas.recv_from(&mut buf))
                .await
                .expect("an answer within 5 s")
                .unwrap();
            assert!(
                replayed[..] == buf[..len],
                "round {round}: not the bytes the NAS got"
            );
            let code = Packet::decode(&replayed).unwrap().code;
            assert_eq!(code == Code::AccessAccept, replied, "round {round}");
            assert_eq!(p.received().await, (vec![], vec![]), "round {round}");
            requests.purge_source(nas); // backdated once only
        }
    }

    /// The request was resent and has timed out again: the reply comes between
    /// that resend and the reject for it. Then the same with the reject first.
    /// Either way the Identifier is free for another request afterwards.
    #[tokio::test]
    async fn after_a_resend_one_answer_ends_the_request_and_frees_the_identifier() {
        for reply_first in [true, false] {
            let mut p = Pending::new().await;
            p.config.max_retries = 1;
            let identifiers = p.home_server.identifiers();
            let proxy_state = p
                .handler
                .forward_request(
                    Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH),
                    p.nas.local_addr().unwrap(),
                    Arc::clone(&p.home_server),
                    CLIENT_SECRET.to_vec(),
                    ReplySlot::default(),
                )
                .await
                .unwrap();
            let first = p.cache.get(&proxy_state).unwrap();
            p.handle_timeout(&first).await.unwrap();
            let second = p.cache.get(&proxy_state).unwrap();
            assert_eq!(second.retry_count, 1);
            assert_eq!(p.counters(), (2, 1, 1, 0));
            assert_eq!(identifiers.available(), 255);

            let (answer, counters) = if reply_first {
                p.reply(&second).await.unwrap();
                p.handle_timeout(&second).await.unwrap();
                (Code::AccessAccept, (2, 0, 1, 1))
            } else {
                p.handle_timeout(&second).await.unwrap();
                assert!(p.reply(&second).await.is_err());
                (Code::AccessReject, (2, 0, 2, 0))
            };
            assert!(p.cache.is_empty());
            assert_eq!(
                p.received().await,
                (vec![answer], vec![Code::AccessRequest; 2])
            );
            assert_eq!(p.counters(), counters);

            // Copies hold it too, so that it is not reused under them.
            assert_eq!(identifiers.available(), 255);
            drop((first, second));
            assert_eq!(identifiers.available(), 256);
        }
    }

    /// An IPv6 NAS address behind an IPv4 socket: `send_to` fails at once.
    const UNREACHABLE_NAS: &str = "[::1]:50000";

    #[tokio::test]
    async fn a_reject_that_cannot_be_sent_is_tried_again_and_then_given_up() {
        let mut p = Pending::new().await;
        p.config.max_retries = 0;
        let identifiers = p.home_server.identifiers();
        let forwarded = p
            .handler
            .forward_request(
                Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH),
                UNREACHABLE_NAS.parse().unwrap(),
                Arc::clone(&p.home_server),
                CLIENT_SECRET.to_vec(),
                ReplySlot::default(),
            )
            .await
            .unwrap();
        let snapshot = p.cache.get(&forwarded).unwrap();
        for failures in 1..MAX_REJECT_SENDS {
            assert!(p.handle_timeout(&snapshot).await.is_err());
            let entry = p.cache.get(&forwarded).expect("put back");
            assert_eq!(entry.reject_failures, failures);
            assert_eq!(entry.retry_count, snapshot.retry_count);
            assert_eq!(entry.sent_at, snapshot.sent_at);
            assert_eq!(p.counters(), (1, 1, 0, 0));
            // The home server's reply may still be the answer.
            assert!(entry.reply_slot.reply().is_none());
        }
        p.handle_timeout(&snapshot).await.unwrap();
        assert!(
            snapshot.reply_slot.reply().is_some(),
            "for a retransmission"
        );
        assert!(p.cache.is_empty(), "given up");
        assert_eq!(p.counters(), (1, 0, 1, 0));
        drop(snapshot);
        assert_eq!(identifiers.available(), 256);
    }

    #[tokio::test]
    async fn a_sent_reject_is_kept_for_retransmissions() {
        let p = Pending::new().await;
        let snapshot = p.time_out(p.nas.local_addr().unwrap(), p.config.max_retries);
        p.handle_timeout(&snapshot).await.unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), p.nas.recv_from(&mut buf))
            .await
            .expect("reject within 5 s")
            .unwrap();
        let kept = snapshot.reply_slot.reply().expect("kept");
        assert!(kept[..] == buf[..len], "not the bytes the NAS got");
    }

    #[tokio::test]
    async fn a_reply_after_a_failed_reject_is_the_only_answer() {
        let p = Pending::new().await;
        let snapshot = p.time_out(UNREACHABLE_NAS.parse().unwrap(), p.config.max_retries);
        assert!(p.handle_timeout(&snapshot).await.is_err());

        // The NAS can be reached from here on.
        let nas = p.nas.local_addr().unwrap();
        assert!(
            p.cache
                .update_if_unchanged(&snapshot, |entry| entry.original_source = nas)
        );
        p.reply(&snapshot).await.unwrap();
        assert!(p.cache.is_empty());
        p.scan(Duration::ZERO).await;
        p.handle_timeout(&snapshot).await.unwrap();
        assert_eq!(p.received().await, (vec![Code::AccessAccept], vec![]));
        assert_eq!(p.counters(), (1, 0, 0, 1));
    }

    // ---- Every pending request ends in an answer ----------------------------

    #[tokio::test]
    async fn the_default_timers_end_in_a_reject() {
        let defaults = ProxyConfig::default();
        let timeout = Duration::from_secs(defaults.attempt_timeout());
        let mut p = Pending::new().await;
        p.config = defaults.retry;
        let resends = p.config.max_retries;
        let state = p.time_out(p.nas.local_addr().unwrap(), 0).proxy_state;

        for retry in 1..=resends {
            p.age(&state, timeout + Duration::from_secs(1));
            p.scan(timeout).await;
            let entry = p.cache.get(&state).expect("still pending");
            assert_eq!(entry.retry_count, retry);
            // Not due again before the next timeout.
            p.scan(timeout).await;
            assert_eq!(p.cache.get(&state).unwrap().retry_count, retry);
        }
        p.age(&state, timeout + Duration::from_secs(1));
        p.scan(timeout).await;
        assert!(p.cache.is_empty());
        assert_eq!(
            p.received().await,
            (
                vec![Code::AccessReject],
                vec![Code::AccessRequest; usize::from(resends)]
            )
        );
        let attempts = u64::from(resends) + 1;
        assert_eq!(p.counters(), (attempts, 0, attempts, 0));
    }

    /// The scans of the default timers on a virtual clock, from the send to
    /// the reject: the limit that the test of the defaults checks is the one
    /// of the real scan. A scan that comes a little early finds a request that
    /// is not quite due, which makes every wait almost one scan longer.
    #[tokio::test]
    async fn the_default_timers_reject_within_the_computed_time() {
        let defaults = ProxyConfig::default();
        let timeout = Duration::from_secs(defaults.attempt_timeout());
        let shortest = timeout * (u32::from(defaults.retry.max_retries) + 1);
        let longest = Duration::from_secs(defaults.longest_wait_for_the_reject());

        for early in [Duration::ZERO, Duration::from_millis(50)] {
            let step = Duration::from_secs(defaults.scan_interval()) - early;
            let mut p = Pending::new().await;
            p.config = defaults.retry.clone();
            let started = Instant::now();
            let state = p.time_out(p.nas.local_addr().unwrap(), 0).proxy_state;

            let mut clock = Duration::ZERO;
            p.scan(timeout).await;
            while !p.cache.is_empty() {
                clock += step;
                assert!(clock <= longest, "no reject after {longest:?}");
                p.advance(&state, step);
                p.scan(timeout).await;
            }
            // The real time counts too: it is part of the request's age.
            assert!(
                clock + started.elapsed() >= shortest,
                "a reject after {clock:?}, before {shortest:?}"
            );
            assert_eq!(p.received().await.0, [Code::AccessReject]);
        }
    }

    /// A scan so late that every timer has run out since the last send.
    #[tokio::test]
    async fn a_late_scan_resends_or_rejects() {
        let defaults = ProxyConfig::default();
        let timeout = Duration::from_secs(defaults.attempt_timeout());
        let late = Duration::from_secs(
            defaults.cache_ttl + defaults.proxy_timeout + defaults.retry.retry_interval + 1,
        );
        let mut p = Pending::new().await;
        p.config.max_retries = 1;
        let state = p.time_out(p.nas.local_addr().unwrap(), 0).proxy_state;

        p.age(&state, late);
        p.scan(timeout).await;
        assert_eq!(p.received().await, (vec![], vec![Code::AccessRequest]));
        p.age(&state, late);
        p.scan(timeout).await;
        assert_eq!(p.received().await, (vec![Code::AccessReject], vec![]));
        assert!(p.cache.is_empty());
        assert_eq!(p.counters(), (2, 0, 2, 0));
    }

    /// `tokio::time::interval` panics on 0.
    #[tokio::test]
    async fn the_task_survives_an_extreme_retry_interval() {
        for retry_interval in [0, u64::MAX] {
            let p = Pending::new().await;
            let state = p.time_out(p.nas.local_addr().unwrap(), 0).proxy_state;
            p.age(&state, Duration::from_secs(60));
            let config = RetryConfig {
                max_retries: 0,
                retry_interval,
                ..create_test_config()
            };
            let manager = RetryManager::new(
                Arc::clone(&p.cache),
                Arc::clone(&p.handler),
                config,
                Duration::from_secs(30),
            );
            let task = manager.start();
            let mut buf = [0u8; 4096];
            let (len, _) = tokio::time::timeout(Duration::from_secs(5), p.nas.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("no reject with retry_interval {retry_interval}"))
                .unwrap();
            assert_eq!(
                Packet::decode(&buf[..len]).unwrap().code,
                Code::AccessReject
            );
            assert!(p.cache.is_empty());
            assert!(!task.is_finished());
            task.abort();
        }
    }

    // ---- A panic does not end the task --------------------------------------

    /// A pending request that is due at the next scan. Added without the
    /// capacity check, beside the entry that injects the panic.
    fn add_due(p: &Pending, proxy_state: ProxyStateKey) {
        let mut entry = entry_for(p.nas.local_addr().unwrap(), Arc::clone(&p.home_server));
        entry.proxy_state = proxy_state;
        entry.sent_at -= Duration::from_secs(60);
        p.home_server.stats().record_request();
        p.cache.put_back(entry);
    }

    fn manager(p: &Pending) -> RetryManager {
        let config = RetryConfig {
            max_retries: 0,
            ..create_test_config()
        };
        let timeout = Duration::from_secs(30);
        RetryManager::new(p.cache.clone(), p.handler.clone(), config, timeout)
    }

    async fn gets_a_reject(p: &Pending) {
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(10), p.nas.recv_from(&mut buf))
            .await
            .expect("a reject within 10 s")
            .unwrap();
        let code = Packet::decode(&buf[..len]).unwrap().code;
        assert_eq!(code, Code::AccessReject);
    }

    /// One request makes every scan panic. The others are answered in the same
    /// scan and in later ones, and dropping the manager still ends the task.
    #[tokio::test]
    async fn a_request_that_panics_does_not_stop_the_others() {
        let p = Pending::new().await;
        add_due(&p, PANIC_IN_REQUEST);
        for id in 1..=8 {
            add_due(&p, [id; 16]);
        }
        let manager = manager(&p);
        let task = manager.start();
        for _ in 1..=8 {
            gets_a_reject(&p).await;
        }
        add_due(&p, [9; 16]);
        gets_a_reject(&p).await;
        assert!(p.cache.get(&PANIC_IN_REQUEST).is_some(), "it did not panic");
        assert_eq!(p.cache.len(), 1);

        drop(manager);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("stopped")
            .unwrap();
    }

    /// A request that panics every time ends: after the retries, and after as
    /// many rejects as when they cannot be sent. Every attempt is counted.
    #[tokio::test]
    async fn a_request_that_always_panics_is_given_up() {
        for (state, resends) in [(PANIC_IN_REQUEST, 0), (PANIC_IN_REJECT, 2)] {
            let p = Pending::new().await;
            add_due(&p, state);
            for retry in 1..=p.config.max_retries {
                p.scan(Duration::from_secs(30)).await;
                assert_eq!(p.cache.get(&state).unwrap().retry_count, retry);
                let retries = u64::from(retry);
                assert_eq!(p.counters(), (retries + 1, 1, retries, 0));
                p.scan(Duration::from_secs(30)).await;
                assert_eq!(p.cache.get(&state).unwrap().retry_count, retry, "not due");
                p.age(&state, Duration::from_secs(60));
            }
            for failures in 1..MAX_REJECT_SENDS {
                p.scan(Duration::from_secs(30)).await;
                let entry = p.cache.get(&state).expect("tried again");
                assert_eq!(entry.reject_failures, failures);
                assert_eq!(p.counters(), (3, 1, 2, 0));
            }
            p.scan(Duration::from_secs(30)).await;
            assert!(p.cache.is_empty(), "given up");
            assert_eq!(p.counters(), (3, 0, 3, 0));
            let (nas, home) = p.received().await;
            assert!(nas.is_empty(), "no reject could be made");
            assert_eq!(home.len(), resends);
        }
    }

    /// Without retries every panic counts towards the limit of the rejects.
    #[tokio::test]
    async fn a_request_that_always_panics_is_given_up_without_retries() {
        let mut p = Pending::new().await;
        p.config.max_retries = 0;
        add_due(&p, PANIC_IN_REQUEST);
        for failures in 1..MAX_REJECT_SENDS {
            p.scan(Duration::from_secs(30)).await;
            let entry = p.cache.get(&PANIC_IN_REQUEST).expect("tried again");
            assert_eq!((entry.retry_count, entry.reject_failures), (0, failures));
            assert_eq!(p.counters(), (1, 1, 0, 0));
        }
        p.scan(Duration::from_secs(30)).await;
        assert!(p.cache.is_empty(), "given up");
        assert_eq!(p.counters(), (1, 0, 1, 0));
        let (nas, home) = p.received().await;
        assert!(nas.is_empty() && home.is_empty(), "nothing was sent");
    }

    /// The home server's reply took the request before the panic was counted.
    #[tokio::test]
    async fn a_panic_after_the_answer_counts_nothing() {
        let p = Pending::new().await;
        for retry_count in [0, p.config.max_retries] {
            let mut snapshot = p.time_out(p.nas.local_addr().unwrap(), retry_count);
            snapshot.reject_failures = MAX_REJECT_SENDS;
            p.reply(&snapshot).await.unwrap();
            let before = p.counters();
            RetryManager::count_panic(&p.cache, &p.config, &snapshot);
            assert_eq!(p.counters(), before);
            assert!(p.cache.is_empty(), "not brought back");
        }
    }

    /// The scan itself panics: the next one runs, not before the next tick.
    /// Aborting the task leaves nothing behind.
    #[tokio::test]
    async fn a_scan_that_panics_is_followed_by_the_next() {
        let p = Pending::new().await;
        add_due(&p, PANIC_IN_SCAN);
        add_due(&p, [1; 16]);
        let manager = manager(&p);
        let holders = Arc::strong_count(&p.cache);
        let started = Instant::now();
        let task = manager.start();
        gets_a_reject(&p).await;
        assert!(started.elapsed() >= Duration::from_millis(900), "no pause");
        assert!(p.cache.is_empty());

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(Arc::strong_count(&p.cache), holders);
    }

    // ---- Failover to another home server ------------------------------------

    mod failover {
        use super::*;
        use crate::proxy::home_server::HomeServerState;
        use crate::proxy::pool::{HomeServerPool, HomeServerPoolConfig, LoadBalanceStrategy};
        use radius_proto::auth::{decrypt_user_password, encrypt_user_password};

        /// (requests sent, outstanding, timeouts, responses)
        type Counters = (u64, u64, u64, u64);

        fn random_text() -> String {
            format!("{:016x}", rand::random::<u64>())
        }

        fn attribute(ty: AttributeType, value: &[u8]) -> Attribute {
            Attribute::new(ty as u8, value.to_vec()).unwrap()
        }

        /// A pool of home servers that a NAS's logins go to, the first one
        /// first.
        struct Setup {
            nas: UdpSocket,
            homes: Vec<UdpSocket>,
            servers: Vec<Arc<HomeServer>>,
            cache: Arc<ProxyCache>,
            handler: Arc<ProxyHandler>,
            config: RetryConfig,
            password: String,
        }

        impl Setup {
            async fn new(count: usize) -> Self {
                Self::with(count, |_| {}).await
            }

            async fn with(count: usize, change: impl Fn(&mut Vec<HomeServerConfig>)) -> Self {
                let socket = async || UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut homes = Vec::new();
                for _ in 0..count {
                    homes.push(socket().await);
                }
                let mut servers = homes
                    .iter()
                    .map(|home| {
                        HomeServerConfig::udp(home.local_addr().unwrap().to_string(), random_text())
                    })
                    .collect();
                change(&mut servers);
                let pool = HomeServerPool::new(HomeServerPoolConfig {
                    name: "pool".to_string(),
                    strategy: LoadBalanceStrategy::Failover,
                    servers,
                })
                .unwrap();
                let servers = pool.servers.clone();
                let cache = Arc::new(ProxyCache::new(100));
                let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap()
                    .with_nas_socket(Arc::new(socket().await))
                    .with_pools(vec![Arc::new(pool)]);
                Self {
                    nas: socket().await,
                    homes,
                    servers,
                    cache,
                    handler: Arc::new(handler),
                    config: create_test_config(),
                    password: random_text(),
                }
            }

            /// The NAS's PAP login with `extra`, forwarded to the first server.
            /// An error of the send is what the retries are for.
            async fn login(&self, extra: &[Attribute]) -> ProxyStateKey {
                let mut request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
                let hidden = encrypt_user_password(&self.password, CLIENT_SECRET, &REQUEST_AUTH);
                request.add_attribute(attribute(AttributeType::UserPassword, &hidden.unwrap()));
                for attribute in extra {
                    request.add_attribute(attribute.clone());
                }
                let before: Vec<_> = self.cache.cache_keys();
                let _ = self
                    .handler
                    .forward_request(
                        request,
                        self.nas.local_addr().unwrap(),
                        Arc::clone(&self.servers[0]),
                        CLIENT_SECRET.to_vec(),
                        ReplySlot::default(),
                    )
                    .await;
                let mut new = self.cache.cache_keys();
                new.retain(|key| !before.contains(key));
                assert_eq!(new.len(), 1);
                new[0]
            }

            fn entry(&self, state: &ProxyStateKey) -> ProxyCacheEntry {
                self.cache.get(state).expect("still pending")
            }

            async fn handle(&self, snapshot: &ProxyCacheEntry) {
                RetryManager::handle_timeout(
                    &self.cache,
                    &self.handler,
                    &self.config,
                    snapshot.clone(),
                )
                .await
                .unwrap();
            }

            async fn time_out(&self, state: &ProxyStateKey) {
                self.handle(&self.entry(state)).await;
            }

            /// The genuine Access-Accept of server `index` to the request as
            /// `asked` has it.
            async fn reply(&self, index: usize, asked: &ProxyCacheEntry) -> ProxyResult<()> {
                let reply = self.signed_reply(index, asked, 0);
                let address = self.servers[index].address;
                self.handler.handle_response(reply, address).await
            }

            /// The same, not sent yet, with `padding` Class attributes of the
            /// largest size.
            fn signed_reply(&self, index: usize, asked: &ProxyCacheEntry, padding: u8) -> Packet {
                let class = |octet| attribute(AttributeType::Class, &[octet; 253]);
                self.accept_with(index, asked, (0..padding).map(class).collect())
            }

            /// Server `index`'s Access-Accept with these attributes.
            fn accept_with(
                &self,
                index: usize,
                asked: &ProxyCacheEntry,
                attributes: Vec<Attribute>,
            ) -> Packet {
                let server = &self.servers[index];
                let identifier = asked.original_request.identifier;
                let mut reply = Packet::new(Code::AccessAccept, identifier, [0u8; 16]);
                for attribute in attributes {
                    reply.add_attribute(attribute);
                }
                reply.add_attribute(attribute(AttributeType::ProxyState, &asked.proxy_state));
                add_message_authenticator(&mut reply, &REQUEST_AUTH, server.secret()).unwrap();
                reply.authenticator =
                    calculate_response_authenticator(&reply, &REQUEST_AUTH, server.secret());
                reply
            }

            /// Cache a login of the first server, as [`Self::login`] leaves it
            /// but with this Proxy-State.
            fn insert(&self, proxy_state: ProxyStateKey) {
                let mut entry = entry_for(self.nas.local_addr().unwrap(), self.servers[0].clone());
                entry.proxy_state = proxy_state;
                self.servers[0].stats().record_request();
                self.cache.insert(entry).unwrap();
            }

            /// What the NAS got.
            async fn answers(&self) -> Vec<Code> {
                drain(&self.nas, &self.handler.nas_socket()).await
            }

            /// How many requests each home server got.
            async fn requests(&self) -> Vec<usize> {
                let mut counts = Vec::new();
                for home in &self.homes {
                    counts.push(drain(home, &self.handler.socket()).await.len());
                }
                counts
            }

            fn counters(&self, index: usize) -> Counters {
                let stats = self.servers[index].stats();
                (
                    stats.requests_sent(),
                    stats.outstanding(),
                    stats.timeouts(),
                    stats.responses_received(),
                )
            }

            /// Nothing is left of any request: one end for each transmission,
            /// and every Identifier is free.
            fn assert_settled(&self) {
                assert!(self.cache.is_empty());
                for (index, server) in self.servers.iter().enumerate() {
                    let (sent, outstanding, timeouts, responses) = self.counters(index);
                    assert_eq!(outstanding, 0, "server {index}");
                    assert_eq!(sent, timeouts + responses, "server {index}");
                    assert_eq!(server.identifiers().available(), 256, "server {index}");
                }
            }
        }

        async fn receive(socket: &UdpSocket) -> Packet {
            let mut buf = [0u8; 4096];
            let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
                .await
                .expect("a packet within 5 s")
                .unwrap();
            Packet::decode(&buf[..len]).unwrap()
        }

        /// The request as the second server gets it, and its answer.
        #[tokio::test]
        async fn the_second_timeout_moves_a_login_to_another_server_that_answers_it() {
            let s = Setup::new(2).await;
            // Different Identifiers on the two paths.
            let taken = s.servers[1].identifiers().allocate().unwrap();
            let state = s.login(&[]).await;
            let at_first = receive(&s.homes[0]).await;
            s.time_out(&state).await;
            assert!(s.entry(&state).moved_from.is_none());
            assert_eq!(s.requests().await, [1, 0], "resent to the first");

            let before = Instant::now();
            s.time_out(&state).await;
            let entry = s.entry(&state);
            let first = entry.moved_from.as_ref().expect("moved");
            assert!(Arc::ptr_eq(&first.home_server, &s.servers[0]) && entry.sent_at >= before);
            assert_eq!(first.identifier, at_first.identifier);
            assert_eq!(entry.retry_count, 2);
            assert!(Arc::ptr_eq(&entry.home_server, &s.servers[1]));
            assert_eq!(
                entry.identifier.identifier(),
                entry.original_request.identifier
            );
            assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (1, 1, 0, 0)));
            assert_eq!(s.servers[0].identifiers().available(), 256);
            assert_eq!(s.servers[1].identifiers().available(), 254);

            let at_second = receive(&s.homes[1]).await;
            let secret = s.servers[1].secret();
            assert_ne!(at_second.identifier, at_first.identifier);
            assert_eq!(at_second.authenticator, REQUEST_AUTH);
            assert_eq!(
                at_second.encode().unwrap().len(),
                at_first.encode().unwrap().len()
            );
            let hidden = at_second.find_attribute(AttributeType::UserPassword as u8);
            let password = decrypt_user_password(&hidden.unwrap().value, secret, &REQUEST_AUTH);
            assert!(*password.unwrap() == s.password, "User-Password");
            assert!(matches!(
                check_message_authenticator(&at_second, &REQUEST_AUTH, secret),
                Ok(MessageAuthenticatorCheck::Valid)
            ));
            let proxy_states = at_second.find_all_attributes(AttributeType::ProxyState as u8);
            assert_eq!(proxy_states.len(), 1);

            s.reply(1, &entry).await.unwrap();
            let answer = receive(&s.nas).await;
            assert_eq!(
                (answer.code, answer.identifier),
                (Code::AccessAccept, NAS_IDENTIFIER)
            );
            assert!(verify_response_authenticator(
                &answer,
                &REQUEST_AUTH,
                CLIENT_SECRET
            ));
            assert!(entry.reply_slot.reply().is_some(), "for a retransmission");
            drop((entry, taken));
            assert_eq!(s.counters(1), (1, 0, 0, 1));
            s.assert_settled();
        }

        /// Which server gets how many transmissions until the reject, when
        /// none answers. In all there are always `max_retries` + 1.
        #[tokio::test]
        async fn a_login_moves_once_and_at_the_right_timeout() {
            let conversation = [attribute(AttributeType::State, &[7; 16])];
            let eap = [attribute(AttributeType::EapMessage, &[2, 1, 0, 6, 1, b'a'])];
            let eap_conversation = [eap[0].clone(), conversation[0].clone()];
            for (max_retries, failover_on_timeout, extra, expected) in [
                (2, true, &[][..], [2, 1, 0]),
                (2, true, &eap, [2, 1, 0]),
                (1, true, &[], [1, 1, 0]),
                (0, true, &[], [1, 0, 0]),
                (5, true, &[], [2, 4, 0]),
                (2, false, &[], [3, 0, 0]),
                (1, false, &[], [2, 0, 0]),
                (2, true, &conversation, [3, 0, 0]),
                (1, true, &conversation, [2, 0, 0]),
                (2, true, &eap_conversation, [3, 0, 0]),
            ] {
                let mut s = Setup::new(3).await;
                s.config.max_retries = max_retries;
                s.config.failover_on_timeout = failover_on_timeout;
                let state = s.login(extra).await;
                for _ in 0..max_retries {
                    s.time_out(&state).await;
                }
                assert!(s.answers().await.is_empty());
                s.time_out(&state).await;
                let case = format!("{max_retries} {failover_on_timeout} {expected:?}");
                assert_eq!(s.answers().await, [Code::AccessReject], "{case}");
                assert_eq!(s.requests().await, expected, "{case}");
                s.assert_settled();
            }
        }

        /// Without another usable server the login is resent, and the next
        /// timeout looks again.
        #[tokio::test]
        async fn a_login_stays_until_another_server_is_usable() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 4;
            let state = s.login(&[]).await;
            s.time_out(&state).await;

            let other = Arc::clone(&s.servers[1]);
            other.set_state(HomeServerState::Down);
            s.time_out(&state).await;
            other.set_state(HomeServerState::Up);
            let leases: Vec<_> = std::iter::from_fn(|| other.identifiers().allocate()).collect();
            s.time_out(&state).await;
            assert_eq!(s.requests().await, [4, 0]);
            assert_eq!((s.counters(0), s.counters(1)), ((4, 1, 3, 0), (0, 0, 0, 0)));

            drop(leases);
            s.time_out(&state).await;
            assert_eq!(s.requests().await, [0, 1]);
            s.time_out(&state).await;
            assert_eq!(s.answers().await, [Code::AccessReject]);
            s.assert_settled();
        }

        /// An embedder that gives the handler no pools gets no failover.
        #[tokio::test]
        async fn a_login_stays_when_the_pools_are_not_known() {
            let mut s = Setup::new(2).await;
            let handler = ProxyHandler::new(s.cache.clone(), "127.0.0.1:0".parse().unwrap());
            s.handler = Arc::new(handler.await.unwrap());
            let state = s.login(&[]).await;
            s.time_out(&state).await;
            s.time_out(&state).await;
            assert_eq!(s.requests().await, [3, 0]);
        }

        /// The first server answers after the scan copied the entry.
        #[tokio::test]
        async fn a_reply_before_the_move_is_the_only_answer() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            let state = s.login(&[]).await;
            let snapshot = s.entry(&state);
            s.reply(0, &snapshot).await.unwrap();
            s.handle(&snapshot).await;
            drop(snapshot);
            assert_eq!(s.answers().await, [Code::AccessAccept]);
            assert_eq!(s.requests().await, [1, 0]);
            assert_eq!(s.counters(1), (0, 0, 0, 0));
            s.assert_settled();
        }

        /// The first server's late replies are dropped, also when Identifier
        /// and secret are the same at both, and the second one's answer counts
        /// once.
        #[tokio::test]
        async fn after_the_move_only_the_second_server_answers() {
            for same_secret in [false, true] {
                let mut s = Setup::with(2, |servers| {
                    if same_secret {
                        servers[1].secret = servers[0].secret.clone();
                    }
                })
                .await;
                s.config.max_retries = 1;
                let state = s.login(&[]).await;
                let first = s.entry(&state);
                s.time_out(&state).await;
                let second = s.entry(&state);
                assert_eq!(
                    first.original_request.identifier,
                    second.original_request.identifier
                );
                assert_eq!(s.servers[0].secret() == s.servers[1].secret(), same_secret);

                assert!(s.reply(0, &first).await.is_err(), "late");
                assert!(s.answers().await.is_empty());
                assert_eq!(s.counters(0), (1, 0, 1, 0));
                assert_eq!(s.counters(1), (1, 1, 0, 0));
                s.reply(1, &second).await.unwrap();
                assert!(s.reply(1, &second).await.is_err(), "twice");
                assert!(s.reply(0, &first).await.is_err(), "later still");
                // The copy from before the move is no longer good for anything.
                s.handle(&first).await;
                drop((first, second));
                assert_eq!(s.answers().await, [Code::AccessAccept]);
                assert_eq!(s.requests().await, [1, 1]);
                s.assert_settled();
            }
        }

        /// RFC 5997 §4.5: the first server's late reply shows that this server
        /// works, if it verifies under its own secret and Identifier. It is
        /// never relayed, and it says nothing about the second server.
        #[tokio::test]
        async fn a_late_reply_after_the_move_is_a_sign_of_life_only_if_it_verifies() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            // Different Identifiers on the two paths.
            let taken = s.servers[1].identifiers().allocate().unwrap();
            let state = s.login(&[]).await;
            let first = s.entry(&state);
            s.time_out(&state).await;
            let second = s.entry(&state);
            assert_ne!(
                first.original_request.identifier,
                second.original_request.identifier
            );
            for server in &s.servers {
                server.health_stats().record_failure();
            }
            let failures = |index: usize| s.servers[index].health_stats().consecutive_failures();

            let genuine = s.signed_reply(0, &first, 0);
            let mut bad_authenticator = genuine.clone();
            bad_authenticator.authenticator[0] ^= 1;
            let mut unsigned = genuine.clone();
            unsigned
                .attributes
                .retain(|a| a.attr_type != AttributeType::MessageAuthenticator as u8);
            unsigned.authenticator =
                calculate_response_authenticator(&unsigned, &REQUEST_AUTH, s.servers[0].secret());
            let address = s.servers[0].address;
            for (case, reply) in [
                ("Response Authenticator", bad_authenticator),
                ("no Message-Authenticator", unsigned),
                ("the second server's secret", s.signed_reply(1, &first, 0)),
                ("the second Identifier", s.signed_reply(0, &second, 0)),
            ] {
                assert!(
                    s.handler.handle_response(reply, address).await.is_err(),
                    "{case}"
                );
                assert_eq!((failures(0), failures(1)), (1, 1), "{case}");
            }

            assert!(s.handler.handle_response(genuine, address).await.is_err());
            assert_eq!((failures(0), failures(1)), (0, 1));
            assert!(s.answers().await.is_empty(), "never relayed");
            assert_eq!((s.counters(0), s.counters(1)), ((1, 0, 1, 0), (1, 1, 0, 0)));

            s.reply(1, &second).await.unwrap();
            drop((first, second, taken));
            assert_eq!(s.answers().await, [Code::AccessAccept]);
            s.assert_settled();
        }

        /// RFC 2548 §2.4.2, RFC 2868 §3.5: the keys and the Tunnel-Password in
        /// the second server's reply are hidden with its own secret, and reach
        /// the NAS under the client secret.
        #[tokio::test]
        async fn the_second_servers_reply_attributes_are_rekeyed_for_the_nas() {
            use radius_proto::{MppeKeys, TunnelPassword};
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            let state = s.login(&[]).await;
            s.time_out(&state).await;
            let moved = s.entry(&state);
            assert!(Arc::ptr_eq(&moved.home_server, &s.servers[1]));

            let octets = || Zeroizing::new((0..32).map(|_| rand::random()).collect::<Vec<u8>>());
            let keys = MppeKeys {
                send_key: octets(),
                recv_key: octets(),
            };
            let tunnel = TunnelPassword {
                tag: 1,
                password: octets(),
            };
            let secret = s.servers[1].secret();
            let mut attributes = keys.to_attributes(secret, &REQUEST_AUTH).unwrap();
            attributes.push(tunnel.to_attribute(secret, &REQUEST_AUTH).unwrap());
            let reply = s.accept_with(1, &moved, attributes);
            let address = s.servers[1].address;
            s.handler.handle_response(reply, address).await.unwrap();

            let accept = receive(&s.nas).await;
            let got = MppeKeys::from_packet(&accept, CLIENT_SECRET, &REQUEST_AUTH);
            assert!(got.unwrap() == Some(keys), "MS-MPPE keys");
            let hidden = accept.find_attribute(AttributeType::TunnelPassword as u8);
            let got = TunnelPassword::from_attribute(hidden.unwrap(), CLIENT_SECRET, &REQUEST_AUTH)
                .unwrap();
            assert!(got.tag == 1 && got.password == tunnel.password, "tunnel");
        }

        /// Only the server the login has left is expected to answer late.
        #[tokio::test]
        async fn a_reply_from_a_third_address_is_a_warning_also_after_the_move() {
            use crate::log_escape::test_support::{LogCapture, lines_with};
            let mut s = Setup::new(3).await;
            s.config.max_retries = 1;
            let state = s.login(&[]).await;
            let first = s.entry(&state);
            let log = LogCapture::start();
            s.time_out(&state).await;
            let text = log.text();
            let line = lines_with(&text, "sending the request to another one");
            assert_eq!(line.len(), 1);
            assert!(line[0].contains("INFO") && line[0].contains("from_transport=udp"));

            assert!(s.reply(0, &first).await.is_err());
            assert!(!log.text().contains("WARN"), "a late reply");
            assert!(s.reply(2, &first).await.is_err());
            assert_eq!(lines_with(&log.text(), "WARN").len(), 1);
            assert!(log.text().contains("Response from unexpected home server"));
        }

        /// A panic in the preparation costs one attempt each time: the login
        /// stays at its server and gets its reject after `max_retries`.
        #[tokio::test]
        async fn a_failover_that_always_panics_ends_in_the_reject() {
            let s = Setup::new(2).await;
            s.insert(PANIC_IN_FAILOVER);
            for retry in 1..=s.config.max_retries {
                RetryManager::scan(&s.cache, &s.handler, &s.config, Duration::ZERO).await;
                assert_eq!(s.entry(&PANIC_IN_FAILOVER).retry_count, retry);
                assert_eq!(s.counters(0).1, 1);
            }
            assert!(s.answers().await.is_empty());
            RetryManager::scan(&s.cache, &s.handler, &s.config, Duration::ZERO).await;
            assert_eq!(s.answers().await, [Code::AccessReject]);
            assert_eq!(s.requests().await, [1, 0], "one resend, no failover");
            assert_eq!(s.counters(0), (3, 0, 3, 0));
            s.assert_settled();
        }

        /// The first server's old Identifier belongs to another login when its
        /// late reply comes: that login is not answered by it.
        #[tokio::test]
        async fn a_late_reply_does_not_answer_the_next_login_with_its_identifier() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            let moved = s.login(&[]).await;
            let mut late = s.entry(&moved);
            let old = late.original_request.identifier;
            s.time_out(&moved).await;
            // All but that Identifier, which the copy still holds, are taken.
            let _leases: Vec<_> =
                std::iter::from_fn(|| s.servers[0].identifiers().allocate()).collect();
            late.identifier = test_lease(old);
            let next = s.login(&[]).await;
            assert_eq!(s.entry(&next).original_request.identifier, old);

            assert!(s.reply(0, &late).await.is_err());
            assert!(s.answers().await.is_empty());
            assert_eq!(s.cache.len(), 2);
        }

        /// A send to the second server that fails counts as an attempt. The
        /// login does not go back.
        #[tokio::test]
        async fn a_failed_send_to_the_second_server_ends_in_the_reject() {
            // An IPv6 address behind an IPv4 socket: `send_to` fails at once.
            let mut s = Setup::with(2, |servers| {
                servers[1].address = "[::1]:1812".to_string();
            })
            .await;
            s.config.max_retries = 3;
            let state = s.login(&[]).await;
            for _ in 0..3 {
                s.time_out(&state).await;
            }
            let entry = s.entry(&state);
            assert!(Arc::ptr_eq(&entry.home_server, &s.servers[1]));
            drop(entry);
            assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (2, 1, 1, 0)));
            s.time_out(&state).await;
            assert_eq!(s.answers().await, [Code::AccessReject]);
            assert_eq!(s.requests().await[0], 2);
            s.assert_settled();
        }

        /// The largest `max_retries`: one move, and the count does not wrap.
        #[tokio::test]
        async fn the_largest_retry_limit_moves_once_and_ends_in_the_reject() {
            let mut s = Setup::new(3).await;
            s.config.max_retries = u8::MAX;
            let state = s.login(&[]).await;
            // Read as they come: a socket buffer need not hold all of them.
            let mut requests = [0; 3];
            for _ in 0..u8::MAX {
                s.time_out(&state).await;
                for (total, new) in requests.iter_mut().zip(s.requests().await) {
                    *total += new;
                }
            }
            assert_eq!(requests, [2, 254, 0]);
            assert_eq!(s.entry(&state).retry_count, u8::MAX);
            assert!(s.answers().await.is_empty());
            s.time_out(&state).await;
            assert_eq!(s.answers().await, [Code::AccessReject]);
            assert_eq!(s.requests().await, [0, 0, 0]);
            s.assert_settled();
        }

        /// The first server's address is in two pools. Only the pool that the
        /// login was routed to is searched.
        #[tokio::test]
        async fn a_login_stays_in_its_pool_when_another_one_has_the_same_address() {
            let first = "127.0.0.1:9".to_string();
            let pool = |second: &str| {
                let servers = [first.as_str(), second];
                let config = HomeServerPoolConfig {
                    name: "pool".to_string(),
                    strategy: LoadBalanceStrategy::Failover,
                    servers: servers
                        .map(|a| HomeServerConfig::udp(a, random_text()))
                        .to_vec(),
                };
                Arc::new(HomeServerPool::new(config).unwrap())
            };
            let pools = [pool("127.0.0.1:10"), pool("127.0.0.1:11")];
            let cache = Arc::new(ProxyCache::new(1));
            let handler = ProxyHandler::new(cache, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap()
                .with_pools(pools.to_vec());
            for (index, pool) in pools.iter().enumerate() {
                let target = handler.failover_target(&pool.servers[0]).unwrap();
                assert!(Arc::ptr_eq(&target, &pool.servers[1]), "pool {index}");
                pool.servers[1].mark_down();
                assert!(handler.failover_target(&pool.servers[0]).is_none());
                pool.servers[1].set_state(HomeServerState::Up);
            }
        }

        /// The reject cannot be sent and goes back to the cache. A server that
        /// is usable by then does not get the login: the retries are used up.
        #[tokio::test]
        async fn a_login_that_waits_for_its_reject_does_not_move() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            s.servers[1].set_state(HomeServerState::Down);
            let state = s.login(&[]).await;
            let snapshot = s.entry(&state);
            // An IPv6 NAS behind an IPv4 socket: `send_to` fails at once.
            assert!(s.cache.update_if_unchanged(&snapshot, |entry| {
                entry.original_source = "[::1]:9".parse().unwrap();
            }));
            drop(snapshot);
            s.time_out(&state).await;
            s.servers[1].set_state(HomeServerState::Up);
            for failures in 1..=MAX_REJECT_SENDS {
                let entry = s.entry(&state);
                let sent = RetryManager::handle_timeout(&s.cache, &s.handler, &s.config, entry);
                // The last failure gives up, which is not an error.
                assert_eq!(sent.await.is_err(), failures < MAX_REJECT_SENDS);
                if let Some(entry) = s.cache.get(&state) {
                    assert_eq!(entry.reject_failures, failures);
                    assert!(entry.moved_from.is_none());
                }
            }
            assert_eq!(s.requests().await, [2, 0]);
            assert_eq!(s.counters(1), (0, 0, 0, 0));
            s.assert_settled();
        }

        /// A reply that was verified before the move and claims after it: the
        /// new server's request is neither taken nor settled.
        #[tokio::test]
        async fn a_claim_from_before_the_move_does_not_take_the_new_attempt() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            let state = s.login(&[]).await;
            let verified = s.entry(&state);
            s.time_out(&state).await;
            assert!(s.cache.claim_same_attempt(&verified).is_none());
            assert_eq!((s.counters(0), s.counters(1)), ((1, 0, 1, 0), (1, 1, 0, 0)));
            let second = s.entry(&state);
            s.reply(1, &second).await.unwrap();
            drop((verified, second));
            assert_eq!(s.answers().await, [Code::AccessAccept]);
            s.assert_settled();
        }

        /// The move and the first server's reply on several threads, then the
        /// reject and the second server's. Whoever wins, there is one answer
        /// and the counters of both servers balance.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn concurrent_replies_and_moves_leave_one_answer() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            let s = Arc::new(s);
            let mut accepted = [0; 2];
            for round in 0..300 {
                let state = s.login(&[]).await;
                let mut answered = 0;
                for (server, accepted) in accepted.iter_mut().enumerate() {
                    let Some(snapshot) = s.cache.get(&state) else {
                        break;
                    };
                    let start = Arc::new(tokio::sync::Barrier::new(2));
                    let timeout = tokio::spawn({
                        let (s, start, snapshot) = (s.clone(), start.clone(), snapshot.clone());
                        async move {
                            start.wait().await;
                            s.handle(&snapshot).await;
                        }
                    });
                    let reply = tokio::spawn({
                        let s = s.clone();
                        async move {
                            start.wait().await;
                            s.reply(server, &snapshot).await
                        }
                    });
                    timeout.await.unwrap();
                    let ok = reply.await.unwrap().is_ok();
                    answered += usize::from(ok);
                    *accepted += u64::from(ok);
                    // A reply counts at the server that sent it: the first
                    // server's never takes the attempt at the second.
                    assert_eq!(s.counters(server).3, *accepted, "round {round}");
                }
                let codes = s.answers().await;
                assert_eq!(codes.len(), 1, "round {round}");
                assert_eq!(codes == [Code::AccessAccept], answered == 1);
                s.requests().await;
                s.assert_settled();
            }
        }

        /// The move while the first server's reply is being verified. That
        /// reply is late: it must not take the attempt at the second server,
        /// which the counters would show as that server's response. A large
        /// reply and a start that differs from round to round make the two
        /// meet.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_move_during_the_verification_makes_the_reply_late() {
            let mut s = Setup::new(2).await;
            s.config.max_retries = 1;
            let s = Arc::new(s);
            let (mut accepted, mut late) = (0, 0);
            for round in 0..400u32 {
                let state = s.login(&[]).await;
                let snapshot = s.entry(&state);
                let reply = s.signed_reply(0, &snapshot, 15);
                let start = Arc::new(std::sync::Barrier::new(2));
                let answer = tokio::spawn({
                    let (s, start) = (s.clone(), start.clone());
                    async move {
                        let address = s.servers[0].address;
                        start.wait();
                        s.handler.handle_response(reply, address).await.is_ok()
                    }
                });
                let move_it = tokio::spawn({
                    let s = s.clone();
                    async move {
                        start.wait();
                        let begin = Instant::now();
                        while begin.elapsed() < Duration::from_micros(u64::from(round % 40) * 10) {
                            std::hint::spin_loop();
                        }
                        s.handle(&snapshot).await;
                    }
                });
                move_it.await.unwrap();
                if answer.await.unwrap() {
                    accepted += 1;
                } else {
                    late += 1;
                    let second = s.entry(&state);
                    s.reply(1, &second).await.unwrap();
                }
                assert_eq!(s.answers().await, [Code::AccessAccept], "round {round}");
                assert_eq!(s.counters(0).3, accepted, "round {round}");
                assert_eq!(s.counters(1).3, late, "round {round}");
                s.requests().await;
                s.assert_settled();
            }
        }

        #[cfg(feature = "tls")]
        mod radsec {
            use super::*;
            use crate::log_escape::test_support::{LogCapture, lines_with};
            use crate::proxy::home_server::HomeServerTlsConfig;
            use crate::proxy::radsec_client::{
                LinkParams, LinkResponse, RadsecLinkHandle, spawn_link,
            };
            use std::sync::Mutex;

            /// Make this a RadSec server. No link is attached, so it is down.
            fn make_radsec(server: &mut HomeServerConfig) {
                *server = HomeServerConfig::radsec(
                    server.address.clone(),
                    HomeServerTlsConfig {
                        ca_path: "/nonexistent/ca.pem".to_string(),
                        cert_path: "/nonexistent/proxy.pem".to_string(),
                        key_path: "/nonexistent/proxy.key".to_string(),
                        server_name: "home.test".to_string(),
                        revocation: None,
                    },
                );
            }

            /// The first server's link is down: the first timeout is enough.
            /// The password is then hidden with the UDP server's secret.
            #[tokio::test]
            async fn a_login_leaves_a_server_whose_link_is_down_at_the_first_timeout() {
                let s = Setup::with(2, |servers| make_radsec(&mut servers[0])).await;
                let state = s.login(&[]).await;
                let log = LogCapture::start();
                s.time_out(&state).await;
                let text = log.text();
                let warnings = lines_with(&text, "WARN");
                assert_eq!(warnings.len(), 1, "from TLS to UDP");
                assert!(warnings[0].contains("from_transport=radsec"));
                assert!(warnings[0].contains(" transport=udp"));
                let at_second = receive(&s.homes[1]).await;
                let hidden = at_second.find_attribute(AttributeType::UserPassword as u8);
                let password = decrypt_user_password(
                    &hidden.unwrap().value,
                    s.servers[1].secret(),
                    &REQUEST_AUTH,
                );
                assert!(*password.unwrap() == s.password, "User-Password");
                assert_eq!(s.counters(0), (1, 0, 1, 0));
                // Never written, so the Identifier is not in flight.
                assert_eq!(s.servers[0].identifiers().available(), 255);
            }

            /// A State keeps the login there, and a server whose link is down
            /// is no target.
            #[tokio::test]
            async fn a_link_that_is_down_gets_no_login_and_loses_no_conversation() {
                let s = Setup::with(2, |servers| make_radsec(&mut servers[0])).await;
                let conversation = attribute(AttributeType::State, &[7; 16]);
                let state = s.login(&[conversation]).await;
                s.time_out(&state).await;
                assert!(Arc::ptr_eq(&s.entry(&state).home_server, &s.servers[0]));

                let s = Setup::with(2, |servers| make_radsec(&mut servers[1])).await;
                let state = s.login(&[]).await;
                s.time_out(&state).await;
                s.time_out(&state).await;
                assert!(Arc::ptr_eq(&s.entry(&state).home_server, &s.servers[0]));
                assert_eq!(s.counters(1), (0, 0, 0, 0));
            }

            /// RFC 6613 §2.6.5: written on the connection and not answered, the
            /// first Identifier stays out of use, until the late reply comes.
            /// That reply is dropped like one over UDP.
            #[tokio::test]
            async fn the_old_identifier_waits_for_the_late_reply() {
                let s = Setup::with(2, |servers| make_radsec(&mut servers[0])).await;
                let state = s.login(&[]).await;
                let first = s.entry(&state);
                first.identifier.mark_sent();
                s.time_out(&state).await;
                let identifier = first.identifier.identifier();
                let proxy_state = attribute(AttributeType::ProxyState, &first.proxy_state);
                drop(first);
                let identifiers = s.servers[0].identifiers();
                assert_eq!(identifiers.available(), 254, "may still be answered");

                identifiers.frame_received(identifier);
                assert_eq!(identifiers.available(), 255);
                let secret = s.servers[0].secret();
                let mut late = Packet::new(Code::AccessAccept, identifier, [0u8; 16]);
                late.add_attribute(proxy_state);
                add_message_authenticator(&mut late, &REQUEST_AUTH, secret).unwrap();
                late.authenticator = calculate_response_authenticator(&late, &REQUEST_AUTH, secret);
                let result = s
                    .handler
                    .handle_link_response(late, Arc::clone(&s.servers[0]), 1)
                    .await;
                assert!(matches!(result, Err(ProxyError::CorrelationFailed)));
                assert_eq!(s.cache.len(), 1);
                assert_eq!(s.counters(1), (1, 1, 0, 0));
            }

            /// A RadSec server of a [`Setup`] whose link is up.
            struct Live {
                link: RadsecLinkHandle,
                responses: tokio::sync::mpsc::Receiver<LinkResponse>,
                /// The Access-Requests it got.
                requests: Arc<Mutex<Vec<Packet>>>,
            }

            impl Live {
                /// The frame that the link delivers next, given to the handler
                /// as the server does it.
                async fn relay(&mut self, s: &Setup) -> ProxyResult<()> {
                    let next = tokio::time::timeout(Duration::from_secs(5), self.responses.recv());
                    let response = next.await.expect("a frame within 5 s").unwrap();
                    let LinkResponse {
                        home_server,
                        packet,
                        generation,
                    } = response;
                    s.handler
                        .handle_link_response(packet, home_server, generation)
                        .await
                }

                async fn wait_for_requests(&self, count: usize) {
                    for _ in 0..1000 {
                        if self.requests.lock().unwrap().len() >= count {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    assert_eq!(self.requests.lock().unwrap().len(), count);
                }

                fn assert_same_connection(&self) {
                    assert!(self.link.is_connected());
                    assert_eq!(self.link.connections(), 1);
                }
            }

            /// Two servers, `index` over RadSec with a live link. That one
            /// keeps silent until a Status-Server frame comes: then it accepts
            /// every request it got.
            async fn live(index: usize) -> (Setup, Live) {
                use crate::test_pki::{FakeAction, gen_chain, spawn_fake_tls_home};
                let chain = gen_chain();
                let paths = chain.write_to_tempdir();
                let requests = Arc::new(Mutex::new(Vec::<Packet>::new()));
                let got = Arc::clone(&requests);
                let address = spawn_fake_tls_home(&chain, move |_, frame| {
                    let mut got = got.lock().unwrap();
                    if frame.code == Code::AccessRequest {
                        got.push(frame.clone());
                        return FakeAction::Reply(vec![]);
                    }
                    FakeAction::Reply(got.iter().map(accept).collect())
                })
                .await;
                let s = Setup::with(2, |servers| {
                    servers[index] = HomeServerConfig::radsec(
                        address.to_string(),
                        HomeServerTlsConfig {
                            ca_path: paths.ca.clone(),
                            cert_path: paths.client_cert.clone(),
                            key_path: paths.client_key.clone(),
                            server_name: "localhost".to_string(),
                            revocation: None,
                        },
                    );
                })
                .await;
                let server = &s.servers[index];
                let (tx, responses) = tokio::sync::mpsc::channel(8);
                let link = spawn_link(Arc::clone(server), tx, LinkParams::default()).unwrap();
                server.attach_link(link.clone());
                for _ in 0..1000 {
                    if link.is_connected() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let live = Live {
                    link,
                    responses,
                    requests,
                };
                live.assert_same_connection();
                (s, live)
            }

            fn accept(request: &Packet) -> Vec<u8> {
                let secret = crate::radsec_frame::RADSEC_SECRET;
                let mut reply = Packet::new(Code::AccessAccept, request.identifier, [0u8; 16]);
                let ours = request.find_all_attributes(AttributeType::ProxyState as u8);
                reply.add_attribute((*ours.last().unwrap()).clone());
                add_message_authenticator(&mut reply, &request.authenticator, secret).unwrap();
                reply.authenticator =
                    calculate_response_authenticator(&reply, &request.authenticator, secret);
                reply.encode().unwrap()
            }

            /// Makes the live server answer.
            fn trigger() -> Vec<u8> {
                let secret = crate::radsec_frame::RADSEC_SECRET;
                let authenticator = rand::random();
                let mut probe = Packet::new(Code::StatusServer, 0, authenticator);
                add_message_authenticator(&mut probe, &authenticator, secret).unwrap();
                probe.encode().unwrap()
            }

            /// From a live link to UDP. The request is written on the
            /// connection once (RFC 6613 §2.6.1). The late reply is dropped,
            /// the connection stays, and the Identifier is free again.
            #[tokio::test]
            async fn a_login_leaves_a_live_link_and_its_late_reply_keeps_the_connection() {
                let (s, mut live) = live(0).await;
                let state = s.login(&[]).await;
                live.wait_for_requests(1).await;
                s.time_out(&state).await;
                assert!(Arc::ptr_eq(&s.entry(&state).home_server, &s.servers[0]));
                s.time_out(&state).await;
                assert_eq!(s.requests().await[1], 1);
                assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (1, 1, 0, 0)));
                assert_eq!(s.servers[0].identifiers().available(), 254);

                live.link.send(trigger()).unwrap();
                let late = live.relay(&s).await;
                assert!(matches!(late, Err(ProxyError::CorrelationFailed)));
                assert!(s.answers().await.is_empty());
                live.assert_same_connection();
                live.wait_for_requests(1).await;
                assert_eq!(s.servers[0].identifiers().available(), 255);
                assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (1, 1, 0, 0)));

                let second = s.entry(&state);
                s.reply(1, &second).await.unwrap();
                drop(second);
                live.link.send(trigger()).unwrap();
                assert!(live.relay(&s).await.is_err(), "after the answer");
                assert_eq!(s.answers().await, [Code::AccessAccept]);
                live.assert_same_connection();
                assert!(s.cache.is_empty());
                assert_eq!(s.counters(1), (1, 0, 0, 1));
                assert_eq!(s.servers[1].identifiers().available(), 256);
            }

            /// RFC 6613 §2.6.4: also after the move, a reply that fails an
            /// authenticator check closes the connection it was read on. One
            /// with another Identifier does not.
            #[tokio::test]
            async fn a_forged_late_reply_closes_the_connection_of_the_first_server() {
                let (s, live) = live(0).await;
                let state = s.login(&[]).await;
                live.wait_for_requests(1).await;
                let first = s.entry(&state);
                s.time_out(&state).await;
                s.time_out(&state).await;
                s.servers[0].health_stats().record_failure();

                let mut other = s.signed_reply(0, &first, 0);
                other.identifier ^= 1;
                let mut forged = s.signed_reply(0, &first, 0);
                forged.authenticator[0] ^= 1;
                for (reply, connections) in [(other, 1), (forged, 2)] {
                    let server = Arc::clone(&s.servers[0]);
                    let result = s.handler.handle_link_response(reply, server, 1).await;
                    assert!(result.is_err());
                    for _ in 0..if connections == 2 { 1000 } else { 20 } {
                        if live.link.connections() == 2 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    assert_eq!(live.link.connections(), connections);
                    // Reconnecting takes longer than the wait for the first one.
                    assert!(live.link.is_connected(), "{connections}");
                }
                assert_eq!(s.servers[0].health_stats().consecutive_failures(), 1);
                assert_eq!(s.cache.len(), 1, "the second server still has it");
            }

            /// From UDP to a live link, which answers.
            #[tokio::test]
            async fn a_login_moves_to_a_live_link_and_is_answered_there() {
                let (s, mut live) = live(1).await;
                let state = s.login(&[]).await;
                s.time_out(&state).await;
                s.time_out(&state).await;
                live.wait_for_requests(1).await;
                let entry = s.entry(&state);
                assert_eq!(entry.sent_on_connection, Some(1));
                let request = live.requests.lock().unwrap()[0].clone();
                assert_eq!(request.identifier, entry.identifier.identifier());
                assert_ne!(request.identifier, 0, "Status-Server's");
                drop(entry);
                let secret = crate::radsec_frame::RADSEC_SECRET;
                let hidden = request.find_attribute(AttributeType::UserPassword as u8);
                let password = decrypt_user_password(&hidden.unwrap().value, secret, &REQUEST_AUTH);
                assert!(*password.unwrap() == s.password, "User-Password");
                assert!(matches!(
                    check_message_authenticator(&request, &REQUEST_AUTH, secret),
                    Ok(MessageAuthenticatorCheck::Valid)
                ));

                live.link.send(trigger()).unwrap();
                live.relay(&s).await.unwrap();
                assert_eq!(s.answers().await, [Code::AccessAccept]);
                assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (1, 0, 0, 1)));
                assert_eq!(s.servers[1].identifiers().available(), 255, "settled");
                assert!(s.cache.is_empty());
                live.assert_same_connection();
            }

            /// Both servers are silent. The link gets the login once, however
            /// many timeouts follow, and the Identifier waits after the reject.
            #[tokio::test]
            async fn a_login_is_written_once_on_the_second_servers_link() {
                let (mut s, live) = live(1).await;
                s.config.max_retries = 4;
                let state = s.login(&[]).await;
                for _ in 0..4 {
                    s.time_out(&state).await;
                }
                assert!(s.answers().await.is_empty());
                s.time_out(&state).await;
                assert_eq!(s.answers().await, [Code::AccessReject]);
                live.wait_for_requests(1).await;
                assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (3, 0, 3, 0)));
                assert_eq!(s.servers[1].identifiers().available(), 254);
                live.assert_same_connection();
            }

            /// The second server's queue is full: nothing is written, so its
            /// Identifier is not in flight, and the login ends in the reject.
            #[tokio::test]
            async fn a_busy_link_after_the_move_ends_in_the_reject() {
                let (s, live) = live(1).await;
                let state = s.login(&[]).await;
                s.time_out(&state).await;
                // One thread and no await up to the send in `time_out`, so the
                // link task cannot take a frame out of the queue.
                while live.link.send(trigger()).is_ok() {}
                s.time_out(&state).await;
                let entry = s.entry(&state);
                assert!(entry.moved_from.is_some());
                assert!(Arc::ptr_eq(&entry.home_server, &s.servers[1]));
                drop(entry);
                s.time_out(&state).await;
                assert_eq!(s.answers().await, [Code::AccessReject]);
                live.wait_for_requests(0).await;
                assert_eq!((s.counters(0), s.counters(1)), ((2, 0, 2, 0), (1, 0, 1, 0)));
                assert_eq!(s.servers[1].identifiers().available(), 255);
                live.assert_same_connection();
            }
        }
    }
}
