//! Retry and timeout handling
//!
//! This module implements retry logic and timeout detection for proxy requests.
//!
//! ## Retry Strategy
//! - Detects timed-out requests by scanning ProxyCache
//! - Retries with same server or fails over to different server
//! - Sends Access-Reject to NAS after max retries exhausted
//!
//! ## Timeout Monitoring
//! - Background task periodically scans for timed-out requests
//! - Configurable scan interval (default: every second)
//! - The only expiry of pending requests: every scan resends or rejects each
//!   request that has timed out, however late the scan runs

use crate::eap_reply::{has_eap_message, reject_eap_message, remove_reply_message};
use crate::proxy::cache::{ProxyCache, ProxyCacheEntry};
use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::handler::ProxyHandler;
use crate::proxy::home_server::{HomeServer, HomeServerTransport};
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
    /// Failover to different server on timeout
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
            let nas = entry.original_source;
            match catch_panic(Self::handle_timeout(cache, handler, config, entry)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => warn!(error = %e, "Failed to handle timeout"),
                None => error!(nas = %nas, "Handling a timed-out request panicked"),
            }
        }
    }

    /// Handle a timed-out request: resend it over the home server's transport
    /// (UDP socket or RadSec link), or reject it to the NAS once `max_retries`
    /// is exhausted.
    ///
    /// `entry` is a copy, and the home server's reply may consume the request
    /// at any time. So the cache entry is claimed (reject) or updated (resend)
    /// atomically first, and if it is gone or changed nothing is sent or
    /// counted: the NAS gets one answer.
    ///
    /// The cache entry (bumped `retry_count`, fresh `sent_at`) is updated
    /// **before** the resend, so a failed send — a RadSec link that is down, a
    /// socket error — still counts as an attempt and the request still reaches
    /// the reject after `max_retries`. A reply that arrives between the update
    /// and the resend is relayed, and the home server gets one copy too many.
    ///
    /// Every call for a pending request raises `retry_count` or
    /// `reject_failures`, or ends the request, so none waits forever.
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
            let (reject, sent) = match Self::build_reject(&entry) {
                Ok(reject) => {
                    let sent = handler
                        .nas_socket()
                        .send_to(&reject, entry.original_source)
                        .await;
                    (Some(reject), sent.map_err(ProxyError::from))
                }
                Err(e) => (None, Err(e)),
            };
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

        // Determine if we should failover to a different server
        let home_server = if config.failover_on_timeout {
            // Try to select a different server from the pool
            // For now, use the same server (pool selection would need pool reference)
            // This is a limitation - full failover requires Router integration
            entry.home_server.clone()
        } else {
            entry.home_server.clone()
        };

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
            entry.home_server.stats().record_timeout();
            entry.home_server = Arc::clone(&home_server);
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
}
