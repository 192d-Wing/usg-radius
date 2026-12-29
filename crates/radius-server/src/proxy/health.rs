//! Health checking for home servers
//!
//! This module implements health checks using Status-Server requests (RFC 5997).
//! Health checks run in the background and automatically mark servers as up/down
//! based on their responsiveness.
//!
//! Each probe is a conformant RFC 5997 client: random Request Authenticator
//! (§3), a Message-Authenticator under the home server's secret (§4.1), and the
//! reply's Response Authenticator (§4.1) and — when present — its
//! Message-Authenticator (RFC 2869 §5.14 / RFC 3579 §3.2) verified before the
//! probe counts. Access-Accept or Accounting-Response, or an authenticated
//! Access-Reject, marks the server alive. §2 permits the Access-Reject as the
//! reply, but §4.1 tells the client to discard every code except the first two;
//! this client follows §2. Access-Challenge is NOT RECOMMENDED there and is not
//! accepted.
//! A datagram that fails any check is discarded and the probe keeps waiting
//! until its deadline, so a stray datagram cannot fail a healthy server.
//!
//! A `transport = "radsec"` home server is probed over its RadSec link with
//! the same packet and the same reply checks; the TLS peer authentication
//! stands in for the source-address check. There the probe is also the
//! **application-layer watchdog** RFC 6613 §2.4/§2.6 require for RADIUS over
//! TCP (RFC 3539 §3.4 algorithm, Status-Server as the watchdog message, RFC
//! 5997 §4.3): the probe has Identifier 0, reserved for it on the connection
//! (RFC 6613 §2.6.5), a reply that fails the Response Authenticator or
//! Message-Authenticator check closes the connection (RFC 6613 §2.6.4), and so
//! does a connection that stays silent, after which the link reconnects with
//! backoff. Config validation therefore refuses a RadSec home server with
//! `health_check.enabled = false`.
//!
//! How the watchdog follows RFC 3539 §3.4.1, where Tw is one round of probes:
//!
//! - \[1\] An `interval` below 6 s is refused, and each round gets a random -2 to
//!   +2 s.
//! - \[2\] A verified frame on the connection, a proxied reply or a probe reply
//!   however late, starts the count again. The next probe is not put off, and a
//!   probe is also sent while an earlier one is unanswered: Up/Down needs them.
//! - \[4\] The connection is closed when the timer has expired twice since the
//!   first unanswered probe. `timeout` decides when a probe counts as failed for
//!   Up/Down, and so for failover (\[3\]).
//!
//! A round does not end before each of its probes is answered or has failed. So
//! if any server is silent, over UDP too, and `timeout` is longer than the
//! round, the round and with it Tw last for `timeout`. That is why `timeout` has
//! an upper limit ([`MAX_TIMEOUT_SECS`]).
//!
//! Probes answered in time are not the only evidence. A verified reply to a
//! proxied request shows that the server works (RFC 5997 §4.5: it MUST then be
//! marked "responsive"), and a server without Status-Server support discards
//! every probe silently (§4.2). So, see [`HealthChecker::update_server_state`]:
//!
//! - a reply ends a row of failed probes and brings a Down server back;
//! - over RadSec so does a verified probe reply that comes after `timeout`:
//!   RFC 6613 §2.4 forbids to give the server up while its connection works. The
//!   probe still counts as failed when it times out, so a silent server goes Down
//!   as fast as before. With `failures_before_down` 1 that one failure is enough,
//!   so a server that always answers late is Down and Up in turn;
//! - a UDP server that answers requests, but has never answered a probe, is
//!   not marked Down;
//! - a Down UDP server that has never answered a probe is Up again for a trial
//!   after `failures_before_down` more failed probes. No request goes to a
//!   Down server, so without the trial it could not show that it works.
//!
//! Probes are on by default, where RFC 5997 §4.1 says they SHOULD be off:
//! without them a dead server is not detected. `status_server = false` turns
//! them off for one UDP server, which is then always Up.

use crate::proxy::error::ProxyResult;
use crate::proxy::home_server::{HomeServer, HomeServerState, HomeServerTransport};
#[cfg(feature = "tls")]
use crate::proxy::identifiers::STATUS_SERVER_IDENTIFIER;
#[cfg(feature = "tls")]
use crate::proxy::radsec_client::{ProbeReceiver, RadsecLinkHandle};
use crate::server::{MessageAuthenticatorCheck, check_message_authenticator};
use radius_proto::attributes::{Attribute, AttributeType};
use radius_proto::auth::{generate_request_authenticator, verify_response_authenticator};
use radius_proto::{Code, Packet, calculate_message_authenticator};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time;
use tracing::{debug, info, warn};

/// RFC 3539 §3.4.1 [1]: the watchdog interval MUST NOT be below 6 seconds, the
/// jitter not included. The lowest `interval` for a RadSec home server.
pub(crate) const MIN_WATCHDOG_INTERVAL_SECS: u64 = 6;

/// RFC 3539 §3.4.1 [1]: each interval gets a random value from -2 to +2 seconds.
const WATCHDOG_JITTER: Duration = Duration::from_secs(2);

/// RFC 3539 §3.4.1 [4]: the watchdog timer expires this often without a response
/// before the connection is closed.
#[cfg(feature = "tls")]
const WATCHDOG_EXPIRIES_BEFORE_CLOSE: u64 = 2;

/// The highest `timeout`. A silent server holds up the round, and with it the
/// probes and states of all servers and every RadSec watchdog, for that long.
pub(crate) const MAX_TIMEOUT_SECS: u64 = 60;

/// Health check configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    /// Enable health checking. Required (`true`) when any home server uses
    /// `transport = "radsec"`: the Status-Server probe is the RFC 6613 §2.6
    /// watchdog of the connection.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Health check interval in seconds. With a RadSec home server it is the
    /// watchdog interval of RFC 3539 §3.4.1: at least 6, and each one is up to
    /// 2 s shorter or longer. For such a server keep it more than 2 s below
    /// the home server's TLS idle timeout (FreeRADIUS `idle_timeout`,
    /// 30 s in its template): the probe is what keeps the connection warm, and
    /// an idle close costs the next request `proxy_timeout` and up to one
    /// `retry_interval` of latency.
    #[serde(default = "default_interval")]
    pub interval: u64,
    /// Seconds until an unanswered probe counts as failed, 1 to 60. It may be
    /// longer than `interval`; a silent server then makes the rounds that long.
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    /// Number of consecutive failures before marking server down, at least 1
    #[serde(default = "default_failures_before_down")]
    pub failures_before_down: u8,
    /// Number of consecutive successes before marking server up (when down), at
    /// least 1
    #[serde(default = "default_successes_before_up")]
    pub successes_before_up: u8,
}

fn default_enabled() -> bool {
    true
}

fn default_interval() -> u64 {
    30 // Check every 30 seconds
}

fn default_timeout() -> u64 {
    10 // 10 second timeout
}

fn default_failures_before_down() -> u8 {
    3 // 3 consecutive failures
}

fn default_successes_before_up() -> u8 {
    2 // 2 consecutive successes to recover
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        HealthCheckConfig {
            enabled: default_enabled(),
            interval: default_interval(),
            timeout: default_timeout(),
            failures_before_down: default_failures_before_down(),
            successes_before_up: default_successes_before_up(),
        }
    }
}

/// Health check statistics for a single server
#[derive(Debug)]
pub struct HealthCheckStats {
    /// Total health checks performed
    total_checks: AtomicU64,
    /// Total successful health checks
    total_successes: AtomicU64,
    /// Total failed health checks
    total_failures: AtomicU64,
    /// Consecutive failures
    consecutive_failures: AtomicU64,
    /// Consecutive successes
    consecutive_successes: AtomicU64,
    /// What Up/Down is decided on.
    evidence: std::sync::Mutex<Evidence>,
    /// Whether the warning about missing Status-Server support was logged.
    no_status_server_logged: AtomicBool,
    /// The watchdog of the RadSec link's current connection.
    #[cfg(feature = "tls")]
    watchdog: std::sync::Mutex<Watchdog>,
}

/// What Up/Down is decided on. One lock holds all of it: replies arrive in other
/// tasks than the one that decides, and a reply must either prevent the change to
/// Down or be remembered after it (RFC 5997 §4.5).
#[derive(Debug, Default)]
struct Evidence {
    /// Failed probes in a row since the state last changed or the server last
    /// showed a sign of life. `consecutive_failures` of the statistics goes on
    /// across a change of state.
    failures: u64,
    /// Whether a verified probe reply has ever arrived.
    probe_answered: bool,
    /// Whether a verified reply to a proxied request has ever arrived.
    reply_seen: bool,
    /// Whether a verified reply to a proxied request, or one to a probe that had
    /// timed out, has arrived since the server was last marked Down.
    reply_since_down: bool,
}

/// What a round of probes means for a server that is Up.
enum UpVerdict {
    Stays,
    /// It stays although the probes failed: it answers requests.
    StaysWithoutStatusServer,
    Down {
        ever_answered_status_server: bool,
    },
}

/// What a round of probes means for a server that is Down.
enum DownVerdict {
    Stays,
    UpAfterReply,
    UpForTrial,
}

impl Evidence {
    fn sign_of_life(&mut self) {
        self.failures = 0;
        self.reply_since_down = true;
    }

    /// Decide for a server that is Up, and start the count for Down if so.
    fn judge_up(&mut self, udp: bool, failures_before_down: u64) -> UpVerdict {
        if self.failures < failures_before_down {
            return UpVerdict::Stays;
        }
        // RFC 5997 §4.2: a server without Status-Server support is silent. Not
        // over RadSec, where the probe is the connection's watchdog.
        if udp && !self.probe_answered && self.reply_seen {
            return UpVerdict::StaysWithoutStatusServer;
        }
        self.failures = 0;
        self.reply_since_down = false;
        UpVerdict::Down {
            ever_answered_status_server: self.probe_answered,
        }
    }

    /// Decide for a server that is Down and has not answered enough probes, and
    /// start the count for Up if it comes back.
    fn judge_down(&mut self, udp: bool, failures_before_down: u64) -> DownVerdict {
        let verdict = if self.reply_since_down {
            // RFC 5997 §4.5: a server that has responded recently MUST be
            // marked "responsive".
            DownVerdict::UpAfterReply
        } else if udp && !self.probe_answered && self.failures >= failures_before_down {
            DownVerdict::UpForTrial
        } else {
            return DownVerdict::Stays;
        };
        self.failures = 0;
        verdict
    }
}

/// The RFC 3539 §3.4.1 watchdog of one RadSec connection. A connection is closed
/// only once *its own* timer has expired twice, so nothing carries over to the
/// next one.
#[cfg(feature = "tls")]
#[derive(Debug, Default)]
struct Watchdog {
    /// The connection (`RadsecLinkHandle::connections()`).
    generation: u64,
    /// How often the timer has expired since the first probe that no verified
    /// frame has followed. `None`: no such probe.
    expiries: Option<u64>,
}

impl HealthCheckStats {
    pub fn new() -> Self {
        HealthCheckStats {
            total_checks: AtomicU64::new(0),
            total_successes: AtomicU64::new(0),
            total_failures: AtomicU64::new(0),
            consecutive_failures: AtomicU64::new(0),
            consecutive_successes: AtomicU64::new(0),
            evidence: std::sync::Mutex::default(),
            no_status_server_logged: AtomicBool::new(false),
            #[cfg(feature = "tls")]
            watchdog: std::sync::Mutex::default(),
        }
    }

    fn evidence(&self) -> std::sync::MutexGuard<'_, Evidence> {
        self.evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a successful health check
    fn record_success(&self) {
        let mut evidence = self.evidence();
        evidence.failures = 0;
        evidence.probe_answered = true;
        self.total_checks.fetch_add(1, Ordering::Relaxed);
        self.total_successes.fetch_add(1, Ordering::Relaxed);
        self.consecutive_successes.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    /// Record a reply to a proxied request (RFC 5997 §4.5). Only for a reply
    /// that has passed every authenticator check: anything less would let a
    /// forged datagram keep a dead server Up. It is not a health check, so the
    /// totals and `consecutive_successes` stay as they are.
    pub(super) fn record_reply(&self) {
        let mut evidence = self.evidence();
        evidence.sign_of_life();
        evidence.reply_seen = true;
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    /// Record a verified reply over RadSec to a probe that had timed out. The
    /// connection works, so the server must not be given up (RFC 6613 §2.4,
    /// RFC 5997 §4.1). The check itself is counted as failed already and stays
    /// so. As [`Self::record_reply`], only after every authenticator check.
    #[cfg(feature = "tls")]
    fn record_late_probe_reply(&self) {
        let mut evidence = self.evidence();
        evidence.sign_of_life();
        evidence.probe_answered = true;
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    #[cfg(feature = "tls")]
    fn watchdog(&self) -> std::sync::MutexGuard<'_, Watchdog> {
        self.watchdog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A Status-Server probe went out on link connection `generation`.
    #[cfg(feature = "tls")]
    fn watchdog_sent(&self, generation: u64) {
        let mut watchdog = self.watchdog();
        if watchdog.generation != generation {
            *watchdog = Watchdog {
                generation,
                expiries: None,
            };
        }
        watchdog.expiries.get_or_insert(0);
    }

    /// The watchdog timer of link connection `generation` expired. Returns how
    /// often it has since the first probe that no verified frame has followed.
    #[cfg(feature = "tls")]
    fn watchdog_expired(&self, generation: u64) -> u64 {
        let mut watchdog = self.watchdog();
        if watchdog.generation != generation {
            return 0;
        }
        watchdog.expiries.as_mut().map_or(0, |expiries| {
            *expiries = expiries.saturating_add(1);
            *expiries
        })
    }

    /// A verified frame arrived on link connection `generation`, so it works
    /// (RFC 3539 §3.4.1 [2]). Only for a frame that has passed every
    /// authenticator check, as [`Self::record_reply`].
    #[cfg(feature = "tls")]
    pub(super) fn record_link_frame(&self, generation: u64) {
        let mut watchdog = self.watchdog();
        if watchdog.generation == generation {
            watchdog.expiries = None;
        }
    }

    /// Record a failed health check
    pub(super) fn record_failure(&self) {
        let mut evidence = self.evidence();
        evidence.failures = evidence.failures.saturating_add(1);
        self.total_checks.fetch_add(1, Ordering::Relaxed);
        self.total_failures.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        self.consecutive_successes.store(0, Ordering::Relaxed);
    }

    /// Get total checks performed
    pub fn total_checks(&self) -> u64 {
        self.total_checks.load(Ordering::Relaxed)
    }

    /// Get total successful checks
    pub fn total_successes(&self) -> u64 {
        self.total_successes.load(Ordering::Relaxed)
    }

    /// Get total failed checks
    pub fn total_failures(&self) -> u64 {
        self.total_failures.load(Ordering::Relaxed)
    }

    /// Get consecutive failures
    pub fn consecutive_failures(&self) -> u64 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    /// Get consecutive successes
    pub fn consecutive_successes(&self) -> u64 {
        self.consecutive_successes.load(Ordering::Relaxed)
    }
}

impl Default for HealthCheckStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Health checker for home servers
pub struct HealthChecker {
    /// Health check configuration
    config: HealthCheckConfig,
    /// `ip:0` template each probe binds its own ephemeral socket from. One
    /// socket per probe keeps concurrent probes from reading each other's
    /// replies (and failing both).
    probe_bind_addr: SocketAddr,
    /// Running flag for background task
    running: Arc<AtomicBool>,
}

impl HealthChecker {
    /// Create a new health checker. `bind_addr` is the local address (normally
    /// `0.0.0.0:0` or `[::]:0`) probes bind their per-probe sockets to.
    pub fn new(config: HealthCheckConfig, bind_addr: SocketAddr) -> Self {
        HealthChecker {
            config,
            probe_bind_addr: bind_addr,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Start background health checking task
    ///
    /// This task periodically sends Status-Server requests to all servers
    /// and updates their health state based on responses.
    pub fn start(&self, servers: Vec<Arc<HomeServer>>) -> tokio::task::JoinHandle<()> {
        let config = self.config.clone();
        let probe_bind_addr = self.probe_bind_addr;
        let running = Arc::clone(&self.running);

        running.store(true, Ordering::Relaxed);

        tokio::spawn(async move {
            info!(
                interval_secs = config.interval,
                timeout_secs = config.timeout,
                failures_before_down = config.failures_before_down,
                successes_before_up = config.successes_before_up,
                server_count = servers.len(),
                "Health checker started"
            );
            let servers = Self::servers_to_probe(servers);

            let radsec = servers
                .iter()
                .any(|server| server.transport() == HomeServerTransport::Radsec);

            let mut next_round = time::Instant::now();
            while running.load(Ordering::Relaxed) {
                time::sleep_until(next_round).await;
                next_round = after(Self::round_period(config.interval, radsec));
                let unanswered = Self::probe_round(&servers, &config, probe_bind_addr).await;
                Self::await_late_replies(unanswered, next_round).await;
            }

            info!("Health checker stopped");
        })
    }

    /// The time from one round of probes to the next. With a RadSec home server
    /// it is that connection's watchdog interval, which gets a random part so
    /// that proxies do not probe in step (RFC 3539 §3.4.1 [1]).
    fn round_period(interval_secs: u64, radsec: bool) -> Duration {
        let interval = Duration::from_secs(interval_secs.max(1));
        if !radsec {
            return interval;
        }
        let jitter = rand::rng().random_range(Duration::ZERO..=WATCHDOG_JITTER * 2);
        interval
            .saturating_sub(WATCHDOG_JITTER)
            .saturating_add(jitter)
            .max(Duration::from_secs(1))
    }

    /// Probe all servers at the same time, wait until each probe is answered or
    /// has failed (at most the health check timeout), and update the states.
    /// Returns the probes over a link that are still without an answer.
    async fn probe_round(
        servers: &[Arc<HomeServer>],
        config: &HealthCheckConfig,
        probe_bind_addr: SocketAddr,
    ) -> Vec<LinkProbe> {
        debug!(server_count = servers.len(), "Running health checks");

        let timeout = Duration::from_secs(config.timeout);
        let checks: Vec<_> = servers
            .iter()
            .map(|server| {
                tokio::spawn(Self::check_server_health(
                    Arc::clone(server),
                    probe_bind_addr,
                    timeout,
                ))
            })
            .collect();

        let mut unanswered = Vec::new();
        for (server, check) in servers.iter().zip(checks) {
            unanswered.extend(Self::finished_check(server, check.await));
        }

        // Update server states based on consecutive failures/successes
        for server in servers {
            Self::update_server_state(
                server,
                config.failures_before_down,
                config.successes_before_up,
            );
        }
        unanswered
    }

    /// The result of the check of `server`. One that did not finish has not shown
    /// that the server works, so it counts as failed.
    fn finished_check(
        server: &HomeServer,
        ended: Result<Option<LinkProbe>, tokio::task::JoinError>,
    ) -> Option<LinkProbe> {
        ended.unwrap_or_else(|e| {
            warn!(
                server = %server.name,
                panicked = e.is_panic(),
                "A health check did not finish; it counts as failed"
            );
            server.health_stats().record_failure();
            None
        })
    }

    /// Keep listening for the replies to the probes that timed out, until the
    /// next ones are due at `until`. Such a reply shows that the connection and
    /// the server work, see [`HealthCheckStats::record_late_probe_reply`]. All receivers are gone on return:
    /// the next probe registers for the same Identifier.
    async fn await_late_replies(unanswered: Vec<LinkProbe>, until: time::Instant) {
        let mut waiting = JoinSet::new();
        for probe in unanswered {
            waiting.spawn(probe.await_late_reply(until));
        }
        while let Some(ended) = waiting.join_next().await {
            if let Err(e) = ended {
                warn!(
                    panicked = e.is_panic(),
                    "The wait for a late Status-Server reply did not finish"
                );
            }
        }
    }

    /// The servers that get probes: all but those with `status_server = false`.
    fn servers_to_probe(mut servers: Vec<Arc<HomeServer>>) -> Vec<Arc<HomeServer>> {
        servers.retain(|server| {
            if !server.status_server() {
                info!(
                    server = %server.name,
                    "status_server is false: no health checks, the server always counts as Up"
                );
            }
            server.status_server()
        });
        servers
    }

    /// Stop the background health checking task
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }

    /// Check health of a single server using Status-Server request (RFC 5997).
    ///
    /// Over UDP the probe binds its own ephemeral socket at `probe_bind_addr`,
    /// sends a Status-Server with a random Request Authenticator and
    /// Identifier and a Message-Authenticator under the server's secret, and
    /// counts the probe as a success only when a datagram from the server's
    /// address carries the same Identifier, Code 2, 3 or 5, a Response
    /// Authenticator that verifies under that secret and, if present, a
    /// Message-Authenticator that does too. Anything else — including a reply
    /// from the right address that fails verification — is discarded and the
    /// probe keeps waiting; only the deadline (or a socket error) fails it. A
    /// stray or forged datagram can therefore neither make a server look up
    /// nor make a healthy one look down.
    ///
    /// Over RadSec the same packet goes down the server's link and the same
    /// checks apply to what comes back on it (see [`Self::probe_over_link`]).
    /// Returns the probe if it timed out there, for [`Self::await_late_replies`].
    async fn check_server_health(
        server: Arc<HomeServer>,
        probe_bind_addr: SocketAddr,
        timeout: Duration,
    ) -> Option<LinkProbe> {
        match server.transport() {
            HomeServerTransport::Udp => {
                Self::probe_over_udp(server, probe_bind_addr, timeout).await;
                None
            }
            HomeServerTransport::Radsec => {
                #[cfg(feature = "tls")]
                match server.link() {
                    Some(link) => Self::probe_over_link(Arc::clone(&server), link, timeout).await,
                    None => {
                        warn!(
                            server = %server.name,
                            "Status-Server probe: RadSec home server has no link attached"
                        );
                        server.health_stats().record_failure();
                        None
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    // Unreachable after config validation.
                    warn!(
                        server = %server.name,
                        "Status-Server probe: RadSec home server in a binary without `tls`"
                    );
                    server.health_stats().record_failure();
                    None
                }
            }
        }
    }

    /// The UDP probe described on [`Self::check_server_health`].
    async fn probe_over_udp(
        server: Arc<HomeServer>,
        probe_bind_addr: SocketAddr,
        timeout: Duration,
    ) {
        let stats = server.health_stats();

        let socket = match UdpSocket::bind(probe_bind_addr).await {
            Ok(socket) => socket,
            Err(e) => {
                warn!(
                    server = %server.name,
                    error = %e,
                    "Failed to bind a socket for the Status-Server probe"
                );
                stats.record_failure();
                return;
            }
        };

        let (request_data, identifier, request_auth) = match build_probe(server.secret()) {
            Ok(probe) => probe,
            Err(e) => {
                warn!(
                    server = %server.name,
                    error = %e,
                    "Failed to build Status-Server request"
                );
                stats.record_failure();
                return;
            }
        };

        // Send Status-Server request with timeout
        if let Err(e) = socket.send_to(&request_data, server.address).await {
            warn!(
                server = %server.name,
                error = %e,
                "Failed to send Status-Server request"
            );
            stats.record_failure();
            return;
        }

        // Wait for a verified reply until the deadline. RFC 5997 §4.1 /
        // RFC 2865 §3: a datagram that fails any check is silently discarded
        // and the client keeps waiting, so one stray or forged datagram cannot
        // fail an otherwise healthy probe; only the deadline does. A socket
        // error still ends the probe (bounded work, no busy loop).
        let mut buf = vec![0u8; 4096];
        let wait = time::timeout(timeout, async {
            loop {
                let (len, addr) = socket.recv_from(&mut buf).await?;
                if let Some(code) =
                    Self::verify_probe_reply(&server, &buf[..len], addr, identifier, &request_auth)
                {
                    return Ok::<Code, std::io::Error>(code);
                }
            }
        })
        .await;

        match wait {
            Ok(Ok(code)) => {
                debug!(
                    server = %server.name,
                    code = ?code,
                    "Status-Server check successful"
                );
                stats.record_success();
            }
            Ok(Err(e)) => {
                warn!(
                    server = %server.name,
                    error = %e,
                    "Error receiving Status-Server response"
                );
                stats.record_failure();
            }
            Err(_) => {
                warn!(
                    server = %server.name,
                    timeout_secs = timeout.as_secs(),
                    "Status-Server request timed out"
                );
                stats.record_failure();
            }
        }
    }

    /// The probe over a RadSec link — the RFC 6613 §2.6 watchdog message
    /// (RFC 3539 §3.4, RFC 5997 §4.3). Its Identifier is always 0, which no
    /// forwarded request on the link ever has (RFC 6613 §2.6.5 SHOULD).
    /// RFC 5997 §4.1 lets the client reuse it once a probe is answered or has
    /// timed out. A link that is down fails the probe at once (nothing to wait
    /// for); a link lost while waiting fails it as soon as the link task says
    /// so. A reply with the wrong Identifier or an unexpected code is discarded
    /// and the probe keeps waiting, as over UDP; a reply that fails the
    /// Response Authenticator or Message-Authenticator check fails the probe
    /// **and closes the connection** (RFC 6613 §2.6.4). There is no
    /// source-address check: the TLS peer is the authenticated home server.
    ///
    /// Called once per round, which is one period of the watchdog timer. When
    /// that has expired twice without a verified frame, the connection is closed
    /// and no probe is sent. Returns the probe if it timed out.
    #[cfg(feature = "tls")]
    async fn probe_over_link(
        server: Arc<HomeServer>,
        link: &RadsecLinkHandle,
        timeout: Duration,
    ) -> Option<LinkProbe> {
        let stats = server.health_stats();
        if close_silent_connection(&server, link) {
            stats.record_failure();
            return None;
        }
        let Some(mut probe) = LinkProbe::send(&server, link) else {
            stats.record_failure();
            return None;
        };
        match time::timeout(timeout, probe.await_reply()).await {
            Ok(LinkOutcome::Verified(code)) => {
                debug!(
                    server = %server.name,
                    code = ?code,
                    "Status-Server check successful"
                );
                stats.record_success();
                None
            }
            Ok(LinkOutcome::LinkLost) => {
                warn!(
                    server = %server.name,
                    "RadSec link lost while waiting for the Status-Server response"
                );
                stats.record_failure();
                None
            }
            Ok(LinkOutcome::PeerFault(reject)) => {
                probe.close_connection_after(reject);
                stats.record_failure();
                None
            }
            Err(_) => {
                warn!(
                    server = %server.name,
                    timeout_secs = timeout.as_secs(),
                    connection = probe.generation,
                    "Status-Server request timed out"
                );
                stats.record_failure();
                Some(probe)
            }
        }
    }

    /// Every check a UDP probe reply must pass before `server` counts as
    /// alive: the source address, then everything in [`verify_probe_packet`].
    /// Returns the reply code on success; on any failure logs at `debug!`
    /// (naming the check — never the secret or the MAC bytes) and returns
    /// `None` so the caller keeps waiting for the real reply.
    fn verify_probe_reply(
        server: &HomeServer,
        bytes: &[u8],
        from: SocketAddr,
        identifier: u8,
        request_auth: &[u8; 16],
    ) -> Option<Code> {
        // Source check. On a dual-stack probe socket an IPv4 home server's
        // reply arrives from a v4-mapped address (RFC 4291 §2.5.5.2), so both
        // sides are compared in canonical form.
        if !same_peer(from, server.address) {
            debug!(
                server = %server.name,
                expected = %server.address,
                actual = %from,
                "Ignoring Status-Server reply from an unexpected address"
            );
            return None;
        }

        let response = match Packet::decode(bytes) {
            Ok(response) => response,
            Err(e) => {
                debug!(
                    server = %server.name,
                    error = %e,
                    "Ignoring undecodable datagram on the probe socket"
                );
                return None;
            }
        };

        // Over UDP every failure is a silent discard (RFC 5997 §4.1).
        verify_probe_packet(server, &response, identifier, request_auth).ok()
    }

    /// Update the server's state after a round of probes:
    ///
    /// | State | Condition | New state |
    /// |-------|-----------|-----------|
    /// | Up | `failures_before_down` failures, UDP, answers requests but never a probe | Up |
    /// | Up | `failures_before_down` failures, any other server | Down |
    /// | Down, Dead | `successes_before_up` answered probes | Up |
    /// | Down | a verified reply since it went Down, over RadSec also a late one to a probe | Up |
    /// | Down | `failures_before_down` more failures, UDP, never answered a probe | Up (trial) |
    ///
    /// Failures count from the last change of state or sign of life, so the
    /// state goes to Down at most once in `failures_before_down` failed probes.
    /// A threshold of 0, which `ProxyConfig::validate` refuses, counts as 1.
    fn update_server_state(
        server: &Arc<HomeServer>,
        failures_before_down: u8,
        successes_before_up: u8,
    ) {
        let failures_before_down = failures_before_down.max(1);
        let successes_before_up = successes_before_up.max(1);
        match server.state() {
            HomeServerState::Up => Self::update_up_server(server, failures_before_down),
            HomeServerState::Down => {
                Self::update_down_server(server, failures_before_down, successes_before_up);
            }
            HomeServerState::Dead => {
                // Dead servers can recover too
                let consecutive_successes = server.health_stats().consecutive_successes();
                if consecutive_successes >= u64::from(successes_before_up) {
                    info!(
                        server = %server.name,
                        consecutive_successes = consecutive_successes,
                        "Server recovered from DEAD state"
                    );
                    server.mark_up();
                }
            }
        }
    }

    /// [`Self::update_server_state`] for a server that is Up.
    fn update_up_server(server: &HomeServer, failures_before_down: u8) {
        let stats = server.health_stats();
        let udp = server.transport() == HomeServerTransport::Udp;
        let consecutive_failures = stats.consecutive_failures();
        // A reply after this line finds the count for Down started, so it is
        // remembered even before `mark_down`.
        let verdict = stats
            .evidence()
            .judge_up(udp, u64::from(failures_before_down));
        match verdict {
            UpVerdict::Stays => {}
            UpVerdict::StaysWithoutStatusServer => {
                if !stats.no_status_server_logged.swap(true, Ordering::Relaxed) {
                    warn!(
                        server = %server.name,
                        "Home server answers requests but has never answered Status-Server; it \
                         stays Up, and an outage will not be detected. If it does not support \
                         Status-Server (RFC 5997), set \"status_server\": false on it"
                    );
                }
            }
            UpVerdict::Down {
                ever_answered_status_server,
            } => {
                warn!(
                    server = %server.name,
                    consecutive_failures,
                    ever_answered_status_server,
                    "Marking server as DOWN due to health check failures"
                );
                server.mark_down();
            }
        }
    }

    /// [`Self::update_server_state`] for a server that is Down.
    fn update_down_server(server: &HomeServer, failures_before_down: u8, successes_before_up: u8) {
        let stats = server.health_stats();
        let consecutive_successes = stats.consecutive_successes();
        if consecutive_successes >= u64::from(successes_before_up) {
            info!(
                server = %server.name,
                consecutive_successes = consecutive_successes,
                "Marking server as UP - health checks successful"
            );
            server.mark_up();
            return;
        }

        let udp = server.transport() == HomeServerTransport::Udp;
        let consecutive_failures = stats.consecutive_failures();
        let verdict = stats
            .evidence()
            .judge_down(udp, u64::from(failures_before_down));
        match verdict {
            DownVerdict::Stays => return,
            DownVerdict::UpAfterReply => info!(
                server = %server.name,
                "Marking server as UP - a verified reply arrived since it went Down"
            ),
            DownVerdict::UpForTrial => warn!(
                server = %server.name,
                consecutive_failures,
                "Marking server as UP for a trial: it has never answered Status-Server, so \
                 only a request can show whether it works. If it does not support \
                 Status-Server (RFC 5997), set \"status_server\": false on it"
            ),
        }
        server.mark_up();
    }
}

impl Drop for HealthChecker {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The time `period` from now, or in a year if the clock cannot express it.
fn after(period: Duration) -> time::Instant {
    const YEAR: Duration = Duration::from_secs(365 * 24 * 60 * 60);
    let now = time::Instant::now();
    now.checked_add(period).unwrap_or_else(|| now + YEAR)
}

/// The watchdog timer of `link`'s connection expired. RFC 3539 §3.4.1 [4]: close
/// the connection if that was the second time without a response, never before.
/// Returns whether it was. A reset on a link that has moved on is a no-op.
#[cfg(feature = "tls")]
fn close_silent_connection(server: &HomeServer, link: &RadsecLinkHandle) -> bool {
    let generation = link.connections();
    if !link.is_connected()
        || server.health_stats().watchdog_expired(generation) < WATCHDOG_EXPIRIES_BEFORE_CLOSE
    {
        return false;
    }
    warn!(
        server = %server.name,
        connection = generation,
        "No verified reply on the RadSec connection for two watchdog intervals; closing it \
         (RFC 3539 §3.4.1)"
    );
    // TODO(gap): RFC 3539 §3.4.1 [5] returns the reopened connection to service
    // only after three answered probes; here it is used at once.
    link.reset(
        generation,
        "watchdog: no reply for two intervals (RFC 3539 §3.4.1)",
    );
    true
}

/// How the wait for the reply to a [`LinkProbe`] ended.
#[cfg(feature = "tls")]
enum LinkOutcome {
    Verified(Code),
    LinkLost,
    /// RFC 6613 §2.6.4: the reply failed an authenticator check.
    PeerFault(ProbeReject),
}

/// A Status-Server probe that went out on a RadSec link.
#[cfg(feature = "tls")]
struct LinkProbe {
    server: Arc<HomeServer>,
    link: RadsecLinkHandle,
    replies: ProbeReceiver,
    /// The connection it went out on: its frames count for that connection's
    /// watchdog, and a reset for it is dropped once the link has moved on.
    generation: u64,
    request_auth: [u8; 16],
    /// The Request Authenticators of earlier probes without an answer.
    earlier_auths: Vec<[u8; 16]>,
}

/// Without `tls` there is no link, so there is no such probe.
#[cfg(not(feature = "tls"))]
enum LinkProbe {}

#[cfg(not(feature = "tls"))]
impl LinkProbe {
    async fn await_late_reply(self, _until: time::Instant) {
        match self {}
    }
}

#[cfg(feature = "tls")]
impl LinkProbe {
    /// Send a probe. It registers for its Identifier **before** sending, so a
    /// fast reply cannot be missed. `None` if it could not be sent, which is
    /// logged; the watchdog then waits for nothing new.
    fn send(server: &Arc<HomeServer>, link: &RadsecLinkHandle) -> Option<Self> {
        let request_auth = generate_request_authenticator();
        let request = build_probe_with(server.secret(), STATUS_SERVER_IDENTIFIER, request_auth)
            .inspect_err(|e| {
                warn!(
                    server = %server.name,
                    error = %e,
                    "Failed to build Status-Server request"
                );
            })
            .ok()?;
        let replies = link
            .register_probe(STATUS_SERVER_IDENTIFIER)
            .inspect_err(|e| {
                warn!(
                    server = %server.name,
                    error = %e,
                    "Status-Server probe not registered on the RadSec link"
                );
            })
            .ok()?;
        let generation = link.connections();
        let earlier_auths = link.probe_sent(generation, request_auth);
        if let Err(e) = link.send(request) {
            warn!(
                server = %server.name,
                error = %e.into_proxy_error(&server.name),
                "Failed to send Status-Server request over the RadSec link"
            );
            return None;
        }
        server.health_stats().watchdog_sent(generation);
        Some(Self {
            server: Arc::clone(server),
            link: link.clone(),
            replies,
            generation,
            request_auth,
            earlier_auths,
        })
    }

    /// Wait for the verified reply, without a limit of its own: every caller
    /// has a deadline. Cancel-safe. Each probe has a new Request Authenticator,
    /// so a late reply to an earlier probe is recognised: it is not the reply
    /// this one waits for, but it shows that the connection and the server work.
    async fn await_reply(&mut self) -> LinkOutcome {
        while let Some(reply) = self.replies.recv().await {
            match self.verify(&reply, &self.request_auth) {
                Ok(code) => {
                    self.link.probe_answered(&self.request_auth);
                    self.server
                        .health_stats()
                        .record_link_frame(self.generation);
                    return LinkOutcome::Verified(code);
                }
                Err(reject) if reject.closes_connection() => {
                    if !self.answers_earlier_probe(&reply) {
                        return LinkOutcome::PeerFault(reject);
                    }
                    debug!(
                        server = %self.server.name,
                        "Skipping a late reply to an earlier Status-Server probe"
                    );
                    let stats = self.server.health_stats();
                    stats.record_link_frame(self.generation);
                    stats.record_late_probe_reply();
                }
                Err(_) => {} // wrong Identifier / code: not ours, keep waiting
            }
        }
        LinkOutcome::LinkLost
    }

    /// After the timeout: wait for the reply until the next probe is due.
    async fn await_late_reply(mut self, until: time::Instant) {
        match time::timeout_at(until, self.await_reply()).await {
            Ok(LinkOutcome::Verified(code)) => {
                self.server.health_stats().record_late_probe_reply();
                info!(
                    server = %self.server.name,
                    code = ?code,
                    connection = self.generation,
                    "Status-Server reply after the health check timeout: the server works, \
                     only this check counts as failed"
                );
            }
            Ok(LinkOutcome::PeerFault(reject)) => self.close_connection_after(reject),
            Ok(LinkOutcome::LinkLost) => debug!(
                server = %self.server.name,
                connection = self.generation,
                "RadSec link lost while waiting for a late Status-Server reply"
            ),
            Err(_) => {} // the timeout is logged already
        }
    }

    fn verify(&self, reply: &Packet, request_auth: &[u8; 16]) -> Result<Code, ProbeReject> {
        verify_probe_packet(&self.server, reply, STATUS_SERVER_IDENTIFIER, request_auth)
    }

    fn answers_earlier_probe(&self, reply: &Packet) -> bool {
        self.earlier_auths
            .iter()
            .any(|auth| self.verify(reply, auth).is_ok())
    }

    /// RFC 6613 §2.6.4: a reply that fails an authenticator check closes the
    /// connection.
    fn close_connection_after(&self, reject: ProbeReject) {
        warn!(
            server = %self.server.name,
            check = %reject,
            "Status-Server reply failed verification; closing the RadSec connection \
             (RFC 6613 §2.6.4)"
        );
        self.link.reset(
            self.generation,
            &format!("Status-Server reply failed the {reject} check (RFC 6613 §2.6.4)"),
        );
    }
}

/// Build one RFC 5997 Status-Server probe keyed with `secret`: random Request
/// Authenticator (§3) and random Identifier (so a stale reply from an earlier
/// probe cannot match), and the Message-Authenticator §4.1 requires. Returns
/// the encoded packet, its Identifier and its Request Authenticator.
fn build_probe(secret: &[u8]) -> ProxyResult<(Vec<u8>, u8, [u8; 16])> {
    let request_auth = generate_request_authenticator();
    let identifier: u8 = rand::rng().random();
    let bytes = build_probe_with(secret, identifier, request_auth)?;
    Ok((bytes, identifier, request_auth))
}

/// [`build_probe`] with the Identifier and Request Authenticator given, so
/// the packet can be pinned against an independently computed vector.
///
/// RFC 5997 §4.1: the request MUST carry a Message-Authenticator, HMAC-MD5
/// under the home server's secret over the packet with the attribute value
/// zeroed (RFC 2869 §5.14). Over RadSec `secret` is the fixed `"radsec"`
/// (RFC 6614 §2.3 item 4).
fn build_probe_with(secret: &[u8], identifier: u8, request_auth: [u8; 16]) -> ProxyResult<Vec<u8>> {
    let mut request = Packet::new(Code::StatusServer, identifier, request_auth);
    request.add_attribute(Attribute::new(
        AttributeType::MessageAuthenticator as u8,
        vec![0u8; 16],
    )?);
    let mac = calculate_message_authenticator(&request.encode()?, secret);
    if let Some(ma) = request
        .attributes
        .iter_mut()
        .find(|a| a.attr_type == AttributeType::MessageAuthenticator as u8)
    {
        ma.value = mac.to_vec();
    }
    Ok(request.encode()?)
}

/// Which check of [`verify_probe_packet`] a reply failed. Never carries the
/// secret or MAC bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeReject {
    /// Not the Identifier of the outstanding probe (another request's reply,
    /// or a stale one).
    Identifier,
    /// Not a code that is accepted as the reply to a Status-Server (RFC 5997
    /// §2).
    Code,
    /// RFC 5997 §4.1 / RFC 2865 §3: Response Authenticator does not verify.
    ResponseAuthenticator,
    /// RFC 2869 §5.14 / RFC 3579 §3.2: Message-Authenticator does not verify.
    MessageAuthenticator,
    /// The packet could not be re-encoded for the Message-Authenticator check.
    Encode,
}

impl ProbeReject {
    /// Whether RFC 6613 §2.6.4 requires a TCP connection carrying this reply
    /// to be closed: a failed Response Authenticator or Message-Authenticator
    /// does; a reply "matching no request" (wrong Identifier or code) may be
    /// discarded with the connection kept.
    #[cfg(feature = "tls")]
    fn closes_connection(self) -> bool {
        matches!(
            self,
            Self::ResponseAuthenticator | Self::MessageAuthenticator
        )
    }
}

impl std::fmt::Display for ProbeReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Identifier => "Identifier",
            Self::Code => "Code",
            Self::ResponseAuthenticator => "Response Authenticator",
            Self::MessageAuthenticator => "Message-Authenticator",
            Self::Encode => "re-encode",
        })
    }
}

/// Every check a decoded probe reply must pass before `server` counts as
/// alive, whatever transport it arrived on: Identifier, Code, Response
/// Authenticator (RFC 5997 §4.1) and, when present, Message-Authenticator.
/// Returns the reply code on success; on any failure logs at `debug!` (naming
/// the check — never the secret or the MAC bytes) and returns which check
/// failed, so the RadSec probe can tell a stray reply (discard, RFC 6613
/// §2.6.4 "MAY") from a peer fault (close the connection, "MUST").
fn verify_probe_packet(
    server: &HomeServer,
    response: &Packet,
    identifier: u8,
    request_auth: &[u8; 16],
) -> Result<Code, ProbeReject> {
    if response.identifier != identifier {
        debug!(
            server = %server.name,
            expected = identifier,
            actual = response.identifier,
            "Ignoring Status-Server reply with the wrong Identifier"
        );
        return Err(ProbeReject::Identifier);
    }

    // RFC 5997 §2: Access-Accept from an authentication port,
    // Accounting-Response from an accounting port; an Access-Reject "MAY be
    // used" and, once authenticated, still proves the server is up (§4.1 would
    // discard it). Access-Challenge is NOT RECOMMENDED and is not accepted.
    if !matches!(
        response.code,
        Code::AccessAccept | Code::AccessReject | Code::AccountingResponse
    ) {
        debug!(
            server = %server.name,
            code = ?response.code,
            "Ignoring Status-Server reply with an unexpected code"
        );
        return Err(ProbeReject::Code);
    }

    // RFC 5997 §4.1 / RFC 2865 §3: a reply whose Response Authenticator
    // does not verify under the secret is discarded.
    if !verify_response_authenticator(response, request_auth, server.secret()) {
        debug!(
            server = %server.name,
            code = ?response.code,
            "Ignoring Status-Server reply that failed the Response Authenticator check"
        );
        return Err(ProbeReject::ResponseAuthenticator);
    }

    // RFC 2869 §5.14 / RFC 3579 §3.2: a client receiving a reply that
    // carries a Message-Authenticator MUST verify it (HMAC-MD5 with the
    // Request Authenticator in the header) and silently discard the packet
    // on mismatch. A reply without one is accepted: RFC 5997 §5 lists the
    // attribute as 0-1 on Access-Accept / Accounting-Response.
    match check_message_authenticator(response, request_auth, server.secret()) {
        Ok(MessageAuthenticatorCheck::Valid) | Ok(MessageAuthenticatorCheck::Absent) => {
            Ok(response.code)
        }
        Ok(MessageAuthenticatorCheck::Invalid) => {
            debug!(
                server = %server.name,
                code = ?response.code,
                "Ignoring Status-Server reply that failed the Message-Authenticator check"
            );
            Err(ProbeReject::MessageAuthenticator)
        }
        Err(e) => {
            debug!(
                server = %server.name,
                error = %e,
                "Ignoring Status-Server reply that could not be re-encoded"
            );
            Err(ProbeReject::Encode)
        }
    }
}

/// Whether a reply from `actual` came from `expected`. An IPv4-mapped IPv6
/// source (`::ffff:a.b.c.d`, RFC 4291 §2.5.5.2) — what a `[::]` probe socket
/// sees from an IPv4 home server — is compared as its IPv4 address.
fn same_peer(actual: SocketAddr, expected: SocketAddr) -> bool {
    actual.port() == expected.port() && actual.ip().to_canonical() == expected.ip().to_canonical()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::home_server::HomeServerConfig;

    fn create_test_config() -> HealthCheckConfig {
        HealthCheckConfig {
            enabled: true,
            interval: 1, // 1 second for faster tests
            timeout: 1,
            failures_before_down: 2,
            successes_before_up: 2,
        }
    }

    #[test]
    fn test_health_check_config_defaults() {
        let config = HealthCheckConfig::default();
        assert!(config.enabled);
        assert_eq!(config.interval, 30);
        assert_eq!(config.timeout, 10);
        assert_eq!(config.failures_before_down, 3);
        assert_eq!(config.successes_before_up, 2);
    }

    #[test]
    fn test_health_check_stats() {
        let stats = HealthCheckStats::new();

        assert_eq!(stats.total_checks(), 0);
        assert_eq!(stats.total_successes(), 0);
        assert_eq!(stats.total_failures(), 0);
        assert_eq!(stats.consecutive_failures(), 0);
        assert_eq!(stats.consecutive_successes(), 0);

        // Record success
        stats.record_success();
        assert_eq!(stats.total_checks(), 1);
        assert_eq!(stats.total_successes(), 1);
        assert_eq!(stats.consecutive_successes(), 1);
        assert_eq!(stats.consecutive_failures(), 0);

        // Record another success
        stats.record_success();
        assert_eq!(stats.total_checks(), 2);
        assert_eq!(stats.total_successes(), 2);
        assert_eq!(stats.consecutive_successes(), 2);

        // Record failure - resets consecutive successes
        stats.record_failure();
        assert_eq!(stats.total_checks(), 3);
        assert_eq!(stats.total_failures(), 1);
        assert_eq!(stats.consecutive_failures(), 1);
        assert_eq!(stats.consecutive_successes(), 0);
    }

    #[tokio::test]
    async fn test_health_checker_creation() {
        let config = create_test_config();
        let checker = HealthChecker::new(config, "127.0.0.1:0".parse().unwrap());

        assert_eq!(checker.config.interval, 1);
        assert_eq!(checker.config.timeout, 1);
        assert!(!checker.running.load(Ordering::Relaxed));
    }

    #[test]
    fn test_update_server_state_mark_down() {
        let config = HomeServerConfig {
            name: Some("test_server".to_string()),
            ..HomeServerConfig::udp("127.0.0.1:1812", "test_secret")
        };

        let server = Arc::new(HomeServer::new(config).unwrap());
        let stats = server.health_stats();

        // Server starts as Up
        assert_eq!(server.state(), HomeServerState::Up);

        // Record failures
        stats.record_failure();
        stats.record_failure();

        // Update state - should mark down
        HealthChecker::update_server_state(&server, 2, 2);
        assert_eq!(server.state(), HomeServerState::Down);
    }

    #[test]
    fn test_update_server_state_recover() {
        let config = HomeServerConfig {
            name: Some("test_server".to_string()),
            ..HomeServerConfig::udp("127.0.0.1:1812", "test_secret")
        };

        let server = Arc::new(HomeServer::new(config).unwrap());
        let stats = server.health_stats();

        // Mark server down
        server.mark_down();
        assert_eq!(server.state(), HomeServerState::Down);

        // Record successes
        stats.record_success();
        stats.record_success();

        // Update state - should mark up
        HealthChecker::update_server_state(&server, 2, 2);
        assert_eq!(server.state(), HomeServerState::Up);
    }

    // --- Up/Down from probes and from verified replies (RFC 5997 §4.5) ---

    fn udp_server() -> Arc<HomeServer> {
        home_server_at("127.0.0.1:1812".parse().unwrap(), &home_secret())
    }

    /// Failed rounds of probes, with the default thresholds.
    fn failed_rounds(server: &Arc<HomeServer>, rounds: usize) {
        for _ in 0..rounds {
            server.health_stats().record_failure();
            HealthChecker::update_server_state(server, 3, 2);
        }
    }

    fn answered_round(server: &Arc<HomeServer>) {
        server.health_stats().record_success();
        HealthChecker::update_server_state(server, 3, 2);
    }

    /// The state after each number of failed rounds, for a server that has or
    /// has not answered a probe or a request before.
    #[test]
    fn state_table_for_probe_answered_reply_seen_and_failures() {
        use HomeServerState::{Down, Up};
        for (probe_answered, reply_seen, expected) in [
            // Without Status-Server support, as far as anyone knows: trials.
            (false, false, [Up, Up, Down, Down, Down, Up, Up, Up, Down]),
            // Answers requests only: the probes say nothing.
            (false, true, [Up; 9]),
            // Answers probes: silence means Down until it answers again.
            (
                true,
                false,
                [Up, Up, Down, Down, Down, Down, Down, Down, Down],
            ),
            (
                true,
                true,
                [Up, Up, Down, Down, Down, Down, Down, Down, Down],
            ),
        ] {
            let server = udp_server();
            if probe_answered {
                answered_round(&server);
            }
            if reply_seen {
                server.health_stats().record_reply();
            }
            for (round, state) in (1..).zip(expected) {
                failed_rounds(&server, 1);
                assert_eq!(
                    server.state(),
                    state,
                    "probe answered {probe_answered}, reply seen {reply_seen}, round {round}"
                );
            }
        }
    }

    /// Also for a server that does answer probes, but not under load.
    #[test]
    fn a_reply_between_failed_probes_starts_the_count_again() {
        let server = udp_server();
        answered_round(&server);
        for _ in 0..5 {
            failed_rounds(&server, 2);
            assert_eq!(server.health_stats().consecutive_failures(), 2);
            server.health_stats().record_reply();
            assert_eq!(server.health_stats().consecutive_failures(), 0);
        }
        assert_eq!(server.state(), HomeServerState::Up);
        assert_eq!(server.health_stats().consecutive_successes(), 0);
        failed_rounds(&server, 3);
        assert_eq!(server.state(), HomeServerState::Down);
    }

    /// A restart without traffic: the server goes Down, gets its trial, answers
    /// a request in it and then stays Up through any number of failed probes.
    #[test]
    fn a_server_without_status_server_recovers_after_a_quiet_restart() {
        let server = udp_server();
        failed_rounds(&server, 3);
        assert_eq!(server.state(), HomeServerState::Down);
        failed_rounds(&server, 3);
        assert_eq!(server.state(), HomeServerState::Up, "trial");
        server.health_stats().record_reply();
        failed_rounds(&server, 50);
        assert_eq!(server.state(), HomeServerState::Up);
    }

    /// The reply to a request sent before the server went Down.
    #[test]
    fn a_reply_brings_a_down_server_back() {
        for probe_answered in [false, true] {
            let server = udp_server();
            if probe_answered {
                answered_round(&server);
                // From before it went Down: does not count.
                server.health_stats().record_reply();
            }
            failed_rounds(&server, 4);
            assert_eq!(server.state(), HomeServerState::Down, "{probe_answered}");
            server.health_stats().record_reply();
            HealthChecker::update_server_state(&server, 3, 2);
            assert_eq!(server.state(), HomeServerState::Up, "{probe_answered}");
        }
    }

    /// The first answered probe ends the special treatment.
    #[test]
    fn a_server_that_starts_to_answer_probes_is_judged_by_them() {
        let server = udp_server();
        server.health_stats().record_reply();
        failed_rounds(&server, 10);
        assert_eq!(server.state(), HomeServerState::Up);
        answered_round(&server);
        failed_rounds(&server, 3);
        assert_eq!(server.state(), HomeServerState::Down);
        failed_rounds(&server, 10);
        assert_eq!(server.state(), HomeServerState::Down, "no trial");
        answered_round(&server);
        answered_round(&server);
        assert_eq!(server.state(), HomeServerState::Up);
    }

    /// With a threshold of 0 there is still a failed probe before a trial.
    #[test]
    fn a_trial_needs_a_failed_probe() {
        let server = udp_server();
        server.mark_down();
        HealthChecker::update_server_state(&server, 0, 2);
        assert_eq!(server.state(), HomeServerState::Down);
        server.health_stats().record_failure();
        HealthChecker::update_server_state(&server, 0, 2);
        assert_eq!(server.state(), HomeServerState::Up);
    }

    /// Over RadSec the probe is the watchdog, which the server must answer.
    #[cfg(feature = "tls")]
    #[test]
    fn a_radsec_server_gets_no_trial_and_no_exception() {
        let tls = crate::proxy::home_server::HomeServerTlsConfig {
            ca_path: "ca.pem".into(),
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            server_name: "home.example".into(),
            revocation: None,
        };
        let config = HomeServerConfig::radsec("127.0.0.1:2083", tls);
        let server = Arc::new(HomeServer::new(config).unwrap());
        server.health_stats().record_reply();
        failed_rounds(&server, 3);
        assert_eq!(server.state(), HomeServerState::Down);
        failed_rounds(&server, 10);
        assert_eq!(server.state(), HomeServerState::Down);
        server.health_stats().record_reply();
        HealthChecker::update_server_state(&server, 3, 2);
        assert_eq!(server.state(), HomeServerState::Up, "RFC 5997 §4.5");
    }

    /// A reply that comes while the server is being marked Down prevents that or
    /// is remembered after it, whichever comes first.
    #[test]
    fn a_reply_during_the_mark_down_is_not_lost() {
        for _ in 0..200 {
            let servers: Vec<_> = (0..100).map(|_| udp_server()).collect();
            for server in &servers {
                answered_round(server);
                failed_rounds(server, 2);
                server.health_stats().record_failure();
            }
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    start.wait();
                    for server in &servers {
                        server.health_stats().record_reply();
                    }
                });
                start.wait();
                for server in &servers {
                    HealthChecker::update_server_state(server, 3, 2);
                }
            });
            for server in &servers {
                HealthChecker::update_server_state(server, 3, 2);
                assert_eq!(server.state(), HomeServerState::Up, "the reply is lost");
            }
        }
    }

    #[tokio::test]
    async fn a_check_that_panics_counts_as_failed_and_names_the_server() {
        use crate::log_escape::test_support::{capture_logs, lines_with};
        let server = udp_server();
        let ended = tokio::spawn(async { panic!("injected") }).await;
        let (probe, log) = capture_logs(|| HealthChecker::finished_check(&server, ended));
        assert!(probe.is_none());
        assert_eq!(server.health_stats().total_failures(), 1);
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        let lines = lines_with(&log, "A health check did not finish");
        assert_eq!(lines.len(), 1, "{log}");
        assert!(lines[0].contains(&server.name), "{log}");
    }

    /// Every change of state is logged, the missing support only once, and both
    /// messages for the operator name the setting.
    #[test]
    fn state_changes_are_logged_and_name_the_setting() {
        use crate::log_escape::test_support::{capture_logs, lines_with};
        let server = udp_server();
        let ((), log) = capture_logs(|| failed_rounds(&server, 6));
        assert_eq!(lines_with(&log, "Marking server as DOWN").len(), 1, "{log}");
        let trial = lines_with(&log, "Marking server as UP for a trial");
        assert_eq!(trial.len(), 1, "{log}");
        assert!(trial[0].contains("status_server"), "{log}");

        server.health_stats().record_reply();
        let ((), log) = capture_logs(|| failed_rounds(&server, 10));
        let warnings = lines_with(&log, "WARN");
        assert_eq!(warnings.len(), 1, "{log}");
        assert!(
            warnings[0].contains("has never answered Status-Server")
                && warnings[0].contains("status_server"),
            "{log}"
        );
    }

    /// The background task sends nothing to a server with
    /// `status_server = false`, which stays Up; the one next to it is probed.
    #[tokio::test]
    async fn a_server_with_status_server_false_gets_no_probe_and_stays_up() {
        let secret = home_secret();
        let unprobed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = |socket: &UdpSocket, status_server| {
            let config = HomeServerConfig {
                status_server,
                ..HomeServerConfig::udp(socket.local_addr().unwrap().to_string(), secret.as_str())
            };
            Arc::new(HomeServer::new(config).unwrap())
        };
        let (off, on) = (server(&unprobed, false), server(&probed, true));
        let config = HealthCheckConfig {
            timeout: 0,
            failures_before_down: 1,
            ..create_test_config()
        };
        let checker = HealthChecker::new(config, PROBE_BIND.parse().unwrap());
        let task = checker.start(vec![Arc::clone(&off), Arc::clone(&on)]);

        let mut buf = [0u8; 4096];
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(5), probed.recv_from(&mut buf))
                .await
                .expect("the other server is probed")
                .unwrap();
        }
        checker.stop();
        assert!(unprobed.try_recv_from(&mut buf).is_err(), "no probe");
        assert_eq!(off.health_stats().total_checks(), 0);
        assert_eq!(off.state(), HomeServerState::Up);
        assert!(on.health_stats().total_checks() > 0);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task ends")
            .unwrap();
    }

    #[test]
    fn rounds_over_radsec_have_jitter_and_others_do_not() {
        let periods: Vec<_> = (0..200)
            .map(|_| HealthChecker::round_period(6, true))
            .collect();
        let (low, high) = (Duration::from_secs(4), Duration::from_secs(8));
        assert!(periods.iter().all(|p| (low..=high).contains(p)));
        // RFC 3539 §3.4.1 [1]: from -2 to +2 seconds, on both sides.
        assert!(periods.iter().any(|p| *p < Duration::from_secs(5)));
        assert!(periods.iter().any(|p| *p > Duration::from_secs(7)));

        assert_eq!(HealthChecker::round_period(5, false).as_secs(), 5);
        assert_eq!(HealthChecker::round_period(0, false).as_secs(), 1);
        // A period that the clock cannot express does not panic.
        let far = after(HealthChecker::round_period(u64::MAX, true));
        assert!(far > time::Instant::now() + Duration::from_secs(3600));
    }

    #[tokio::test]
    async fn test_health_checker_start_stop() {
        let config = create_test_config();
        let checker = HealthChecker::new(config, "127.0.0.1:0".parse().unwrap());

        // Create a test server
        let server_config = HomeServerConfig {
            name: Some("test_server".to_string()),
            ..HomeServerConfig::udp("127.0.0.1:1812", "test_secret")
        };
        let server = Arc::new(HomeServer::new(server_config).unwrap());

        // Start health checking
        let handle = checker.start(vec![server]);
        assert!(checker.running.load(Ordering::Relaxed));

        // Let it run briefly
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Stop it
        checker.stop();
        assert!(!checker.running.load(Ordering::Relaxed));

        // Wait for task to finish
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    // --- The probe as an RFC 5997 client, against a verifying fake home server ---

    use radius_proto::auth::calculate_response_authenticator;
    use radius_proto::verify_message_authenticator;

    /// A fresh shared secret per test, built at runtime (never a literal, so
    /// CodeQL does not read it as a hard-coded key) and hex-encoded so it is
    /// also a valid `HomeServerConfig.secret`. The `HomeServer` under test and
    /// the fake home server both key with `secret.as_bytes()` of one value.
    fn home_secret() -> String {
        use rand::RngExt;
        hex::encode(rand::rng().random::<[u8; 16]>())
    }

    fn home_server_at(addr: SocketAddr, secret: &str) -> Arc<HomeServer> {
        Arc::new(
            HomeServer::new(HomeServerConfig {
                timeout: 5,
                max_outstanding: 10,
                name: Some(format!("home-{}", addr.port())),
                ..HomeServerConfig::udp(addr.to_string(), secret)
            })
            .unwrap(),
        )
    }

    /// What a conformant home server does with a probe: decode, require a
    /// non-zero Request Authenticator and a valid Message-Authenticator under
    /// `secret` (RFC 5997 §4.2), and hand back the decoded request. Returns
    /// `None` (no reply) when the probe fails those checks.
    fn verify_probe(bytes: &[u8], secret: &[u8]) -> Option<Packet> {
        let request = Packet::decode(bytes).ok()?;
        if request.code != Code::StatusServer || request.authenticator == [0u8; 16] {
            return None;
        }
        let mut offset = 20;
        let mut ma_offset = None;
        for attr in &request.attributes {
            if attr.attr_type == AttributeType::MessageAuthenticator as u8 {
                ma_offset = Some(offset + 2);
                break;
            }
            offset += 2 + attr.value.len();
        }
        if !verify_message_authenticator(bytes, secret, ma_offset?) {
            return None;
        }
        Some(request)
    }

    /// A signed reply to `request`: Response Authenticator under `secret`
    /// (RFC 2865 §3) and a Message-Authenticator (RFC 5997 §5).
    fn signed_reply(request: &Packet, code: Code, identifier: u8, secret: &[u8]) -> Vec<u8> {
        let mut reply = Packet::new(code, identifier, request.authenticator);
        reply.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        let mac = calculate_message_authenticator(&reply.encode().unwrap(), secret);
        reply
            .attributes
            .iter_mut()
            .find(|a| a.attr_type == AttributeType::MessageAuthenticator as u8)
            .unwrap()
            .value = mac.to_vec();
        reply.authenticator =
            calculate_response_authenticator(&reply, &request.authenticator, secret);
        reply.encode().unwrap()
    }

    /// Fake home server keyed with `secret`: answers one probe with
    /// `respond(request, secret_bytes)` (or nothing when `respond` returns
    /// `None`), after `delay`.
    fn spawn_fake_home(
        secret: &str,
        delay: Duration,
        respond: impl FnOnce(&Packet, &[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let addr = sock.local_addr().unwrap();
        let secret = secret.to_string();
        let handle = tokio::spawn(async move {
            let sock = UdpSocket::from_std(sock).unwrap();
            let mut buf = vec![0u8; 4096];
            let (len, from) = sock.recv_from(&mut buf).await.unwrap();
            let Some(request) = verify_probe(&buf[..len], secret.as_bytes()) else {
                return; // RFC 5997 §4.2: silent discard
            };
            if let Some(reply) = respond(&request, secret.as_bytes()) {
                tokio::time::sleep(delay).await;
                sock.send_to(&reply, from).await.unwrap();
            }
        });
        (addr, handle)
    }

    /// A reply whose Response Authenticator verifies but whose
    /// Message-Authenticator does not (the MA is garbage, the RA is computed
    /// over it): what a peer with a broken MA computation would send.
    fn reply_with_bad_message_authenticator(
        request: &Packet,
        code: Code,
        identifier: u8,
        secret: &[u8],
    ) -> Vec<u8> {
        let mut reply = Packet::new(code, identifier, request.authenticator);
        let mut wrong = calculate_message_authenticator(&reply.encode().unwrap(), secret);
        wrong[0] ^= 0x01;
        reply.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, wrong.to_vec()).unwrap(),
        );
        reply.authenticator =
            calculate_response_authenticator(&reply, &request.authenticator, secret);
        reply.encode().unwrap()
    }

    const PROBE_BIND: &str = "127.0.0.1:0";
    const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
    /// For probes expected to fail: the probe now waits out its whole deadline
    /// after discarding a bad datagram, so keep that short.
    const NEGATIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

    async fn probe_with(server: &Arc<HomeServer>, timeout: Duration) {
        HealthChecker::check_server_health(
            Arc::clone(server),
            PROBE_BIND.parse().unwrap(),
            timeout,
        )
        .await;
    }

    async fn probe(server: &Arc<HomeServer>) {
        probe_with(server, PROBE_TIMEOUT).await;
    }

    async fn probe_expecting_failure(server: &Arc<HomeServer>) {
        probe_with(server, NEGATIVE_PROBE_TIMEOUT).await;
    }

    #[tokio::test]
    async fn probe_is_accepted_by_a_verifying_home_server() {
        let secret = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            Some(signed_reply(req, Code::AccessAccept, req.identifier, key))
        });
        let server = home_server_at(addr, &secret);
        probe(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_successes(), 1);
        assert_eq!(server.health_stats().consecutive_failures(), 0);
    }

    #[tokio::test]
    async fn probe_accepts_accounting_response() {
        let secret = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            Some(signed_reply(
                req,
                Code::AccountingResponse,
                req.identifier,
                key,
            ))
        });
        let server = home_server_at(addr, &secret);
        probe(&server).await;
        home.await.unwrap();
        assert_eq!(
            server.health_stats().consecutive_successes(),
            1,
            "RFC 5997 §4.2: Accounting-Response from an accounting port is alive"
        );
    }

    #[tokio::test]
    async fn probe_rejects_bad_response_authenticator() {
        let secret = home_secret();
        let other = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, move |req, _| {
            Some(signed_reply(
                req,
                Code::AccessAccept,
                req.identifier,
                other.as_bytes(),
            ))
        });
        let server = home_server_at(addr, &secret);
        probe_expecting_failure(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        assert_eq!(server.health_stats().consecutive_successes(), 0);
    }

    #[tokio::test]
    async fn probe_rejects_wrong_identifier_and_wrong_source() {
        // Wrong Identifier, otherwise perfectly signed.
        let secret = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            Some(signed_reply(
                req,
                Code::AccessAccept,
                req.identifier.wrapping_add(1),
                key,
            ))
        });
        let server = home_server_at(addr, &secret);
        probe_expecting_failure(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_failures(), 1);

        // Right reply, wrong source socket.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let addr = sock.local_addr().unwrap();
        let key = secret.clone();
        let home = tokio::spawn(async move {
            let sock = UdpSocket::from_std(sock).unwrap();
            let mut buf = vec![0u8; 4096];
            let (len, from) = sock.recv_from(&mut buf).await.unwrap();
            let request = verify_probe(&buf[..len], key.as_bytes()).expect("probe is conformant");
            let reply = signed_reply(
                &request,
                Code::AccessAccept,
                request.identifier,
                key.as_bytes(),
            );
            let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            other.send_to(&reply, from).await.unwrap();
        });
        let server = home_server_at(addr, &secret);
        probe_expecting_failure(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        assert_eq!(server.health_stats().consecutive_successes(), 0);
    }

    /// Two probes in flight at once each get their own reply. On the old
    /// shared socket the fast server's reply reached whichever task was
    /// waiting, and both probes failed.
    #[tokio::test]
    async fn concurrent_probes_do_not_cross() {
        let secret = home_secret();
        let (addr_a, home_a) = spawn_fake_home(&secret, Duration::from_millis(100), |req, key| {
            Some(signed_reply(req, Code::AccessAccept, req.identifier, key))
        });
        let (addr_b, home_b) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            Some(signed_reply(req, Code::AccessAccept, req.identifier, key))
        });
        let server_a = home_server_at(addr_a, &secret);
        let server_b = home_server_at(addr_b, &secret);
        tokio::join!(probe(&server_a), probe(&server_b));
        home_a.await.unwrap();
        home_b.await.unwrap();
        assert_eq!(server_a.health_stats().consecutive_successes(), 1);
        assert_eq!(server_b.health_stats().consecutive_successes(), 1);
    }

    #[tokio::test]
    async fn probe_times_out_without_reply() {
        // A bound socket nobody reads from: the probe gets no datagram back.
        let secret = home_secret();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = home_server_at(silent.local_addr().unwrap(), &secret);
        HealthChecker::check_server_health(
            Arc::clone(&server),
            PROBE_BIND.parse().unwrap(),
            Duration::from_millis(300),
        )
        .await;
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        assert_eq!(server.health_stats().total_checks(), 1);
    }

    #[tokio::test]
    async fn probe_accepts_authenticated_access_reject() {
        // RFC 5997 §2: "An Access-Reject response MAY be used." A server
        // that answers with an authenticated Access-Reject is alive.
        let secret = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            Some(signed_reply(req, Code::AccessReject, req.identifier, key))
        });
        let server = home_server_at(addr, &secret);
        probe(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_successes(), 1);
        assert_eq!(server.health_stats().consecutive_failures(), 0);
    }

    #[tokio::test]
    async fn probe_rejects_access_reject_with_bad_response_authenticator() {
        // Access-Reject counts only once authenticated: the same reply signed
        // under the wrong secret is a failed probe.
        let secret = home_secret();
        let other = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, move |req, _| {
            Some(signed_reply(
                req,
                Code::AccessReject,
                req.identifier,
                other.as_bytes(),
            ))
        });
        let server = home_server_at(addr, &secret);
        probe_expecting_failure(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        assert_eq!(server.health_stats().consecutive_successes(), 0);
    }

    #[tokio::test]
    async fn probe_rejects_access_challenge() {
        // RFC 5997 §2: Access-Challenge is NOT RECOMMENDED as the reply and
        // is not accepted, however well it is signed.
        let secret = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            Some(signed_reply(
                req,
                Code::AccessChallenge,
                req.identifier,
                key,
            ))
        });
        let server = home_server_at(addr, &secret);
        probe_expecting_failure(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        assert_eq!(server.health_stats().consecutive_successes(), 0);
    }

    #[tokio::test]
    async fn probe_rejects_bad_message_authenticator() {
        // RFC 2869 §5.14 / RFC 3579 §3.2: a reply whose Response Authenticator
        // verifies but whose Message-Authenticator does not is discarded, so a
        // peer with a broken MA computation is not marked alive.
        let secret = home_secret();
        for code in [Code::AccessAccept, Code::AccountingResponse] {
            let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, move |req, key| {
                Some(reply_with_bad_message_authenticator(
                    req,
                    code,
                    req.identifier,
                    key,
                ))
            });
            let server = home_server_at(addr, &secret);
            probe_expecting_failure(&server).await;
            home.await.unwrap();
            assert_eq!(server.health_stats().consecutive_failures(), 1, "{code:?}");
            assert_eq!(server.health_stats().consecutive_successes(), 0, "{code:?}");
        }
    }

    #[tokio::test]
    async fn probe_accepts_reply_without_message_authenticator() {
        // RFC 5997 §5 lists Message-Authenticator as 0-1 on the reply: a home
        // server that signs only the Response Authenticator is still alive.
        let secret = home_secret();
        let (addr, home) = spawn_fake_home(&secret, Duration::ZERO, |req, key| {
            let mut reply = Packet::new(Code::AccessAccept, req.identifier, req.authenticator);
            reply.authenticator = calculate_response_authenticator(&reply, &req.authenticator, key);
            Some(reply.encode().unwrap())
        });
        let server = home_server_at(addr, &secret);
        probe(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_successes(), 1);
    }

    #[tokio::test]
    async fn probe_rejects_undecodable_reply() {
        // A datagram from the right address that is not a RADIUS packet at
        // all (below the 20-octet minimum) is ignored; with nothing else
        // arriving the probe fails on its deadline, not with a crash and not
        // with a success.
        let secret = home_secret();
        let (addr, home) =
            spawn_fake_home(&secret, Duration::ZERO, |_, _| Some(vec![0x02, 0x00, 0x00]));
        let server = home_server_at(addr, &secret);
        probe_expecting_failure(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_failures(), 1);
        assert_eq!(server.health_stats().consecutive_successes(), 0);
    }

    #[tokio::test]
    async fn stray_datagrams_do_not_fail_a_probe_the_real_reply_answers() {
        // RFC 5997 §4.1 / RFC 2865 §3: the client discards what does not
        // verify and keeps waiting. Three bad datagrams from the home server's
        // own address — garbage, a wrong Identifier, a wrong secret — arrive
        // before the genuine reply; the probe still succeeds.
        let secret = home_secret();
        let other = home_secret();
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let addr = sock.local_addr().unwrap();
        let key = secret.clone();
        let home = tokio::spawn(async move {
            let sock = UdpSocket::from_std(sock).unwrap();
            let mut buf = vec![0u8; 4096];
            let (len, from) = sock.recv_from(&mut buf).await.unwrap();
            let request = verify_probe(&buf[..len], key.as_bytes()).expect("probe is conformant");
            let id = request.identifier;
            sock.send_to(&[0x02, 0x00, 0x00], from).await.unwrap();
            sock.send_to(
                &signed_reply(
                    &request,
                    Code::AccessAccept,
                    id.wrapping_add(1),
                    key.as_bytes(),
                ),
                from,
            )
            .await
            .unwrap();
            sock.send_to(
                &signed_reply(&request, Code::AccessAccept, id, other.as_bytes()),
                from,
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            sock.send_to(
                &signed_reply(&request, Code::AccessAccept, id, key.as_bytes()),
                from,
            )
            .await
            .unwrap();
        });
        let server = home_server_at(addr, &secret);
        probe(&server).await;
        home.await.unwrap();
        assert_eq!(server.health_stats().consecutive_successes(), 1);
        assert_eq!(server.health_stats().consecutive_failures(), 0);
    }

    #[test]
    fn same_peer_canonicalises_v4_mapped_sources() {
        // RFC 4291 §2.5.5.2: what a `[::]` probe socket reports for an IPv4
        // home server's reply must match the configured IPv4 address.
        let home: SocketAddr = "10.77.0.10:1812".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:10.77.0.10]:1812".parse().unwrap();
        assert!(same_peer(home, home));
        assert!(same_peer(mapped, home));
        assert!(same_peer(home, mapped));
        assert!(!same_peer(
            "[::ffff:10.77.0.11]:1812".parse().unwrap(),
            home
        ));
        assert!(!same_peer("10.77.0.10:1813".parse().unwrap(), home));
        assert!(!same_peer("[::1]:1812".parse().unwrap(), home));
    }

    // --- Known-answer vector: the probe as sent over a RadSec link -----------

    // Generated by tests/vectors/radsec_status_server_vector.py, an independent
    // implementation written from RFC 5997 §3/§4.1, RFC 2869 §5.14 and
    // RFC 6614 §2.3 (Python standard library only, self-checked against the
    // RFC 2202 HMAC-MD5 test case 2). Inputs: secret "radsec", Identifier
    // 0x5a, Request Authenticator a0 a1 .. af.
    const KAT_IDENTIFIER: u8 = 0x5a;
    const KAT_REQUEST_AUTHENTICATOR: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    const KAT_MESSAGE_AUTHENTICATOR: &str = "87a91107160f1ca1f12ec3304cbe2752";
    const KAT_PACKET: &str =
        "0c5a0026a0a1a2a3a4a5a6a7a8a9aaabacadaeaf501287a91107160f1ca1f12ec3304cbe2752";

    #[test]
    fn status_server_probe_matches_the_radsec_known_answer_vector() {
        // RFC 6614 §2.3 fixed hop secret; a public constant, not a credential.
        let secret = crate::radsec_frame::RADSEC_SECRET;
        let mut request_auth = [0u8; 16];
        request_auth.copy_from_slice(&hex::decode(KAT_REQUEST_AUTHENTICATOR).unwrap());

        let packet = build_probe_with(secret, KAT_IDENTIFIER, request_auth).unwrap();
        assert_eq!(hex::encode(&packet), KAT_PACKET);
        assert_eq!(packet.len(), 38);
        assert_eq!(packet[0], Code::StatusServer as u8);
        assert_eq!(packet[1], KAT_IDENTIFIER);
        assert_eq!(&packet[4..20], &request_auth);
        assert_eq!(packet[20], AttributeType::MessageAuthenticator as u8);
        assert_eq!(packet[21], 18);
        assert_eq!(hex::encode(&packet[22..]), KAT_MESSAGE_AUTHENTICATOR);

        // And the home server's view: the MAC verifies under "radsec" only.
        assert!(verify_message_authenticator(&packet, secret, 22));
        assert!(!verify_message_authenticator(
            &packet,
            home_secret().as_bytes(),
            22
        ));
    }

    #[test]
    fn build_probe_randomises_identifier_and_request_authenticator() {
        let secret = home_secret();
        let (a, id_a, auth_a) = build_probe(secret.as_bytes()).unwrap();
        let (b, id_b, auth_b) = build_probe(secret.as_bytes()).unwrap();
        assert_ne!(auth_a, auth_b, "RFC 5997 §3: random Request Authenticator");
        assert_ne!((id_a, auth_a), (id_b, auth_b));
        assert_eq!(a[1], id_a);
        assert_eq!(b[1], id_b);
        // Both are conformant probes a home server accepts.
        assert!(verify_probe(&a, secret.as_bytes()).is_some());
        assert!(verify_probe(&b, secret.as_bytes()).is_some());
    }

    // --- verify_probe_packet: the transport-independent reply checks ---------

    fn kat_server(secret: &str) -> Arc<HomeServer> {
        home_server_at("127.0.0.1:1812".parse().unwrap(), secret)
    }

    fn probe_request(secret: &str) -> (Packet, u8, [u8; 16]) {
        let (bytes, id, auth) = build_probe(secret.as_bytes()).unwrap();
        (Packet::decode(&bytes).unwrap(), id, auth)
    }

    #[test]
    fn verify_probe_packet_accepts_each_permitted_code() {
        let secret = home_secret();
        let server = kat_server(&secret);
        let (req, id, auth) = probe_request(&secret);
        for code in [
            Code::AccessAccept,
            Code::AccessReject,
            Code::AccountingResponse,
        ] {
            let reply = Packet::decode(&signed_reply(&req, code, id, secret.as_bytes())).unwrap();
            assert_eq!(verify_probe_packet(&server, &reply, id, &auth), Ok(code));
        }
    }

    #[test]
    fn verify_probe_packet_rejects_identifier_code_authenticator_and_mac_failures() {
        let secret = home_secret();
        let other = home_secret();
        let server = kat_server(&secret);
        let (req, id, auth) = probe_request(&secret);

        // Wrong Identifier: not our reply, keep the connection (RFC 6613
        // §2.6.4 "MAY" for a response matching no request).
        let reply = Packet::decode(&signed_reply(
            &req,
            Code::AccessAccept,
            id.wrapping_add(1),
            secret.as_bytes(),
        ))
        .unwrap();
        let reject = verify_probe_packet(&server, &reply, id, &auth).unwrap_err();
        assert_eq!(reject, ProbeReject::Identifier);
        #[cfg(feature = "tls")]
        assert!(!reject.closes_connection());

        // Access-Challenge is not accepted (RFC 5997 §2).
        let reply = Packet::decode(&signed_reply(
            &req,
            Code::AccessChallenge,
            id,
            secret.as_bytes(),
        ))
        .unwrap();
        let reject = verify_probe_packet(&server, &reply, id, &auth).unwrap_err();
        assert_eq!(reject, ProbeReject::Code);
        #[cfg(feature = "tls")]
        assert!(!reject.closes_connection());

        // Wrong secret ⇒ Response Authenticator fails: a TCP connection
        // carrying this MUST be closed (RFC 6613 §2.6.4).
        let reply = Packet::decode(&signed_reply(
            &req,
            Code::AccessAccept,
            id,
            other.as_bytes(),
        ))
        .unwrap();
        let reject = verify_probe_packet(&server, &reply, id, &auth).unwrap_err();
        assert_eq!(reject, ProbeReject::ResponseAuthenticator);
        #[cfg(feature = "tls")]
        assert!(reject.closes_connection());

        // Good Response Authenticator, bad Message-Authenticator: likewise.
        let reply = Packet::decode(&reply_with_bad_message_authenticator(
            &req,
            Code::AccessAccept,
            id,
            secret.as_bytes(),
        ))
        .unwrap();
        let reject = verify_probe_packet(&server, &reply, id, &auth).unwrap_err();
        assert_eq!(reject, ProbeReject::MessageAuthenticator);
        #[cfg(feature = "tls")]
        assert!(reject.closes_connection());

        // Wrong Request Authenticator on our side ⇒ nothing verifies.
        let reply = Packet::decode(&signed_reply(
            &req,
            Code::AccessAccept,
            id,
            secret.as_bytes(),
        ))
        .unwrap();
        assert_eq!(
            verify_probe_packet(&server, &reply, id, &[0u8; 16]),
            Err(ProbeReject::ResponseAuthenticator)
        );
    }

    // --- The probe over a RadSec link: the RFC 6613 §2.6 watchdog ---------------

    #[cfg(feature = "tls")]
    mod over_link {
        use super::*;
        use crate::proxy::home_server::HomeServerTlsConfig;
        use crate::proxy::radsec_client::{LinkParams, ManualLink, spawn_link};
        use crate::radsec_frame::RADSEC_SECRET;
        use crate::test_pki::{
            FakeAction, TestPaths, gen_chain, lenient_server_config, spawn_fake_tls_home,
            spawn_radsec_home,
        };
        use std::time::Instant;

        fn radsec_home_server(addr: SocketAddr, paths: &TestPaths) -> Arc<HomeServer> {
            Arc::new(
                HomeServer::new(HomeServerConfig {
                    name: Some(format!("home-radsec-{}", addr.port())),
                    timeout: 2,
                    max_outstanding: 255,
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
            )
        }

        fn fast() -> LinkParams {
            LinkParams {
                connect_timeout: Duration::from_secs(2),
                write_timeout: Duration::from_secs(2),
                initial_backoff: Duration::from_millis(40),
                max_backoff: Duration::from_millis(160),
                stable_after: Duration::from_secs(10),
            }
        }

        /// Spawn and attach the link, waiting for it to come up.
        async fn attach_connected_link(hs: &Arc<HomeServer>) -> RadsecLinkHandle {
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let link = spawn_link(Arc::clone(hs), tx, fast()).unwrap();
            hs.attach_link(link.clone());
            wait_for(|| link.is_connected(), Duration::from_secs(5)).await;
            assert!(hs.is_connected(), "link did not come up");
            link
        }

        async fn wait_for(mut cond: impl FnMut() -> bool, max: Duration) {
            let deadline = Instant::now() + max;
            while !cond() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// What a conformant home server answers a Status-Server over the
        /// link with: Access-Accept, same Identifier, signed under "radsec".
        fn probe_reply(request: &Packet) -> Vec<u8> {
            signed_reply(
                request,
                Code::AccessAccept,
                request.identifier,
                RADSEC_SECRET,
            )
        }

        #[tokio::test]
        async fn probe_over_the_link_against_the_real_listener_succeeds() {
            let chain = gen_chain();
            let (addr, _registry, paths) =
                spawn_radsec_home(&chain, false, lenient_server_config(&[])).await;
            let server = radsec_home_server(addr, &paths);
            let _link = attach_connected_link(&server).await;

            probe(&server).await;
            assert_eq!(server.health_stats().consecutive_successes(), 1);
            assert_eq!(server.health_stats().consecutive_failures(), 0);
            assert_eq!(server.secret(), RADSEC_SECRET);
        }

        #[tokio::test]
        async fn probe_on_a_down_link_fails_immediately() {
            // Nothing listens: the link never comes up and the probe does not
            // wait out its deadline.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = {
                let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                probe.local_addr().unwrap()
            };
            let server = radsec_home_server(addr, &paths);
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let link = spawn_link(Arc::clone(&server), tx, fast()).unwrap();
            server.attach_link(link);
            tokio::time::sleep(Duration::from_millis(50)).await;

            let started = Instant::now();
            probe_with(&server, Duration::from_secs(5)).await;
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{:?}",
                started.elapsed()
            );
            assert_eq!(server.health_stats().consecutive_failures(), 1);
            assert_eq!(server.health_stats().consecutive_successes(), 0);
        }

        #[tokio::test]
        async fn probe_without_an_attached_link_is_a_failure() {
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let server = radsec_home_server("127.0.0.1:12083".parse().unwrap(), &paths);
            probe_with(&server, Duration::from_secs(5)).await;
            assert_eq!(server.health_stats().consecutive_failures(), 1);
        }

        #[tokio::test]
        async fn stray_frames_do_not_fail_a_probe_the_real_reply_answers() {
            // RFC 5997 §4.1: the fake home answers each probe first with a
            // correctly signed reply under the wrong Identifier, then a
            // correctly signed Access-Challenge (not a permitted code), then
            // the genuine reply. Neither stray is "ours" (RFC 6613 §2.6.4 lets
            // a response matching no request be discarded), so the connection
            // is kept and the probe succeeds.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, move |_, request| {
                let id = request.identifier;
                FakeAction::Reply(vec![
                    signed_reply(
                        request,
                        Code::AccessAccept,
                        id.wrapping_add(1),
                        RADSEC_SECRET,
                    ),
                    signed_reply(request, Code::AccessChallenge, id, RADSEC_SECRET),
                    probe_reply(request),
                ])
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe(&server).await;
            assert_eq!(server.health_stats().consecutive_successes(), 1);
            assert_eq!(server.health_stats().consecutive_failures(), 0);
            assert_eq!(link.connections(), 1, "stray replies keep the connection");
        }

        #[tokio::test]
        async fn probe_over_the_link_rejects_a_reply_under_the_wrong_secret_and_closes_the_connection()
         {
            // RFC 6613 §2.6.4: a reply whose Response Authenticator fails
            // validation MUST close the connection; the link reconnects.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let other = home_secret();
            let addr = spawn_fake_tls_home(&chain, move |_, request| {
                FakeAction::Reply(vec![signed_reply(
                    request,
                    Code::AccessAccept,
                    request.identifier,
                    other.as_bytes(),
                )])
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 1);
            assert_eq!(server.health_stats().consecutive_successes(), 0);
            wait_for(
                || link.connections() == 2 && link.is_connected(),
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(
                link.connections(),
                2,
                "a failed Response Authenticator must close the connection"
            );
        }

        #[tokio::test]
        async fn probe_over_the_link_rejects_a_reply_with_a_bad_message_authenticator_and_closes_the_connection()
         {
            // RFC 5997 §4.1 / RFC 3579 §3.2: the Response Authenticator verifies
            // under "radsec" but the Message-Authenticator does not. The TLS
            // peer is authenticated; the RADIUS-layer check still applies, the
            // probe fails and (RFC 6613 §2.6.4) the connection is closed.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, |_, request| {
                FakeAction::Reply(vec![reply_with_bad_message_authenticator(
                    request,
                    Code::AccessAccept,
                    request.identifier,
                    RADSEC_SECRET,
                )])
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 1);
            assert_eq!(server.health_stats().consecutive_successes(), 0);
            wait_for(
                || link.connections() == 2 && link.is_connected(),
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(
                link.connections(),
                2,
                "a failed Message-Authenticator must close the connection"
            );
        }

        #[tokio::test]
        async fn the_round_after_two_unanswered_probes_closes_the_connection() {
            // RFC 6613 §2.6 → RFC 3539 §3.4: the connection is torn down and
            // re-established only once the watchdog has expired twice without
            // a response: at the third round of probes. The fake home accepts connections and never answers
            // a probe (a half-dead peer: no FIN, no RST).
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, |_, _| FakeAction::Reply(vec![])).await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            for failures in 1..=2 {
                probe_expecting_failure(&server).await;
                assert_eq!(server.health_stats().consecutive_failures(), failures);
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(link.connections(), 1, "closed after probe {failures}");
                assert!(link.is_connected());
            }

            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 3);
            wait_for(
                || link.connections() == 2 && link.is_connected(),
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(
                link.connections(),
                2,
                "the second expiry closes the connection and the link reconnects"
            );
        }

        #[tokio::test]
        async fn probes_use_identifier_0_even_when_every_other_one_is_in_flight() {
            // RFC 6613 §2.6.5: Identifier 0 is reserved for the watchdog, so a
            // full connection can still be probed. Forwarded requests hold all
            // the others.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let probe_ids: Arc<std::sync::Mutex<Vec<u8>>> = Arc::default();
            let seen = Arc::clone(&probe_ids);
            let addr = spawn_fake_tls_home(&chain, move |_, request| {
                seen.lock().unwrap().push(request.identifier);
                FakeAction::Reply(vec![probe_reply(request)])
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;
            let leases: Vec<_> = std::iter::from_fn(|| server.identifiers().allocate()).collect();
            assert_eq!(leases.len(), 255);
            assert!(leases.iter().all(|l| l.identifier() != 0));

            for _ in 0..3 {
                probe(&server).await;
            }
            assert_eq!(server.health_stats().consecutive_successes(), 3);
            assert_eq!(*probe_ids.lock().unwrap(), vec![0, 0, 0]);
            assert_eq!(link.connections(), 1);
        }

        #[tokio::test]
        async fn a_late_reply_to_an_earlier_probe_does_not_close_the_connection() {
            // Every probe has Identifier 0, so a reply that comes after its
            // probe timed out arrives while the next one waits. It fails the
            // Response Authenticator check for that one but is no fault
            // (RFC 6613 §2.6.4): it is skipped and the right reply counts.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            // The first probe's reply comes with the third's; the second is
            // answered in time.
            let replies: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
            let addr = spawn_fake_tls_home(&chain, move |_, request| {
                let mut replies = replies.lock().unwrap();
                replies.push(probe_reply(request));
                FakeAction::Reply(match replies.as_slice() {
                    [_] => vec![],
                    [_, second] => vec![second.clone()],
                    [first, .., last] => vec![first.clone(), last.clone()],
                    [] => unreachable!(),
                })
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 1);
            probe(&server).await;
            probe(&server).await;
            assert_eq!(server.health_stats().consecutive_successes(), 2);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(link.connections(), 1, "the connection is kept");
        }

        #[tokio::test]
        async fn watchdog_misses_are_counted_per_connection() {
            // RFC 3539 §3.4: a connection is closed only once *its own*
            // watchdog timer has expired twice. Two unanswered probes on
            // connection 1 do not count for connection 2, although the server's
            // consecutive-failure count (which drives Up/Down) goes on.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, |_, _| FakeAction::Reply(vec![])).await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe_expecting_failure(&server).await;
            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 2);
            assert_eq!(link.connections(), 1);

            // Connection 1 is replaced for another reason (say a peer fault).
            link.reset(1, "test");
            wait_for(
                || link.connections() == 2 && link.is_connected(),
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(link.connections(), 2);

            for failures in 3..=4 {
                probe_expecting_failure(&server).await;
                assert_eq!(
                    server.health_stats().consecutive_failures(),
                    failures,
                    "the per-server count keeps growing"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(link.connections(), 2, "closed after probe {failures}");
                assert!(link.is_connected());
            }

            probe_expecting_failure(&server).await;
            wait_for(
                || link.connections() == 3 && link.is_connected(),
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(link.connections(), 3, "connection 2's own second expiry");
        }

        #[tokio::test]
        async fn a_verified_reply_restarts_the_watchdog_miss_count() {
            // Two unanswered probes, a verified reply, two more: the count
            // starts again at the reply, so the connection is kept until the
            // round after them (RFC 3539 §3.4.1 [2], [4]).
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let answer = Arc::new(AtomicBool::new(false));
            let answering = Arc::clone(&answer);
            let addr = spawn_fake_tls_home(&chain, move |_, request| {
                if request.code == Code::StatusServer && answering.load(Ordering::SeqCst) {
                    FakeAction::Reply(vec![probe_reply(request)])
                } else {
                    FakeAction::Reply(vec![])
                }
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 1);

            answer.store(true, Ordering::SeqCst);
            probe(&server).await;
            assert_eq!(server.health_stats().consecutive_successes(), 1);
            assert_eq!(server.health_stats().consecutive_failures(), 0);

            answer.store(false, Ordering::SeqCst);
            for failures in 1..=2 {
                probe_expecting_failure(&server).await;
                assert_eq!(server.health_stats().consecutive_failures(), failures);
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(link.connections(), 1, "closed after probe {failures}");
                assert!(link.is_connected());
            }

            probe_expecting_failure(&server).await;
            wait_for(
                || link.connections() == 2 && link.is_connected(),
                Duration::from_secs(5),
            )
            .await;
            assert_eq!(link.connections(), 2, "two expiries in a row close it");
        }

        #[tokio::test]
        async fn probe_over_the_link_rejects_an_access_challenge() {
            // RFC 5997 §2: only Access-Accept / Access-Reject (or
            // Accounting-Response) answer a Status-Server; a correctly signed
            // Access-Challenge is not a healthy reply.
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, |_, request| {
                FakeAction::Reply(vec![signed_reply(
                    request,
                    Code::AccessChallenge,
                    request.identifier,
                    RADSEC_SECRET,
                )])
            })
            .await;
            let server = radsec_home_server(addr, &paths);
            let link = attach_connected_link(&server).await;

            probe_expecting_failure(&server).await;
            assert_eq!(server.health_stats().consecutive_failures(), 1);
            assert_eq!(server.health_stats().consecutive_successes(), 0);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                link.connections(),
                1,
                "an unexpected code is a discard, not a connection fault"
            );
        }

        #[tokio::test]
        async fn probe_fails_when_the_link_drops_while_waiting() {
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, |_, _| FakeAction::Close).await;
            let server = radsec_home_server(addr, &paths);
            let _link = attach_connected_link(&server).await;

            let started = Instant::now();
            probe_with(&server, Duration::from_secs(5)).await;
            assert!(
                started.elapsed() < Duration::from_secs(4),
                "a lost link must fail the probe before its deadline"
            );
            assert_eq!(server.health_stats().consecutive_failures(), 1);
        }

        // --- The whole background task on a paused clock: RFC 3539 §3.4.1 ------

        /// What the home server sends back: (delay after the probe, frame).
        type Answer = fn(&Packet) -> Vec<(Duration, Vec<u8>)>;

        const MINUTE: Duration = Duration::from_secs(60);

        /// A home server behind a [`ManualLink`], probed by the background task
        /// with the default settings: every 30 s, timeout 10 s.
        struct Watched {
            server: Arc<HomeServer>,
            link: ManualLink,
            started: time::Instant,
            /// When each probe went out, from the start.
            probes: Vec<Duration>,
            /// Frames on their way back to the proxy, kept from run to run.
            due: Vec<(time::Instant, Vec<u8>)>,
            task: tokio::task::JoinHandle<()>,
            _checker: HealthChecker,
        }

        impl Drop for Watched {
            fn drop(&mut self) {
                self.task.abort();
            }
        }

        impl Watched {
            fn start() -> Self {
                Self::start_with(HealthCheckConfig::default())
            }

            fn start_with(config: HealthCheckConfig) -> Self {
                let paths = gen_chain().write_to_tempdir();
                let server = radsec_home_server("127.0.0.1:12083".parse().unwrap(), &paths);
                let (handle, link) = ManualLink::connected();
                server.attach_link(handle);
                let checker = HealthChecker::new(config, PROBE_BIND.parse().unwrap());
                let started = time::Instant::now();
                let task = checker.start(vec![Arc::clone(&server)]);
                Self {
                    server,
                    link,
                    started,
                    probes: Vec::new(),
                    due: Vec::new(),
                    task,
                    _checker: checker,
                }
            }

            /// Answer the probes with `answer` until the watchdog or a failed
            /// check resets the link, or for `max`. Returns the time of the
            /// reset from the start, its connection and its reason.
            async fn run(
                &mut self,
                max: Duration,
                answer: Answer,
            ) -> Option<(Duration, u64, String)> {
                let end = time::Instant::now() + max;
                loop {
                    self.due.sort_by_key(|(at, _)| *at);
                    let next = self.due.first().map_or(end, |(at, _)| (*at).min(end));
                    tokio::select! {
                        Some((generation, reason)) = self.link.reset.recv() => {
                            return Some((self.started.elapsed(), generation, reason));
                        }
                        Some(frame) = self.link.outbound.recv() => {
                            self.probes.push(self.started.elapsed());
                            let request = Packet::decode(&frame).unwrap();
                            self.due.extend(answer(&request).into_iter().map(|(delay, frame)| {
                                (time::Instant::now() + delay, frame)
                            }));
                        }
                        () = time::sleep_until(next) => {
                            if next == end {
                                return None;
                            }
                            self.link.deliver(&self.due.remove(0).1);
                        }
                    }
                }
            }
        }

        fn silent(_: &Packet) -> Vec<(Duration, Vec<u8>)> {
            Vec::new()
        }

        #[tokio::test(start_paused = true)]
        async fn a_silent_connection_is_closed_after_two_intervals() {
            // RFC 3539 §3.4.1 [4]. Twice 30 s, each -2 to +2 s; one interval and
            // the timeout of the second probe would be 38 to 42 s.
            let mut second_probes = std::collections::BTreeSet::new();
            for _ in 0..20 {
                let mut watched = Watched::start();
                let (at, generation, reason) =
                    watched.run(10 * MINUTE, silent).await.expect("a reset");
                let bounds = Duration::from_secs(56)..Duration::from_secs(65);
                assert!(bounds.contains(&at), "{at:?}");
                assert_eq!(generation, 1);
                assert!(reason.contains("watchdog"), "{reason}");
                assert_eq!(watched.probes.len(), 2, "no probe when it closes");
                second_probes.insert(watched.probes[1].as_millis());
            }
            assert!(second_probes.len() > 1, "no jitter: {second_probes:?}");
        }

        #[tokio::test(start_paused = true)]
        async fn proxied_replies_keep_a_connection_open_that_never_answers_a_probe() {
            let mut watched = Watched::start();
            for _ in 0..30 {
                let reset = watched.run(Duration::from_secs(25), silent).await;
                assert_eq!(reset, None);
                watched.server.health_stats().record_link_frame(1);
            }
            assert!(watched.probes.len() > 20, "{:?}", watched.probes);
            let last_reply = watched.started.elapsed();

            // Then silence: the next probe and two intervals.
            let (at, ..) = watched.run(10 * MINUTE, silent).await.expect("a reset");
            let bounds = Duration::from_secs(56)..Duration::from_secs(98);
            assert!(bounds.contains(&(at - last_reply)), "{at:?}");
        }

        fn after_12_s(request: &Packet) -> Vec<(Duration, Vec<u8>)> {
            vec![(Duration::from_secs(12), probe_reply(request))]
        }

        fn after_35_s(request: &Packet) -> Vec<(Duration, Vec<u8>)> {
            vec![(Duration::from_secs(35), probe_reply(request))]
        }

        /// RFC 6613 §2.4: the server is not given up while its connection works.
        /// 12 s: after the timeout of 10 s, before the next probe. 35 s: while
        /// the next probe waits for its own reply.
        #[tokio::test(start_paused = true)]
        async fn a_server_that_answers_each_probe_late_stays_up_with_its_connection() {
            for answer in [after_12_s as Answer, after_35_s] {
                let mut watched = Watched::start();
                for _ in 0..600 {
                    let reset = watched.run(Duration::from_secs(1), answer).await;
                    assert_eq!(reset, None);
                    assert_eq!(watched.server.state(), HomeServerState::Up);
                }
                assert!(watched.probes.len() > 15);
                let stats = watched.server.health_stats();
                assert_eq!(stats.total_successes(), 0, "each check still failed");
                assert!(stats.total_failures() > 15);
                assert!(!stats.evidence().reply_seen, "no reply to a request");
            }
        }

        /// A silent server goes Down at the timeout of its last allowed probe
        /// (here the second, sent after 28 to 32 s).
        #[tokio::test(start_paused = true)]
        async fn a_silent_server_goes_down_and_comes_back_with_a_late_reply() {
            // Two, so that the watchdog does not close the connection first.
            let mut watched = Watched::start_with(HealthCheckConfig {
                failures_before_down: 2,
                ..Default::default()
            });
            let quiet = watched.run(Duration::from_secs(37), silent).await;
            assert_eq!(quiet, None);
            assert_eq!(watched.server.state(), HomeServerState::Up);
            assert_eq!(watched.run(Duration::from_secs(6), silent).await, None);
            assert_eq!(watched.server.state(), HomeServerState::Down);

            // The server recovers but needs 12 s: the reply is seen in one round
            // and counts at the end of the next one.
            watched.link.reconnect();
            let reset = watched.run(Duration::from_secs(80), after_12_s).await;
            assert_eq!(reset, None);
            assert_eq!(watched.server.state(), HomeServerState::Up);
            assert_eq!(watched.server.health_stats().total_successes(), 0);
        }

        /// One failed check is enough here, so the state changes in each round.
        #[tokio::test(start_paused = true)]
        async fn with_a_threshold_of_1_a_late_server_is_down_every_other_round() {
            let mut watched = Watched::start_with(HealthCheckConfig {
                failures_before_down: 1,
                ..Default::default()
            });
            let mut states = Vec::new();
            for _ in 0..6 {
                let checks = watched.server.health_stats().total_checks();
                while watched.server.health_stats().total_checks() == checks {
                    let reset = watched.run(Duration::from_millis(500), after_12_s).await;
                    assert_eq!(reset, None);
                }
                states.push(watched.server.state());
            }
            use HomeServerState::{Down, Up};
            assert_eq!(states, [Down, Up, Down, Up, Down, Up]);
        }

        /// Neither a forged reply after the timeout nor one that comes while the
        /// next probe waits is a sign of life. A new connection each time, so
        /// that only the count for Down is looked at.
        #[tokio::test(start_paused = true)]
        async fn a_forged_late_reply_is_no_sign_of_life() {
            fn forged(request: &Packet, seconds: u64) -> Vec<(Duration, Vec<u8>)> {
                let reply = signed_reply(request, Code::AccessAccept, 0, b"other");
                vec![(Duration::from_secs(seconds), reply)]
            }
            for answer in [(|r| forged(r, 12)) as Answer, |r| forged(r, 35)] {
                let mut watched = Watched::start();
                let end = time::Instant::now() + Duration::from_secs(76);
                while time::Instant::now() < end {
                    let left = end - time::Instant::now();
                    if watched.run(left, answer).await.is_some() {
                        watched.due.clear();
                        watched.link.reconnect();
                    }
                }
                assert_eq!(watched.server.state(), HomeServerState::Down);
                assert!(!watched.server.health_stats().evidence().reply_since_down);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_probe_counts_as_failed_at_the_timeout_not_at_the_next_round() {
            let mut watched = Watched::start();
            assert_eq!(watched.run(Duration::from_secs(9), silent).await, None);
            assert_eq!(watched.server.health_stats().total_failures(), 0);
            assert_eq!(watched.run(Duration::from_secs(2), silent).await, None);
            assert_eq!(watched.server.health_stats().total_failures(), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn a_reply_to_an_earlier_probe_feeds_the_watchdog() {
            // 35 s: while the next probe waits for its own reply.
            let mut watched = Watched::start();
            let reset = watched
                .run(10 * MINUTE, |request| {
                    vec![(Duration::from_secs(35), probe_reply(request))]
                })
                .await;
            assert_eq!(reset, None);
            assert!(watched.probes.len() > 15);
        }

        #[tokio::test(start_paused = true)]
        async fn a_late_reply_that_fails_verification_closes_the_connection() {
            let mut watched = Watched::start();
            let (at, generation, reason) = watched
                .run(10 * MINUTE, |request| {
                    let forged = signed_reply(request, Code::AccessAccept, 0, b"other");
                    vec![(Duration::from_secs(12), forged)]
                })
                .await
                .expect("a reset");
            assert_eq!(at.as_secs(), 12);
            assert_eq!(generation, 1);
            assert!(reason.contains("Response Authenticator"), "{reason}");
        }

        #[tokio::test(start_paused = true)]
        async fn a_new_connection_gets_its_own_two_intervals() {
            let mut watched = Watched::start();
            assert_eq!(watched.run(Duration::from_secs(45), silent).await, None);
            assert_eq!(watched.probes.len(), 2);
            watched.link.reconnect();
            let (at, generation, _) = watched.run(10 * MINUTE, silent).await.expect("a reset");
            assert_eq!(generation, 2);
            assert_eq!(watched.probes.len(), 4);
            let since_first = at - watched.probes[2];
            let bounds = Duration::from_secs(56)..Duration::from_secs(65);
            assert!(bounds.contains(&since_first), "{since_first:?}");
        }

        #[test]
        fn a_frame_counts_only_for_its_own_connection() {
            let stats = HealthCheckStats::new();
            assert_eq!(stats.watchdog_expired(1), 0, "nothing sent yet");
            stats.watchdog_sent(2);
            assert_eq!(stats.watchdog_expired(2), 1);
            stats.record_link_frame(1);
            assert_eq!(stats.watchdog_expired(2), 2, "a frame of connection 1");
            stats.record_link_frame(2);
            assert_eq!(stats.watchdog_expired(2), 0);
        }
    }
}
