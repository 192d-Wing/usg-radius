//! RadSec listener: RADIUS over mutually-authenticated TLS 1.3 (RFC 6614).
//!
//! This is the FIPS-posture transport from the authenticator SERVER-CONTRACT
//! (G-1). Compared to UDP RADIUS it replaces the spoofable shared-secret +
//! source-IP trust with a TLS layer:
//!
//! - **TLS 1.3 only, ML-KEM-1024-only key exchange** (FIPS 203), via the shared
//!   [`usg_fips_tls`] provider. The negotiated parameters are re-checked against
//!   the allow-list after the handshake and the connection is dropped if anything
//!   falls outside it (fail closed).
//! - **Mutual TLS:** the NAS presents a client certificate verified against the
//!   configured CA; that cert identity is the server's authenticated notion of
//!   "which switch".
//! - Inside the tunnel the bytes are **standard RADIUS**, delimited by the RADIUS
//!   `Length` header field, processed by the same pipeline as UDP. Per RFC 6614
//!   §2.3 the RADIUS Authenticator/Message-Authenticator math uses the fixed
//!   shared secret `"radsec"`; the real transport security is TLS.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use radius_proto::{
    Code, Packet, PacketError, calculate_accounting_request_authenticator,
    verify_response_authenticator,
};
use rustls::pki_types::CertificateDer;
use rustls::version::TLS13;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::audit::{AUDIT_SAMPLE_WINDOW, EventSampler, IdentitySource, Sample, bounded_identity};
use crate::cache::RequestCache;
use crate::coa::{CoaError, CoaJob, NasRegistry, Origin, error_causes};
use crate::config::{Config, RadSecConfig};
use crate::log_escape::LogEscaped;
use crate::radsec_frame::{FrameError, RADIUS_MAX_LEN, take_frame};
use crate::ratelimit::{
    RADSEC_CLOSED_ACCOUNTING_NOT_STORED, RADSEC_CLOSED_IDLE, RADSEC_CLOSED_PROTOCOL_FAULT,
    RADSEC_CLOSED_WRITE_TIMEOUT, RADSEC_FRAMES_DELAYED, RADSEC_HANDSHAKE_FIPS_PARAMS,
    RADSEC_HANDSHAKE_NO_CLIENT_CERT, RADSEC_HANDSHAKE_TIMEOUTS, RADSEC_HANDSHAKE_TLS_ERRORS,
    RateLimitDecision, RateLimiter, SWEEP_INTERVAL,
};
use crate::server::{
    DropReason, MessageAuthenticatorCheck, PortRole, RadiusServer, ServerConfig, ServerError,
    check_message_authenticator, record_drop,
};

/// RFC 6614 §2.3 fixed secret, shared with the outbound proxy link.
pub(crate) use crate::radsec_frame::RADSEC_SECRET;

/// Default time a peer has from TCP accept to a completed TLS handshake
/// (`radsec_handshake_timeout_secs`). Without it a peer could hold its
/// connection slots in half-open handshakes indefinitely. CRL/OCSP fetches
/// for the NAS certificate run inside the handshake (5 s each by default),
/// so the default leaves room for several.
pub const RADSEC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default post-handshake idle timeout (`radsec_idle_timeout_secs`): a
/// connection with no inbound frame for this long is closed, so a peer that
/// vanished without FIN/RST does not hold its slots for ever. RFC 6613
/// §2.6.7: implementations SHOULD implement configurable idle timeouts. It is
/// well above RFC 3539's watchdog interval (Twinit, 30 s), so a live NAS
/// running the RFC 6613 §2.6 Status-Server watchdog is never closed by it.
pub const RADSEC_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default cap on concurrent RadSec connections across all peers
/// (`radsec_max_connections`), counted from accept.
pub const RADSEC_MAX_CONNECTIONS: usize = 4096;

/// Longest one request frame waits for a rate-limit token before the
/// connection is closed. While a frame waits the connection is not read, so
/// TCP flow control slows the peer instead of a request being lost.
pub const RADSEC_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_secs(5);

/// Longest one write to the peer (a response, or a server-originated
/// CoA/Disconnect request) may take, including the flush, before the
/// connection is closed. A peer that stops reading (a zero TCP window) would
/// otherwise block the write for ever: zero-window probes keep the socket
/// alive, and the idle timeout is not polled while a write is pending. A
/// reading peer drains one RADIUS frame (at most 4096 octets) far faster.
pub const RADSEC_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest a close waits for the peer to take what is still to be written and
/// the TLS close_notify. Only a peer that does not read uses it up; its
/// connection slots are held for that long.
const CLOSE_NOTIFY_TIMEOUT: Duration = Duration::from_secs(1);

/// Extra time a connection is held open past a CoA/Disconnect caller's own
/// timeout, so the caller sees `CoaError::Timeout` (not `ConnectionClosed`)
/// when the NAS stays silent.
const COA_REPLY_GRACE: Duration = Duration::from_secs(1);

/// Event-Timestamp (RFC 2869 §5.3).
const EVENT_TIMESTAMP: u8 = 55;

/// How far the Event-Timestamp of a CoA/Disconnect reply may be from this
/// server's clock, in seconds, either way. RFC 5176 §6.3: 300 "should be
/// adequate in many circumstances".
const EVENT_TIMESTAMP_WINDOW_SECS: u64 = 300;

/// Shortest backpressure sleep, so a contended token cannot make the wait
/// loop spin.
const MIN_BACKPRESSURE_SLEEP: Duration = Duration::from_millis(1);

/// Back-off after a failed `accept()` (for example `EMFILE`).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Samplers for log lines a peer or the OS could otherwise repeat without
/// bound: one line per window, carrying the number suppressed.
static ACCEPT_ERROR_LOG: EventSampler = EventSampler::new();
static COA_REPLY_UNSOLICITED_LOG: EventSampler = EventSampler::new();
static WRITE_TIMEOUT_LOG: EventSampler = EventSampler::new();

/// How many NASes [`CloseLog`] tells apart.
const CLOSE_LOG_MAX_NAMES: usize = 1024;

/// Samples the lines about connections closed for a protocol fault, for each
/// NAS by itself: a faulty NAS that reconnects in a loop gets one line per
/// [`AUDIT_SAMPLE_WINDOW`] and does not hide the line of another. The counter
/// has every close.
///
/// A NAS without a close in the last window is forgotten when its place is
/// needed. While [`CLOSE_LOG_MAX_NAMES`] others had one, further NASes share
/// one line per window.
#[derive(Debug, Default)]
struct CloseLog {
    /// By NAS name: the last close, and the sampler.
    names: Mutex<HashMap<String, (Instant, EventSampler)>>,
    others: EventSampler,
}

impl CloseLog {
    fn sample(&self, nas: &str, now: Instant) -> Sample {
        // Names come from certificates and can be long.
        let nas = bounded_identity(nas);
        // As in `EventSampler`: a poisoned lock never loses the event.
        let Ok(mut names) = self.names.lock() else {
            return Sample::Emit { suppressed: 0 };
        };
        if names.len() >= CLOSE_LOG_MAX_NAMES && !names.contains_key(&nas) {
            names.retain(|_, (last, _)| now.saturating_duration_since(*last) < AUDIT_SAMPLE_WINDOW);
            if names.len() >= CLOSE_LOG_MAX_NAMES {
                return self.others.sample_at(now);
            }
        }
        let (last, sampler) = names
            .entry(nas)
            .or_insert_with(|| (now, EventSampler::new()));
        *last = now;
        sampler.sample_at(now)
    }
}

/// Connection bounds of the RadSec listener, from the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RadSecLimits {
    /// TCP accept to completed TLS handshake.
    pub(crate) handshake_timeout: Duration,
    /// Longest gap between inbound frames on an established connection.
    pub(crate) idle_timeout: Duration,
    /// Concurrent connections across all peers.
    pub(crate) max_connections: usize,
    /// Longest wait for a rate-limit token for one frame.
    pub(crate) backpressure_max_wait: Duration,
    /// Longest time one write (and flush) to the peer may take.
    pub(crate) write_timeout: Duration,
}

impl RadSecLimits {
    /// The configured bounds, or the defaults for keys that are absent (or
    /// for a library caller with no `Config`). Zero is raised to the minimum
    /// (config load already rejects it).
    pub(crate) fn from_config(config: Option<&Config>) -> Self {
        let secs = |v: Option<u64>, default: Duration| {
            v.map_or(default, |s| Duration::from_secs(s.max(1)))
        };
        RadSecLimits {
            handshake_timeout: secs(
                config.and_then(|c| c.radsec_handshake_timeout_secs),
                RADSEC_HANDSHAKE_TIMEOUT,
            ),
            idle_timeout: secs(
                config.and_then(|c| c.radsec_idle_timeout_secs),
                RADSEC_IDLE_TIMEOUT,
            ),
            max_connections: config
                .and_then(|c| c.radsec_max_connections)
                .unwrap_or(RADSEC_MAX_CONNECTIONS)
                .clamp(1, Semaphore::MAX_PERMITS),
            backpressure_max_wait: RADSEC_BACKPRESSURE_MAX_WAIT,
            write_timeout: RADSEC_WRITE_TIMEOUT,
        }
    }
}

/// `now + d`, saturating far in the future instead of overflowing.
fn deadline_after(d: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(d)
        .unwrap_or_else(|| now + Duration::from_secs(86_400 * 365))
}

/// Errors from the RadSec listener.
#[derive(Debug, thiserror::Error)]
pub enum RadSecError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("certificate/key PEM error: {0}")]
    Pem(#[from] crate::tls_certs::PemError),
    #[error("client CA bundle error: {0}")]
    RootStore(#[from] crate::tls_certs::RootStoreError),
    #[error("client certificate verifier: {0}")]
    ClientVerifier(#[from] crate::client_verifier::ClientVerifierError),
    #[error("invalid listen address {0:?}: {1}")]
    BadListenAddr(String, std::net::AddrParseError),
    #[error(
        "negotiated TLS parameters outside the FIPS/PQ allow-list: {0} \
         (RadSec requires TLS 1.3 + AES-256-GCM-SHA384 + ML-KEM-1024)"
    )]
    DisallowedParameters(usg_fips_tls::error::FipsError),
    #[error("peer presented no client certificate (mTLS required)")]
    NoClientCert,
    #[error("TLS handshake did not complete within {0:?}")]
    HandshakeTimeout(Duration),
    #[error("no inbound frame within the idle timeout {0:?}; connection closed")]
    IdleTimeout(Duration),
    #[error("a write to the peer did not complete within {0:?}; connection closed")]
    WriteTimeout(Duration),
    #[error("request not admitted by the rate limiter ({0}); connection closed")]
    RateLimitClose(&'static str),
    #[error("accounting record not stored; connection closed so the NAS resends it")]
    AccountingNotStored,
    #[error("{0}")]
    Frame(#[from] FrameError),
    /// The name of the check that a packet from the peer failed.
    #[error("{0} check failed")]
    ProtocolFault(&'static str),
}

/// Build the rustls `ServerConfig` for the RadSec listener: the ML-KEM-1024-only
/// FIPS provider, TLS 1.3 only, server cert, and a required client-cert verifier
/// (mTLS) against the configured NAS CA bundle. No session is resumed, so the
/// NAS certificate is verified on every connection.
pub fn build_server_config(cfg: &RadSecConfig) -> Result<Arc<rustls::ServerConfig>, RadSecError> {
    let provider = usg_fips_tls::provider::fips_provider_arc();

    let certs = crate::tls_certs::load_cert_chain(&cfg.cert_path)?;
    let key = crate::tls_certs::load_private_key(&cfg.key_path)?;

    // RadSec is always mutually authenticated: require + verify a NAS client cert,
    // with CRL/OCSP revocation checking when `radsec.revocation` is configured.
    let verifier = crate::client_verifier::build_client_verifier(
        &cfg.client_ca_path,
        Some(provider.clone()),
        cfg.revocation.as_ref(),
    )?;
    if verifier.checks_revocation() {
        info!("RadSec: NAS client certificates are checked for revocation");
    }
    let verifier = verifier.into_arc();

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key.clone_key())?;
    crate::tls_certs::disable_resumption(&mut config);

    Ok(Arc::new(config))
}

/// Run the RadSec listener until the process is shut down. Binds TCP and accepts
/// one long-lived TLS connection per NAS, dispatching each framed RADIUS packet
/// into the shared request pipeline.
pub async fn run(
    cfg: RadSecConfig,
    server_config: Arc<ServerConfig>,
    registry: Arc<NasRegistry>,
) -> Result<(), RadSecError> {
    let tls_config = build_server_config(&cfg)?;
    let acceptor = TlsAcceptor::from(tls_config);

    let ip: IpAddr = cfg
        .listen_address
        .parse()
        .map_err(|e| RadSecError::BadListenAddr(cfg.listen_address.clone(), e))?;
    let bind_addr = SocketAddr::new(ip, cfg.listen_port);

    let listener = TcpListener::bind(bind_addr).await?;
    info!("RadSec listening on {bind_addr} (RFC 6614, TLS 1.3, ML-KEM-1024-only, mTLS)");

    serve(listener, acceptor, server_config, registry).await
}

/// Accept loop over an already-bound listener. Split out from [`run`] so tests
/// can drive it on an ephemeral port with an injected acceptor (it also stands
/// in as the RadSec home server in the outbound-link tests).
pub(crate) async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    server_config: Arc<ServerConfig>,
    registry: Arc<NasRegistry>,
) -> Result<(), RadSecError> {
    let limits = RadSecLimits::from_config(server_config.config.as_deref());
    serve_with(listener, acceptor, server_config, registry, limits).await
}

/// What the connections of one listener share.
struct Shared {
    acceptor: TlsAcceptor,
    server_config: Arc<ServerConfig>,
    registry: Arc<NasRegistry>,
    limits: RadSecLimits,
    close_log: CloseLog,
}

/// [`serve`] with explicit connection bounds (tests shorten them).
async fn serve_with(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    server_config: Arc<ServerConfig>,
    registry: Arc<NasRegistry>,
    limits: RadSecLimits,
) -> Result<(), RadSecError> {
    let _sweeper = server_config.rate_limiter.spawn_sweeper(SWEEP_INTERVAL);
    let connections = Arc::new(Semaphore::new(limits.max_connections));
    let shared = Arc::new(Shared {
        acceptor,
        server_config: Arc::clone(&server_config),
        registry,
        limits,
        close_log: CloseLog::default(),
    });
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Transient (EMFILE/ENFILE, ECONNABORTED, ...): ending the
                // listener would take RADIUS down for every NAS. Back off so
                // a persistent error cannot spin.
                if let Sample::Emit { suppressed } = ACCEPT_ERROR_LOG.sample() {
                    warn!(suppressed, "RadSec accept failed: {e}; retrying");
                }
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let peer_ip = peer.ip().to_canonical();

        // Connection caps, both taken before any TLS byte is read: the
        // global `radsec_max_connections`, then the per-peer-IP
        // `max_concurrent_connections` (RFC 6613 §2.6.7: configurable
        // connection limits). Refusal is a plain TCP close: no RADIUS has
        // been exchanged, so RFC 6614 / RFC 6613 place no obligation on it.
        let Ok(global_slot) = Arc::clone(&connections).try_acquire_owned() else {
            record_drop(
                &server_config,
                DropReason::RadSecGlobalConnectionLimit,
                peer_ip,
                None,
            )
            .await;
            drop(stream);
            continue;
        };
        let Some(conn_slot) = server_config.rate_limiter.try_acquire_connection(peer_ip) else {
            record_drop(
                &server_config,
                DropReason::RadSecConnectionLimit,
                peer_ip,
                None,
            )
            .await;
            drop(stream);
            continue;
        };

        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            // Held through the handshake and the whole connection; released
            // on every exit (EOF, I/O or TLS error, timeout, FIPS-parameter
            // rejection, rate-limit or idle close, panic).
            let _global_slot = global_slot;
            let _conn_slot = conn_slot;
            if let Err(e) = handle_connection(stream, peer, &shared).await {
                debug!(
                    "RadSec connection from {peer} ended: {}",
                    LogEscaped(&e.to_string())
                );
            }
        });
    }
}

/// Terminate TLS for one NAS connection, serve it if the NAS is acceptable
/// ([`peer_identity`], [`serve_nas`]), and close it.
async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
) -> Result<(), RadSecError> {
    let limit = shared.limits.handshake_timeout;
    let mut tls = match tokio::time::timeout(limit, shared.acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            RADSEC_HANDSHAKE_TLS_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(e.into());
        }
        Err(_) => {
            RADSEC_HANDSHAKE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
            return Err(RadSecError::HandshakeTimeout(limit));
        }
    };

    let served = match peer_identity(tls.get_ref().1, peer) {
        Ok(nas_id) => serve_nas(&mut tls, peer, nas_id, shared).await,
        Err(e) => Err(e),
    };
    // By now the callers of pending requests have their answer, the cache is
    // purged and the NAS is deregistered; only the connection slots wait.
    close_tls(&mut tls, peer).await;
    served
}

/// The NAS's authenticated identity, its certificate's CN, which is the CoA
/// registry key. Fails closed on anything outside the FIPS/PQ allow-list, and
/// requires the client certificate.
fn peer_identity(conn: &rustls::ServerConnection, peer: SocketAddr) -> Result<String, RadSecError> {
    usg_fips_tls::params::enforce_fips_parameters(
        conn.protocol_version(),
        conn.negotiated_cipher_suite().map(|s| s.suite()),
        conn.negotiated_key_exchange_group().map(|g| g.name()),
    )
    .map_err(|e| {
        RADSEC_HANDSHAKE_FIPS_PARAMS.fetch_add(1, Ordering::Relaxed);
        RadSecError::DisallowedParameters(e)
    })?;

    let Some(leaf) = conn.peer_certificates().and_then(<[_]>::first) else {
        RADSEC_HANDSHAKE_NO_CLIENT_CERT.fetch_add(1, Ordering::Relaxed);
        return Err(RadSecError::NoClientCert);
    };
    Ok(nas_identity(leaf, peer))
}

/// RFC 8446 §6.1: send close_notify before closing the write side, so that the
/// NAS can tell this close from a truncated stream. Best effort, for at most
/// [`CLOSE_NOTIFY_TIMEOUT`]: the connection ends either way.
async fn close_tls(tls: &mut (impl AsyncWrite + Unpin), peer: SocketAddr) {
    match tokio::time::timeout(CLOSE_NOTIFY_TIMEOUT, tls.shutdown()).await {
        Ok(Ok(())) => {}
        // Usual if the peer has closed first.
        Ok(Err(e)) => debug!("RadSec: no close_notify sent to {peer}: {e}"),
        Err(_) => debug!("RadSec: {peer} did not take the close_notify in time"),
    }
}

/// Register a NAS for CoA/Disconnect and serve it ([`serve_frames`]) until the
/// connection is to be closed. A close for a protocol fault is counted and
/// logged here.
async fn serve_nas(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    nas_id: String,
    shared: &Shared,
) -> Result<(), RadSecError> {
    debug!(
        "RadSec connection from {peer} established as NAS '{}' (mTLS verified)",
        LogEscaped(&nas_id)
    );

    // Channel for server-originated CoA/Disconnect jobs; registered under the NAS
    // identity so a trigger can reach this connection. The guard deregisters on
    // return.
    let (coa_tx, coa_rx) = tokio::sync::mpsc::channel::<CoaJob>(32);
    let _guard = shared.registry.register(nas_id.clone(), coa_tx);

    let served = serve_frames(tls, peer, &shared.server_config, coa_rx, &shared.limits).await;
    // The text names the check and has nothing from the packet but a bad
    // Length.
    if let Err(fault @ (RadSecError::ProtocolFault(_) | RadSecError::Frame(_))) = &served {
        RADSEC_CLOSED_PROTOCOL_FAULT.fetch_add(1, Ordering::Relaxed);
        if let Sample::Emit { suppressed } = shared.close_log.sample(&nas_id, Instant::now()) {
            warn!(
                suppressed,
                nas = ?LogEscaped(&nas_id),
                %peer,
                %fault,
                "RadSec connection closed: protocol fault (RFC 6613 §2.6.4)"
            );
        }
    }
    served
}

/// Serve an established connection bidirectionally until it ends: inbound NAS
/// requests are processed and answered, while server-originated CoA/Disconnect
/// requests from `coa_rx` are written out and their ACK/NAK routed back to the
/// caller.
async fn serve_frames(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    server_config: &Arc<ServerConfig>,
    mut coa_rx: tokio::sync::mpsc::Receiver<CoaJob>,
    limits: &RadSecLimits,
) -> Result<(), RadSecError> {
    // Admission is the mTLS handshake (a valid NAS client cert) plus the
    // global and per-peer-IP connection slots taken at accept. Inside the
    // tunnel every request frame is also rate limited per peer IP and
    // globally, with TCP backpressure (see `dispatch_inbound`), so an
    // authenticated but misbehaving NAS cannot flood the pipeline. TCP peer
    // addresses cannot be blind-spoofed once the handshake has completed.
    let peer_ip = peer.ip().to_canonical();

    let (mut rd, mut wr) = tokio::io::split(tls);

    // Purges this connection's cache entries when the function returns, on
    // every path, once a request frame has been seen (see `CachePurge`).
    let mut purge = CachePurge::new(server_config, peer);

    let mut sent = SentRequests::default();
    let mut next_id: u8 = 0;

    // Accumulating read buffer: `read_buf` is cancel-safe in `select!` (unlike
    // `read_exact`), so a CoA job firing mid-read never corrupts the stream.
    let mut buf: Vec<u8> = Vec::with_capacity(RADIUS_MAX_LEN);

    // RFC 6613 §2.6.7 idle timeout: reset by every complete inbound frame
    // (requests, watchdogs and CoA replies alike), not by partial bytes, so
    // a peer cannot keep a slot by trickling one octet at a time. On expiry
    // the function returns: `sent` and `coa_rx` are dropped with it, so
    // every outstanding or queued server-originated request resolves to
    // `CoaError::ConnectionClosed`.
    //
    // A connection is not idle while a CoA/Disconnect we wrote may still be
    // answered: `coa_hold` is the latest caller deadline (plus a grace) of
    // any written request, and the idle deadline never falls before it.
    // RFC 5176 §2.3: the ACK/NAK reports the outcome of a request the NAS
    // may already have executed, and over RadSec only the NAS can reopen
    // the connection (RFC 6614 §2.1), so closing early loses that outcome.
    // The hold is bounded by the caller's own timeout, which the peer
    // cannot extend, so the idle close still fires.
    let idle = tokio::time::sleep(limits.idle_timeout);
    tokio::pin!(idle);
    let mut coa_hold = tokio::time::Instant::now();

    loop {
        // Drain every complete frame already buffered before awaiting more I/O.
        let mut got_frame = false;
        while let Some(frame) = take_frame(&mut buf)? {
            got_frame = true;
            if !is_coa_reply(&frame) {
                purge.arm();
            }
            dispatch_inbound(
                &frame,
                peer,
                peer_ip,
                server_config,
                &mut wr,
                &mut sent,
                limits,
            )
            .await?;
        }
        if got_frame {
            idle.as_mut()
                .reset(deadline_after(limits.idle_timeout).max(coa_hold));
        }

        tokio::select! {
            read = rd.read_buf(&mut buf) => {
                if read? == 0 {
                    return Ok(()); // clean EOF
                }
            }
            Some(job) = coa_rx.recv() => {
                let caller_timeout = job.timeout;
                if send_coa(job, &mut wr, &mut sent, &mut next_id, limits.write_timeout).await? {
                    coa_hold = coa_hold
                        .max(deadline_after(caller_timeout.saturating_add(COA_REPLY_GRACE)));
                    let deadline = idle.deadline().max(coa_hold);
                    idle.as_mut().reset(deadline);
                }
            }
            () = &mut idle => {
                RADSEC_CLOSED_IDLE.fetch_add(1, Ordering::Relaxed);
                return Err(RadSecError::IdleTimeout(limits.idle_timeout));
            }
        }
    }
}

/// RFC 6613 §2.6.1: "If a TCP connection is broken or closed, any cached
/// RADIUS response packets ... associated with that connection MUST be
/// discarded." Dropped when `serve_frames` returns (or unwinds), and
/// purges the peer's entries only if a request frame, which may have been
/// admitted into the request cache, was seen. A connection that failed the
/// handshake or carried only CoA/Disconnect replies never touched the
/// cache, so it does not pay for a full-cache scan (SEC-011). Requests are
/// processed inline, so none is still in progress when this runs.
struct CachePurge {
    cache: Arc<RequestCache>,
    peer: SocketAddr,
    armed: bool,
}

impl CachePurge {
    fn new(server_config: &ServerConfig, peer: SocketAddr) -> Self {
        Self {
            cache: Arc::clone(&server_config.request_cache),
            peer,
            armed: false,
        }
    }

    fn arm(&mut self) {
        self.armed = true;
    }
}

impl Drop for CachePurge {
    fn drop(&mut self) {
        if self.armed {
            self.cache.purge_source(self.peer);
        }
    }
}

/// Whether `frame` answers one of our CoA/Disconnect requests (RFC 5176
/// §2.3), rather than being a request from the NAS.
fn is_coa_reply(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied().and_then(Code::from_u8),
        Some(Code::CoaAck | Code::CoaNak | Code::DisconnectAck | Code::DisconnectNak)
    )
}

/// A server-originated request awaiting its ACK/NAK: where to deliver the
/// outcome, what its reply is checked against (RFC 5176 §2.3), and what the
/// log says about it.
struct Pending {
    reply: oneshot::Sender<Result<Packet, CoaError>>,
    request_code: Code,
    request_authenticator: [u8; 16],
    nas: String,
    origin: Origin,
    /// A reply to it was discarded and that is in the log.
    discard_logged: bool,
}

/// The server-originated requests of one connection, by RADIUS Identifier.
#[derive(Default)]
struct SentRequests {
    /// The latest request with each Identifier, until it is answered.
    pending: HashMap<u8, Pending>,
    /// The request that the pending or last answered one replaced, if its
    /// caller had given up before an answer came. Kept so that a NAS that
    /// answers it after all is not taken for one that forges replies. At most
    /// one for each Identifier, so an older one is forgotten.
    replaced: HashMap<u8, Pending>,
}

impl SentRequests {
    /// The table with the request that `reply` is checked against: the
    /// replaced one only if the reply verifies for it and not for the pending
    /// one.
    fn table_for(&mut self, reply: &Packet) -> &mut HashMap<u8, Pending> {
        let verifies = |table: &HashMap<u8, Pending>| {
            table.get(&reply.identifier).is_some_and(|request| {
                verify_response_authenticator(reply, &request.request_authenticator, RADSEC_SECRET)
            })
        };
        if !verifies(&self.pending) && verifies(&self.replaced) {
            &mut self.replaced
        } else {
            &mut self.pending
        }
    }
}

/// Why a CoA/Disconnect reply was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum CoaReplyFault {
    #[error("wrong Response Authenticator")]
    ResponseAuthenticator,
    #[error("wrong, malformed or repeated Message-Authenticator")]
    MessageAuthenticator,
    #[error("it does not answer the kind of request that was sent")]
    WrongFamily,
    #[error(
        "malformed Event-Timestamp, or more than {EVENT_TIMESTAMP_WINDOW_SECS} s from this \
         server's clock"
    )]
    EventTimestamp,
}

impl CoaReplyFault {
    /// The failed check, if it is one for which RFC 6613 §2.6.4 has the
    /// connection closed. The other two are faults of an authentic reply.
    fn closes_connection(self) -> Option<&'static str> {
        match self {
            Self::ResponseAuthenticator => Some("Response Authenticator of a CoA/Disconnect reply"),
            Self::MessageAuthenticator => Some("Message-Authenticator of a CoA/Disconnect reply"),
            Self::WrongFamily | Self::EventTimestamp => None,
        }
    }
}

/// Check a reply to `pending`, received at `now` (seconds since 1970): first
/// that it is authentic, then that it is an answer to this request.
fn accept_coa_reply(packet: &Packet, pending: &Pending, now: u64) -> Result<(), CoaReplyFault> {
    // Checked even over TLS: a misconfigured NAS must not be believed.
    let request_authenticator = &pending.request_authenticator;
    if !verify_response_authenticator(packet, request_authenticator, RADSEC_SECRET) {
        return Err(CoaReplyFault::ResponseAuthenticator);
    }
    // RFC 5176 §3.4: optional, but MUST be right if present.
    match check_message_authenticator(packet, request_authenticator, RADSEC_SECRET) {
        Ok(MessageAuthenticatorCheck::Absent | MessageAuthenticatorCheck::Valid) => {}
        Ok(MessageAuthenticatorCheck::Invalid) | Err(_) => {
            return Err(CoaReplyFault::MessageAuthenticator);
        }
    }
    // RFC 5176 §2.1, §2.2: a CoA-ACK says nothing about a Disconnect-Request.
    let expected = match pending.request_code {
        Code::DisconnectRequest => [Code::DisconnectAck, Code::DisconnectNak],
        _ => [Code::CoaAck, Code::CoaNak],
    };
    if !expected.contains(&packet.code) {
        return Err(CoaReplyFault::WrongFamily);
    }
    // RFC 5176 §6.3: optional, but MUST be current if present.
    let current = packet
        .attributes
        .iter()
        .filter(|a| a.attr_type == EVENT_TIMESTAMP)
        .all(|a| {
            a.as_integer()
                .is_ok_and(|sent| now.abs_diff(sent.into()) <= EVENT_TIMESTAMP_WINDOW_SECS)
        });
    if !current {
        return Err(CoaReplyFault::EventTimestamp);
    }
    Ok(())
}

/// Hand a CoA/Disconnect ACK/NAK to the caller that waits for it. A reply that
/// is not acceptable is discarded (RFC 5176 §3.4, §6.3: silently). If it is
/// authentic, the request stays pending, so that the right reply can follow.
///
/// These codes bypass the rate limit, so log lines are bounded in another way:
/// one for the discarded replies to a request, and a sampled one for replies
/// without a request. An accepted reply is always logged, once per request sent.
///
/// A slow NAS can answer a request after a later one has taken its Identifier.
/// Such a reply verifies under the Request Authenticator of the replaced
/// request ([`SentRequests`]). It is logged as late, for that request, and the
/// pending one goes on waiting: RFC 6613 §2.6.4 lets the connection stay open
/// for a reply that matches no outstanding request.
///
/// # Errors
/// [`RadSecError::ProtocolFault`], which closes the connection, for a reply
/// that cannot be decoded or whose authenticators are wrong. The callers of all
/// pending requests then get [`CoaError::ConnectionClosed`].
fn resolve_coa_reply(
    frame: &[u8],
    peer: SocketAddr,
    sent: &mut SentRequests,
) -> Result<(), RadSecError> {
    // `is_coa_reply` knows the code and `take_frame` the length, so only the
    // attributes can be wrong.
    let packet = Packet::decode(frame)
        .map_err(|_| RadSecError::ProtocolFault("attribute Length of a CoA/Disconnect reply"))?;
    let (code, id) = (packet.code, packet.identifier);
    let table = sent.table_for(&packet);
    let Some(request) = table.get_mut(&id) else {
        // RFC 6613 §2.6.4: the connection MAY remain open.
        if let Sample::Emit { suppressed } = COA_REPLY_UNSOLICITED_LOG.sample() {
            debug!(
                suppressed,
                "RadSec: unsolicited {code:?} (id {id}) from {peer} with no pending request"
            );
        }
        return Ok(());
    };
    // A clock before 1970 reads as 0, at which no real timestamp is current.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Err(fault) = accept_coa_reply(&packet, request, now) {
        if let Some(check) = fault.closes_connection() {
            return Err(RadSecError::ProtocolFault(check));
        }
        if !request.discard_logged {
            request.discard_logged = true;
            warn!(
                request_id = request.origin.request_id,
                nas = ?LogEscaped(&request.nas),
                ?code,
                identifier = id,
                %fault,
                "CoA/Disconnect reply discarded"
            );
        }
        return Ok(());
    }
    if let Some(p) = table.remove(&id) {
        log_coa_answer(&packet, &p);
        // An error means that the caller has stopped waiting. The outcome is
        // in the log.
        let _ = p.reply.send(Ok(packet));
    }
    Ok(())
}

/// Log a valid answer. This is done here and not by the caller, which may have
/// timed out (`late`) or be dropped before it reads the answer.
fn log_coa_answer(answer: &Packet, request: &Pending) {
    // RFC 5176 §3.5: the client SHOULD log the Error-Cause values.
    info!(
        request_id = request.origin.request_id,
        nas = ?LogEscaped(&request.nas),
        code = ?answer.code,
        identifier = answer.identifier,
        error_causes = ?error_causes(answer),
        late = request.reply.is_closed(),
        principal = LogEscaped::optional(request.origin.principal.as_deref()),
        identity_source = request.origin.identity_source.map(IdentitySource::as_str),
        forwarded_user = LogEscaped::optional(request.origin.forwarded_user.as_deref()),
        session = ?request.origin.session,
        "CoA/Disconnect answered by the NAS"
    );
}

/// The check that `frame` failed, if `error` is one for which RFC 6613 §2.6.4
/// has the connection closed.
///
/// A packet with an invalid code MAY leave it open, but only "after applying
/// the above rules", so its attributes are checked first. No other refusal
/// closes the connection: the NAS would send an accounting record with an
/// invalid attribute again on every new connection, for ever.
fn closing_fault(error: &ServerError, frame: &[u8]) -> Option<&'static str> {
    if !error.is_protocol_fault() {
        return None;
    }
    if let ServerError::AuthenticatorFailed(which) = error {
        return Some(which);
    }
    if matches!(error, ServerError::Undecodable(PacketError::InvalidCode(_))) {
        // The code hides the rest from `Packet::decode`: read it with a valid one.
        let mut readable = frame.to_vec();
        if let Some(code) = readable.first_mut() {
            *code = Code::AccessRequest.as_u8();
        }
        if Packet::decode(&readable).is_ok() {
            return None;
        }
    }
    Some("attribute Length")
}

/// Route one inbound frame: a CoA/Disconnect ACK/NAK goes to
/// [`resolve_coa_reply`]; anything else is admitted by the rate limiter
/// (waiting up to `limits.backpressure_max_wait`) and goes through the normal
/// request pipeline, and its response (if any) is written back within
/// `limits.write_timeout`. Returns an error, which closes the connection, when
/// a request cannot be admitted, the response cannot be written in time, or
/// the packet is one that RFC 6613 §2.6.4 does not tolerate ([`closing_fault`]).
///
/// TODO(gap): requests of one connection run one after another, so an EAP
/// request that waits for a slow OCSP responder or CRL server delays every
/// later request and CoA of the same connection (other connections are not
/// affected). That includes the replies to Status-Server watchdogs (RFC 6613
/// §2.6), without which a NAS may take the connection for dead and close it.
/// A closed connection is noticed only after the running request, although a
/// server should then stop processing it (RFC 6613 §2.6.1). Running them
/// concurrently needs an in-flight limit and new rules for back-pressure, the
/// RFC 6613 §2.6.1 close and `CachePurge`.
async fn dispatch_inbound(
    frame: &[u8],
    peer: SocketAddr,
    peer_ip: IpAddr,
    server_config: &Arc<ServerConfig>,
    wr: &mut (impl AsyncWriteExt + Unpin),
    sent: &mut SentRequests,
    limits: &RadSecLimits,
) -> Result<(), RadSecError> {
    if is_coa_reply(frame) {
        return resolve_coa_reply(frame, peer, sent);
    }

    // Request rate limit, per peer IP then global. CoA/Disconnect ACK/NAKs
    // above answer our own requests (at most 256 pending) and are exempt;
    // every request code, Status-Server included, is limited (RFC 6614 §2.1:
    // one port and connection carry every code, so no code is a bypass).
    //
    // An over-limit frame is not discarded on an open connection. RFC 6613
    // §2.6.1: a client MUST NOT retransmit a request over the same TCP
    // connection, nor on another one while the first is OKAY, so a request
    // silently discarded there is lost for good (and replies to admitted
    // requests keep the RFC 3539 watchdog from ever declaring the
    // connection down). Instead the frame waits for a token while this
    // connection is not read, so TCP flow control slows the peer
    // (backpressure). If it cannot be admitted within `max_wait`, or the
    // limiter cannot track a new source, the frame is discarded and the
    // connection closed: RFC 6613 §2.6.4 says implementations SHOULD treat
    // "silently discard" as "silently discard and close the connection",
    // and after the close §2.6.1 lets the NAS resend on a new connection.
    if let Err(decision) = admit_with_backpressure(
        &server_config.rate_limiter,
        peer_ip,
        limits.backpressure_max_wait,
    )
    .await
    {
        record_drop(
            server_config,
            DropReason::RadSecRateClose(decision),
            peer_ip,
            frame.get(1).copied(),
        )
        .await;
        return Err(RadSecError::RateLimitClose(decision.reason_label()));
    }

    // RFC 6614 §2.1: one TLS connection carries authentication, accounting
    // and Status-Server alike, so every code is admitted here.
    match RadiusServer::process_request(frame, peer, RADSEC_SECRET, PortRole::Any, server_config)
        .await
    {
        Ok(Some(response)) => write_frame(wr, &response, limits.write_timeout).await?,
        Ok(None) => {}
        // RFC 2866 §2: a record that could not be stored gets no
        // Accounting-Response, and recovery relies on the NAS resending it.
        // RFC 6613 §2.6.1: over TCP the NAS MUST NOT resend on this
        // connection, nor on another while this one is OKAY (other replies
        // and the RFC 3539 watchdog keep it so), so an unanswered request on
        // an open connection is lost for good. Close it, as the rate-limit
        // path above does; the cache entry was released, so the resend on a
        // new connection is processed again.
        Err(ServerError::AccountingNotStored) => {
            RADSEC_CLOSED_ACCOUNTING_NOT_STORED.fetch_add(1, Ordering::Relaxed);
            warn!("RadSec: accounting record not stored; closing the connection (RFC 6613 §2.6.1)");
            return Err(RadSecError::AccountingNotStored);
        }
        Err(e) => {
            if let Some(check) = closing_fault(&e, frame) {
                return Err(RadSecError::ProtocolFault(check));
            }
            warn!("RadSec request rejected: {}", LogEscaped(&e.to_string()));
        }
    }
    Ok(())
}

/// Admit one request from `ip`, sleeping until the limiter's next token (and
/// re-checking) while it is over its per-source or global rate. No DashMap
/// guard or limiter lock is held across the sleep: `check` and
/// `time_until_admissible` release both before they return. Returns the
/// denying decision if the frame cannot be admitted within `max_wait`, or at
/// once for [`RateLimitDecision::TrackerFull`] (waiting would not help).
async fn admit_with_backpressure(
    limiter: &RateLimiter,
    ip: IpAddr,
    max_wait: Duration,
) -> Result<(), RateLimitDecision> {
    let start = tokio::time::Instant::now();
    let mut delayed = false;
    loop {
        let decision = limiter.check(ip).await;
        match decision {
            RateLimitDecision::Allowed => {
                if delayed {
                    RADSEC_FRAMES_DELAYED.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(());
            }
            RateLimitDecision::TrackerFull => return Err(decision),
            RateLimitDecision::PerSource | RateLimitDecision::Global => {}
        }
        // `None`: no token will ever come (a zero burst), so fail closed now.
        let Some(wait) = limiter.time_until_admissible(ip).await else {
            return Err(decision);
        };
        let wait = wait.max(MIN_BACKPRESSURE_SLEEP);
        // Close now rather than sleep to a deadline already known to pass.
        if wait > max_wait.saturating_sub(start.elapsed()) {
            return Err(decision);
        }
        delayed = true;
        tokio::time::sleep(wait).await;
    }
}

/// Write one frame to the peer, closing the connection (an error) if the
/// write and flush do not complete within `timeout`. Dropping the timed-out
/// write leaves the TLS stream mid-record, so the connection cannot be
/// reused; every caller returns the error, which ends it.
async fn write_frame(
    wr: &mut (impl AsyncWriteExt + Unpin),
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), RadSecError> {
    let write = async {
        wr.write_all(bytes).await?;
        wr.flush().await
    };
    match tokio::time::timeout(timeout, write).await {
        Ok(result) => Ok(result?),
        Err(_) => {
            RADSEC_CLOSED_WRITE_TIMEOUT.fetch_add(1, Ordering::Relaxed);
            if let Sample::Emit { suppressed } = WRITE_TIMEOUT_LOG.sample() {
                warn!(
                    suppressed,
                    "RadSec: peer did not read a frame within {timeout:?}; closing connection"
                );
            }
            Err(RadSecError::WriteTimeout(timeout))
        }
    }
}

/// Write a server-originated CoA/Disconnect request: allocate a free Identifier,
/// compute the Request Authenticator (RFC 5176 §2.3), register the reply waiter,
/// and send it within `write_timeout`. Returns whether the request was
/// written (and so may be answered); if not, the caller is told why.
///
/// A request whose caller has stopped waiting is not sent: it may have waited
/// here behind slow work for longer than the caller's timeout, and by now match
/// a newer session. The caller can still stop waiting after that check, until
/// the last octet is written (at most `write_timeout`). The NAS then acts on a
/// request nobody waits for, as the text of [`CoaError::Timeout`] says, and its
/// answer is logged as late.
async fn send_coa(
    job: CoaJob,
    wr: &mut (impl AsyncWriteExt + Unpin),
    sent: &mut SentRequests,
    next_id: &mut u8,
    write_timeout: Duration,
) -> Result<bool, RadSecError> {
    let origin = job.request.origin().clone();
    if job.reply.is_closed() {
        log_coa_not_sent(&job.nas, &origin);
        return Ok(false);
    }
    let Some(id) = alloc_identifier(&sent.pending, next_id) else {
        warn!(
            request_id = origin.request_id,
            "RadSec: no free Identifier for CoA/Disconnect; request not sent"
        );
        // An error means that the caller has stopped waiting.
        let _ = job.reply.send(Err(CoaError::NoFreeIdentifier));
        return Ok(false);
    };

    let mut request = job.request.into_packet();
    request.identifier = id;
    request.authenticator = [0u8; 16];
    request.authenticator = calculate_accounting_request_authenticator(&request, RADSEC_SECRET);

    match request.encode() {
        Ok(bytes) => {
            let request = Pending {
                reply: job.reply,
                request_code: request.code,
                request_authenticator: request.authenticator,
                nas: job.nas,
                origin,
                discard_logged: false,
            };
            if let Some(abandoned) = sent.pending.insert(id, request) {
                log_coa_given_up(id, &abandoned);
                // One replaced before it is forgotten; the log has it already.
                sent.replaced.insert(id, abandoned);
            }
            write_frame(wr, &bytes, write_timeout).await?;
            Ok(true)
        }
        Err(e) => {
            warn!(
                request_id = origin.request_id,
                "RadSec: failed to encode CoA/Disconnect request: {e}"
            );
            // An error means that the caller has stopped waiting.
            let _ = job.reply.send(Err(e.into()));
            Ok(false)
        }
    }
}

/// Log that a request was dropped because its caller has stopped waiting.
fn log_coa_not_sent(nas: &str, origin: &Origin) {
    warn!(
        request_id = origin.request_id,
        nas = ?LogEscaped(nas),
        principal = LogEscaped::optional(origin.principal.as_deref()),
        identity_source = origin.identity_source.map(IdentitySource::as_str),
        forwarded_user = LogEscaped::optional(origin.forwarded_user.as_deref()),
        session = ?origin.session,
        "CoA/Disconnect not sent: its caller has stopped waiting"
    );
}

/// Log that a later request has taken the Identifier of an abandoned one, so
/// its outcome will probably stay unknown. If the NAS answers it after all, a
/// line with the outcome follows ([`resolve_coa_reply`]).
fn log_coa_given_up(identifier: u8, request: &Pending) {
    let origin = &request.origin;
    info!(
        request_id = origin.request_id,
        nas = ?LogEscaped(&request.nas),
        identifier,
        principal = LogEscaped::optional(origin.principal.as_deref()),
        identity_source = origin.identity_source.map(IdentitySource::as_str),
        forwarded_user = LogEscaped::optional(origin.forwarded_user.as_deref()),
        session = ?origin.session,
        "CoA/Disconnect given up: no valid answer before its Identifier was reused"
    );
}

/// The first RADIUS Identifier in the rotation whose request has no waiting
/// caller, or `None` if 256 callers wait.
///
/// RFC 5176 §2.3: the Identifier MUST change with the attributes and after a
/// valid reply, and a NAS detects duplicates by it. So every request moves on
/// in the rotation, whatever became of the earlier ones.
///
/// A request whose caller has given up (timed out → receiver dropped) stays in
/// `pending`, so that a late answer is still checked and logged, until the
/// rotation comes back to its Identifier; the caller of this function then
/// replaces it. That is the order of the rotation, not strictly that of age: an
/// Identifier passed over while its caller waited has to wait for the next turn.
fn alloc_identifier(pending: &HashMap<u8, Pending>, next_id: &mut u8) -> Option<u8> {
    let id = (0..=u8::MAX)
        .map(|n| next_id.wrapping_add(n))
        .find(|id| pending.get(id).is_none_or(|p| p.reply.is_closed()))?;
    *next_id = id.wrapping_add(1);
    Some(id)
}

/// The NAS's authenticated identity for the CoA registry: its client-cert Common
/// Name, falling back to the peer IP when the cert carries no CN.
fn nas_identity(der: &CertificateDer<'_>, peer: SocketAddr) -> String {
    use x509_parser::prelude::*;

    if let Ok((_, cert)) = X509Certificate::from_der(der.as_ref())
        && let Some(cn) = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
    {
        return cn.to_string();
    }
    format!("peer:{}", peer.ip())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use super::*;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};

    use crate::radsec_frame::RADIUS_HEADER_LEN;
    use crate::test_pki::{
        ChainSpec, TestChain, TestPaths, gen_chain, gen_chain_from, lenient_server_config,
    };

    /// Start `serve` on an ephemeral loopback port with `chain`. Returns the
    /// bound address (and keeps the temp files alive for the test's duration).
    async fn start_listener(chain: &TestChain) -> (SocketAddr, Arc<NasRegistry>, TestPaths) {
        start_listener_with(chain, false).await
    }

    /// Like [`start_listener`]; with `check_crl` the listener enforces the
    /// test CA's CRL (static file, fail-closed) against NAS certificates.
    async fn start_listener_with(
        chain: &TestChain,
        check_crl: bool,
    ) -> (SocketAddr, Arc<NasRegistry>, TestPaths) {
        crate::test_pki::spawn_radsec_home(chain, check_crl, lenient_server_config(&[])).await
    }

    /// Client config pinned to the given kx-group provider, with the NAS client
    /// cert for mTLS and the test CA as the trust anchor.
    fn client_config(chain: &TestChain, provider: rustls::crypto::CryptoProvider) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(chain.ca_der.clone()).unwrap();
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![chain.client_cert_der.clone()],
                chain.client_key_der.clone_key(),
            )
            .unwrap()
    }

    /// A Status-Server request (RFC 5997): code 12, random Request
    /// Authenticator, and the Message-Authenticator §4.1 requires, keyed by
    /// the fixed RadSec secret (RFC 6614 §2.3). The reply is a 20-octet
    /// header plus an 18-octet Message-Authenticator.
    fn status_server_packet(id: u8) -> Vec<u8> {
        use radius_proto::attributes::{Attribute, AttributeType};
        use radius_proto::auth::generate_request_authenticator;
        use radius_proto::{Code, Packet, calculate_message_authenticator};

        let mut p = Packet::new(Code::StatusServer, id, generate_request_authenticator());
        p.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        let mac = calculate_message_authenticator(&p.encode().unwrap(), RADSEC_SECRET);
        p.attributes
            .iter_mut()
            .find(|a| a.attr_type == AttributeType::MessageAuthenticator as u8)
            .unwrap()
            .value = mac.to_vec();
        p.encode().unwrap()
    }

    #[tokio::test]
    async fn mlkem_handshake_round_trip() {
        let chain = gen_chain();
        let (addr, _registry, _dir) = start_listener(&chain).await;

        // Client offers the same ML-KEM-1024-only provider the server requires.
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(
            &chain,
            usg_fips_tls::provider::fips_provider(),
        )));
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .expect("ML-KEM-1024 mTLS handshake should succeed");

        // Confirm the negotiated group really is ML-KEM-1024.
        let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(group.name(), rustls::NamedGroup::MLKEM1024);

        // Send Status-Server, expect an Access-Accept (code 2) back over the tunnel.
        tls.write_all(&status_server_packet(7)).await.unwrap();
        tls.flush().await.unwrap();

        let mut resp = [0u8; RADIUS_HEADER_LEN];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[0], 2, "expected Access-Accept");
        assert_eq!(resp[1], 7, "response id must echo the request id");
    }

    #[tokio::test]
    async fn non_mlkem_client_fails_closed() {
        let chain = gen_chain();
        let (addr, _registry, _dir) = start_listener(&chain).await;

        // Client offering only classical X25519 — no group in common with the
        // ML-KEM-1024-only server, so the handshake must fail closed.
        let x25519_only = rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(client_config(&chain, x25519_only)));
        let stream = TcpStream::connect(addr).await.unwrap();
        let result = connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await;
        assert!(
            result.is_err(),
            "a non-ML-KEM client must not complete the RadSec handshake"
        );
    }

    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn revoked_nas_certificate_fails_closed() {
        let chain = gen_chain();
        let (addr, _registry, _dir) = start_listener_with(&chain, true).await;

        // Right provider, valid chain, but the NAS cert is on the CA's CRL.
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(
            &chain,
            usg_fips_tls::provider::fips_provider(),
        )));
        let stream = TcpStream::connect(addr).await.unwrap();
        let result = connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await;
        // The server rejects the certificate; the client sees either the TLS
        // alert or the closed connection, depending on scheduling.
        let mut tls = match result {
            Err(_) => return,
            Ok(tls) => tls,
        };
        tls.write_all(&status_server_packet(9)).await.unwrap();
        let _ = tls.flush().await;
        let mut resp = [0u8; RADIUS_HEADER_LEN];
        assert!(
            tls.read_exact(&mut resp).await.is_err(),
            "a revoked NAS must not get a RADIUS response"
        );
    }

    /// The configuration of the RadSec listener with `chain`'s files.
    fn listener_tls(
        paths: &TestPaths,
        revocation: Option<crate::config::RevocationConfig>,
    ) -> rustls::ServerConfig {
        let config = build_server_config(&RadSecConfig {
            listen_address: "127.0.0.1".to_string(),
            listen_port: 0,
            cert_path: paths.server_cert.clone(),
            key_path: paths.server_key.clone(),
            client_ca_path: paths.ca.clone(),
            revocation,
        });
        Arc::unwrap_or_clone(config.unwrap())
    }

    /// Run the RadSec listener with `tls` on an ephemeral loopback port.
    async fn serve_tls(tls: rustls::ServerConfig) -> SocketAddr {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        tokio::spawn(serve(
            listener,
            acceptor,
            lenient_server_config(&[]),
            NasRegistry::new(),
        ));
        addr
    }

    /// Connect, and exchange a Status-Server request for its answer, which the
    /// client reads after any session ticket. The kind of handshake, or `None`
    /// if the server refuses the connection. Connections through one
    /// `connector` share its session cache.
    async fn served(
        connector: &tokio_rustls::TlsConnector,
        addr: SocketAddr,
    ) -> Option<rustls::HandshakeKind> {
        let exchange = async {
            let stream = TcpStream::connect(addr).await.unwrap();
            let name = ServerName::try_from("localhost").unwrap();
            // TLS 1.3: the client may finish before the server refuses it.
            let mut tls = connector.connect(name, stream).await.ok()?;
            tls.write_all(&status_server_packet(1)).await.ok()?;
            tls.flush().await.ok()?;
            let mut header = [0u8; RADIUS_HEADER_LEN];
            tls.read_exact(&mut header).await.ok()?;
            assert_eq!(header[0], 2, "expected Access-Accept");
            tls.get_ref().1.handshake_kind()
        };
        tokio::time::timeout(crate::test_pki::PROMPT, exchange)
            .await
            .expect("answered or refused")
    }

    fn nas(chain: &TestChain) -> tokio_rustls::TlsConnector {
        Arc::new(client_config(
            chain,
            usg_fips_tls::provider::fips_provider(),
        ))
        .into()
    }

    /// RFC 6614 §2.3 item 3: a NAS that reconnects makes a full handshake, in
    /// which its certificate is verified, and is refused once the certificate
    /// has expired although it was connected before.
    #[tokio::test]
    async fn radsec_reconnect_verifies_the_nas_certificate_again() {
        let chain = gen_chain_from(&ChainSpec {
            client_expires: Some(2100),
            ..ChainSpec::default()
        });
        let paths = chain.write_to_tempdir();
        let mut tls = listener_tls(&paths, None);
        crate::test_pki::assert_no_resumption(&tls);
        let clock = Arc::new(crate::test_pki::TestClock::default());
        tls.time_provider = clock.clone();
        let addr = serve_tls(tls).await;

        let known = nas(&chain);
        for connection in 1..=3 {
            assert_eq!(
                served(&known, addr).await,
                Some(rustls::HandshakeKind::Full),
                "connection {connection}"
            );
        }

        clock.advance_years(100);
        assert_eq!(served(&nas(&chain), addr).await, None, "a new client");
        assert_eq!(served(&known, addr).await, None, "a known client");
    }

    /// The same for a certificate that a CRL lists since the first connection.
    /// CRL files are read at startup, so the second listener stands for the
    /// first one with a newer CRL: it takes over the sessions, if there are any.
    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn radsec_reconnect_is_refused_once_the_nas_certificate_is_revoked() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let before = listener_tls(&paths, None);
        let mut after = listener_tls(
            &paths,
            Some(crate::config::RevocationConfig {
                crl: crate::config::CrlSettings {
                    static_files: vec![paths.crl.clone()],
                    fetch: false,
                    ..Default::default()
                },
                ..Default::default()
            }),
        );
        after.session_storage = Arc::clone(&before.session_storage);
        let (before, after) = (serve_tls(before).await, serve_tls(after).await);

        let known = nas(&chain);
        let full = Some(rustls::HandshakeKind::Full);
        assert_eq!(served(&known, before).await, full);
        assert_eq!(served(&nas(&chain), after).await, None, "a new client");
        assert_eq!(served(&known, after).await, None, "a known client");
    }

    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn crl_checking_listener_still_accepts_an_unrevoked_nas() {
        use rcgen::{CertificateParams, DnType, KeyPair, SerialNumber};

        // Same CA and CRL as `gen_chain`, but a NAS certificate the CRL does
        // not list. The CA key is needed to issue it, so build the chain here.
        let mut chain = gen_chain();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "USG Test NAS CA 2");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&server_key, &issuer)
            .unwrap();

        let revoked_serial = SerialNumber::from(vec![0x4e, 0x41, 0x53, 0x01]);
        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::new(vec!["nas-2.usg.test".to_string()]).unwrap();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "switch-eth1");
        client_params.serial_number = Some(SerialNumber::from(vec![0x4e, 0x41, 0x53, 0x02]));
        let client = client_params.signed_by(&client_key, &issuer).unwrap();

        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2026, 1, 1),
            next_update: rcgen::date_time_ymd(2099, 1, 1),
            crl_number: SerialNumber::from(2u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: revoked_serial,
                revocation_time: rcgen::date_time_ymd(2026, 1, 2),
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();

        chain.ca_pem = ca.pem();
        chain.ca_der = ca.der().clone();
        chain.server_cert_pem = server.pem();
        chain.server_key_pem = server_key.serialize_pem();
        chain.client_cert_pem = client.pem();
        chain.client_key_pem = client_key.serialize_pem();
        chain.client_cert_der = client.der().clone();
        chain.client_key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(client_key.serialize_der().into());
        chain.crl_der = crl.der().as_ref().to_vec();

        let (addr, _registry, _dir) = start_listener_with(&chain, true).await;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(
            &chain,
            usg_fips_tls::provider::fips_provider(),
        )));
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .expect("an unrevoked NAS passes the CRL check");
        tls.write_all(&status_server_packet(11)).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; RADIUS_HEADER_LEN];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[0], 2, "expected Access-Accept");
    }

    // Generated by tests/vectors/coa_disconnect_vectors.py, an independent
    // implementation: (request, reply).
    const KAT_DISCONNECT: (&str, &str) = (
        "2800003abad9a7b6d381831aef1da0c6353525ec2c08736573732d311f1341412d42422d43432d44442d45452d4646570b45746865726e657430",
        "2900002bc90d9c96aec64707b2b0371f1a0d20645012520f8a2d22cdb5dc8ba5ca21d6d197462105686f70",
    );
    const KAT_COA: (&str, &str) = (
        "2b01003280c25df0e9faac53090d7ae28f572fc42c08736573732d310b1051756172616e74696e652d41434c1b0600000258",
        "2d01002c29dfd1ba75886be1cb3e953b7d7271f56506000001f750128bb88be9a896db1594b8039e7292ab06",
    );

    /// The octets on the wire, both ways, for both requests. The NAS takes
    /// only a request with the right Request Authenticator, as RFC 5176 §2.3
    /// asks, and compares it with the vector.
    #[tokio::test]
    async fn coa_disconnect_round_trip() {
        use radius_proto::{Attribute, verify_accounting_request_authenticator};

        // gen_chain's client cert CN is "switch-eth0" — the registry key.
        let chain = gen_chain();
        let (addr, registry, _dir) = start_listener(&chain).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        let nas = tokio::spawn(async move {
            for (request, reply) in [KAT_DISCONNECT, KAT_COA] {
                let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
                let packet = Packet::decode(&frame).unwrap();
                assert!(verify_accounting_request_authenticator(
                    &packet,
                    RADSEC_SECRET
                ));
                assert_eq!(hex::encode(&frame), request);
                tls.write_all(&hex::decode(reply).unwrap()).await.unwrap();
                tls.flush().await.unwrap();
            }
            tls
        });
        assert!(
            eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await,
            "NAS did not register under its cert CN"
        );

        let mut session = crate::coa::SessionKey {
            acct_session_id: Some("sess-1".into()),
            calling_station_id: Some("AA-BB-CC-DD-EE-FF".into()),
            nas_port_id: Some("Ethernet0".into()),
            ..Default::default()
        };
        let disconnect = crate::coa::disconnect_request(&session).unwrap();
        let wait = Duration::from_secs(5);
        let reply = registry.send("switch-eth0", disconnect.clone(), wait).await;
        assert_eq!(reply.unwrap().code, Code::DisconnectAck);

        session.calling_station_id = None;
        session.nas_port_id = None;
        let changes = vec![
            Attribute::string(11, "Quarantine-ACL").unwrap(),
            Attribute::integer(27, 600).unwrap(),
        ];
        let coa = crate::coa::coa_request(&session, changes).unwrap();
        let reply = registry.send("switch-eth0", coa, wait).await.unwrap();
        assert_eq!(reply.code, Code::CoaNak);
        assert_eq!(
            reply.find_attribute(101).unwrap().as_integer().unwrap(),
            503
        );
        drop(nas.await.unwrap());

        // A request to an unknown NAS fails fast.
        let err = registry
            .send("no-such-nas", disconnect, Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(err, CoaError::NasNotConnected(_)));
    }

    /// An answer that comes after the timeout still leaves the outcome in the
    /// log, also when another request was sent in between.
    #[tokio::test]
    async fn late_coa_answer_is_logged() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let chain = gen_chain();
        let (addr, registry, _dir) = start_listener(&chain).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        assert!(eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await);
        let session = |id: &str| crate::coa::SessionKey {
            acct_session_id: Some(id.into()),
            ..Default::default()
        };
        let first = crate::coa::disconnect_request(&session("sess-1")).unwrap();
        let second = crate::coa::disconnect_request(&session("sess-2")).unwrap();
        let capture = LogCapture::start();
        let outcome = registry
            .send("switch-eth0", first, Duration::from_millis(100))
            .await;
        assert!(matches!(outcome, Err(CoaError::Timeout)));

        let nas = async {
            let mut answers = Vec::new();
            for (code, cause) in [(Code::DisconnectNak, 504), (Code::DisconnectAck, 201)] {
                let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
                let request = Packet::decode(&frame).unwrap();
                let mut answer = Packet::new(code, request.identifier, [0; 16]);
                answer.add_attribute(radius_proto::Attribute::integer(101, cause).unwrap());
                answer.authenticator = radius_proto::calculate_response_authenticator(
                    &answer,
                    &request.authenticator,
                    RADSEC_SECRET,
                );
                answers.extend(answer.encode().unwrap());
            }
            tls.write_all(&answers).await.unwrap();
            tls.flush().await.unwrap();
        };
        let wait = Duration::from_secs(5);
        let (outcome, ()) = tokio::join!(registry.send("switch-eth0", second, wait), nas);
        assert_eq!(outcome.unwrap().code, Code::DisconnectAck);

        let log = capture.text();
        for fields in [
            [
                "code=DisconnectNak identifier=0",
                r#"acct_session_id: "sess-1""#,
                "error_causes=[504]",
                "late=true",
            ],
            [
                "code=DisconnectAck identifier=1",
                r#"acct_session_id: "sess-2""#,
                "error_causes=[201]",
                "late=false",
            ],
        ] {
            let lines = lines_with(&log, fields[0]);
            assert_eq!(lines.len(), 1, "{log}");
            assert!(lines[0].contains(r#"nas="switch-eth0""#), "{log}");
            assert!(fields.iter().all(|f| lines[0].contains(f)), "{log}");
        }
    }

    const REQUEST_AUTHENTICATOR: [u8; 16] = [0x5a; 16];
    const NOW: u64 = 1_800_000_000;

    /// A Disconnect-Request for "switch-eth0", asked for by "alice" through
    /// "ui-bff", and the end of it that the caller holds.
    fn disconnect_job(
        acct_session_id: &str,
    ) -> (CoaJob, oneshot::Receiver<Result<Packet, CoaError>>) {
        let session = crate::coa::SessionKey {
            acct_session_id: Some(acct_session_id.into()),
            ..Default::default()
        };
        let (reply, receiver) = oneshot::channel();
        let job = CoaJob {
            nas: "switch-eth0".to_string(),
            request: crate::coa::disconnect_request(&session)
                .unwrap()
                .requested_by("ui-bff", IdentitySource::ClientCertificateCn, Some("alice")),
            reply,
            timeout: Duration::from_secs(5),
        };
        (job, receiver)
    }

    /// The fields that say who asked for [`disconnect_job`] and for what.
    const JOB_ORIGIN: &str = r#"principal="ui-bff" identity_source="client_certificate_cn" forwarded_user="alice" session=SessionKey { acct_session_id: "sess-1" }"#;

    fn pending_request(
        request_code: Code,
    ) -> (Pending, oneshot::Receiver<Result<Packet, CoaError>>) {
        let (reply, receiver) = oneshot::channel();
        let pending = Pending {
            reply,
            request_code,
            request_authenticator: REQUEST_AUTHENTICATOR,
            nas: "switch-eth0".to_string(),
            origin: disconnect_job("sess-1").0.request.origin().clone(),
            discard_logged: false,
        };
        (pending, receiver)
    }

    /// `request`, sent with Identifier `id`, and nothing else.
    fn one_pending(id: u8, request: Pending) -> SentRequests {
        SentRequests {
            pending: HashMap::from([(id, request)]),
            ..SentRequests::default()
        }
    }

    /// A reply with these attributes and the right Response Authenticator.
    fn coa_reply(code: Code, attributes: &[(u8, Vec<u8>)]) -> Packet {
        let mut packet = Packet::new(code, 7, [0; 16]);
        for (kind, value) in attributes {
            packet.add_attribute(radius_proto::Attribute::new(*kind, value.clone()).unwrap());
        }
        packet.authenticator = radius_proto::calculate_response_authenticator(
            &packet,
            &REQUEST_AUTHENTICATOR,
            RADSEC_SECRET,
        );
        packet
    }

    /// [`coa_reply`] with an Error-Cause and the right Message-Authenticator.
    fn reply_with_message_authenticator(code: Code) -> Packet {
        let mut packet = Packet::new(code, 7, REQUEST_AUTHENTICATOR);
        for (kind, value) in [(101, vec![0, 0, 1, 0xf7]), (80, vec![0; 16])] {
            packet.add_attribute(radius_proto::Attribute::new(kind, value).unwrap());
        }
        let mac =
            radius_proto::calculate_message_authenticator(&packet.encode().unwrap(), RADSEC_SECRET);
        coa_reply(code, &[(101, vec![0, 0, 1, 0xf7]), (80, mac.to_vec())])
    }

    /// RFC 5176 §3.4: absent or right, nothing else.
    #[test]
    fn coa_reply_message_authenticator_is_checked() {
        let (pending, _receiver) = pending_request(Code::DisconnectRequest);
        let check = |packet: &Packet| accept_coa_reply(packet, &pending, NOW);
        assert_eq!(check(&coa_reply(Code::DisconnectAck, &[])), Ok(()));
        let right = reply_with_message_authenticator(Code::DisconnectAck);
        assert_eq!(check(&right), Ok(()));

        let cause = right.attributes[0].value.clone();
        let mac = right.attributes[1].value.clone();
        let mut wrong = mac.clone();
        wrong[15] ^= 1;
        for (name, attributes) in [
            ("wrong", vec![(101, cause.clone()), (80, wrong)]),
            ("of other attributes", vec![(80, mac.clone())]),
            (
                "short",
                vec![(101, cause.clone()), (80, mac[..15].to_vec())],
            ),
            ("empty", vec![(80, vec![])]),
            (
                "duplicate",
                vec![(101, cause), (80, mac.clone()), (80, mac)],
            ),
        ] {
            assert_eq!(
                check(&coa_reply(Code::DisconnectAck, &attributes)),
                Err(CoaReplyFault::MessageAuthenticator),
                "{name}"
            );
        }
    }

    /// RFC 5176 §6.3: absent, or within 300 s either way.
    #[test]
    fn coa_reply_event_timestamp_is_checked() {
        let (pending, _receiver) = pending_request(Code::CoaRequest);
        let at = |secs: u64| u32::try_from(secs).unwrap().to_be_bytes().to_vec();
        for (values, current) in [
            (vec![at(NOW)], true),
            (vec![at(NOW - 300)], true),
            (vec![at(NOW + 300)], true),
            (vec![at(NOW - 301)], false),
            (vec![at(NOW + 301)], false),
            (vec![at(0)], false),
            (vec![at(NOW), at(NOW - 301)], false),
            (vec![at(NOW)[..3].to_vec()], false),
            (vec![[at(NOW), vec![0]].concat()], false),
            (vec![vec![]], false),
        ] {
            let attributes: Vec<_> = values
                .iter()
                .map(|v| (EVENT_TIMESTAMP, v.clone()))
                .collect();
            let checked = accept_coa_reply(&coa_reply(Code::CoaAck, &attributes), &pending, NOW);
            let expected = if current {
                Ok(())
            } else {
                Err(CoaReplyFault::EventTimestamp)
            };
            assert_eq!(checked, expected, "{values:?}");
        }
    }

    /// RFC 5176 §2.1, §2.2. A reply that is not authentic is reported as such,
    /// whatever else is wrong with it.
    #[test]
    fn coa_reply_must_answer_the_request_that_was_sent() {
        use Code::{CoaAck, CoaNak, CoaRequest, DisconnectAck, DisconnectNak, DisconnectRequest};
        for (request, own, other) in [
            (
                DisconnectRequest,
                [DisconnectAck, DisconnectNak],
                [CoaAck, CoaNak],
            ),
            (CoaRequest, [CoaAck, CoaNak], [DisconnectAck, DisconnectNak]),
        ] {
            let (pending, _receiver) = pending_request(request);
            for code in own {
                let mut packet = coa_reply(code, &[]);
                assert_eq!(accept_coa_reply(&packet, &pending, NOW), Ok(()));
                packet.authenticator[0] ^= 1;
                assert_eq!(
                    accept_coa_reply(&packet, &pending, NOW),
                    Err(CoaReplyFault::ResponseAuthenticator)
                );
            }
            for code in other {
                let mut packet = coa_reply(code, &[]);
                assert_eq!(
                    accept_coa_reply(&packet, &pending, NOW),
                    Err(CoaReplyFault::WrongFamily)
                );
                packet.authenticator[0] ^= 1;
                assert_eq!(
                    accept_coa_reply(&packet, &pending, NOW),
                    Err(CoaReplyFault::ResponseAuthenticator)
                );
            }
        }
    }

    /// An authentic reply that is discarded neither reaches the caller nor
    /// ends the request nor closes the connection: the right reply that follows
    /// still does the first. The request had Identifier 7. The log has the
    /// first reason, for every request.
    #[tokio::test]
    async fn discarded_coa_replies_leave_the_request_pending() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let peer = SocketAddr::new(LOOPBACK, 40_000);
        let mut unsolicited = coa_reply(Code::DisconnectAck, &[]);
        unsolicited.identifier = 8;
        let family = coa_reply(Code::CoaAck, &[]);
        let stale = coa_reply(Code::DisconnectAck, &[(EVENT_TIMESTAMP, vec![0; 4])]);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = u32::try_from(now.as_secs()).unwrap().to_be_bytes();
        let current = coa_reply(Code::DisconnectAck, &[(EVENT_TIMESTAMP, now.to_vec())]);
        for (discarded, reason) in [
            ([&family, &stale, &unsolicited], "the kind of request"),
            ([&unsolicited, &stale, &family], "malformed Event-Timestamp"),
        ] {
            let (request, mut receiver) = pending_request(Code::DisconnectRequest);
            let number = request.origin.request_id;
            let mut requests = one_pending(7, request);
            let capture = LogCapture::start();
            for packet in discarded {
                resolve_coa_reply(&packet.encode().unwrap(), peer, &mut requests).unwrap();
                assert!(receiver.try_recv().is_err(), "{packet:?}");
                assert_eq!(requests.pending.len(), 1, "{packet:?}");
            }
            let log = capture.text();
            let lines = lines_with(&log, "CoA/Disconnect reply discarded");
            assert_eq!(lines.len(), 1, "{log}");
            let request = format!("request_id={number} nas=\"switch-eth0\"");
            assert!(lines[0].contains(&request), "{log}");
            assert!(lines[0].contains(reason), "{log}");

            resolve_coa_reply(&current.encode().unwrap(), peer, &mut requests).unwrap();
            assert!(requests.pending.is_empty());
            let answer = receiver.try_recv().unwrap().unwrap();
            assert_eq!(answer.code, Code::DisconnectAck);
        }
    }

    /// With 256 requests in flight the next one is not sent, and its caller
    /// is told so.
    #[tokio::test]
    async fn coa_without_a_free_identifier_is_reported_as_not_sent() {
        let mut receivers = Vec::new();
        let mut requests = SentRequests::default();
        for id in 0..=u8::MAX {
            let (request, receiver) = pending_request(Code::DisconnectRequest);
            requests.pending.insert(id, request);
            receivers.push(receiver);
        }
        let (job, outcome) = disconnect_job("sess-1");
        let mut written = Vec::new();
        let sent = send_coa(
            job,
            &mut written,
            &mut requests,
            &mut 0,
            Duration::from_secs(5),
        )
        .await;
        assert!(!sent.unwrap());
        assert!(written.is_empty());
        assert!(matches!(outcome.await, Ok(Err(CoaError::NoFreeIdentifier))));
    }

    /// The caller stopped waiting while the request was in the job channel.
    #[tokio::test]
    async fn coa_whose_caller_is_gone_is_not_sent() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let (job, caller) = disconnect_job("sess-1");
        drop(caller);
        let number = job.request.origin().request_id;
        let (mut written, mut requests, mut next_id) = (Vec::new(), SentRequests::default(), 9);
        let capture = LogCapture::start();
        let wait = Duration::from_secs(5);
        let sent = send_coa(job, &mut written, &mut requests, &mut next_id, wait).await;
        assert!(!sent.unwrap());
        assert!(written.is_empty() && requests.pending.is_empty());
        assert_eq!(next_id, 9);
        let log = capture.text();
        let lines = lines_with(
            &log,
            "CoA/Disconnect not sent: its caller has stopped waiting",
        );
        assert_eq!(lines.len(), 1, "{log}");
        let request = format!("request_id={number} nas=\"switch-eth0\" {JOB_ORIGIN}");
        assert!(lines[0].contains(&request), "{log}");
    }

    /// The outcome names the caller and the session, whether the caller still
    /// waits or not.
    #[tokio::test]
    async fn coa_answer_is_logged_with_its_caller() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let peer = SocketAddr::new(LOOPBACK, 40_000);
        let causes = [(101, vec![0, 0, 1, 0xf7]), (101, vec![0, 0, 0x27, 0x0f])];
        let answer = coa_reply(Code::DisconnectNak, &causes).encode().unwrap();
        for late in [false, true] {
            let (request, caller) = pending_request(Code::DisconnectRequest);
            let caller = (!late).then_some(caller);
            let number = request.origin.request_id;
            let mut requests = one_pending(7, request);
            let capture = LogCapture::start();
            resolve_coa_reply(&answer, peer, &mut requests).unwrap();
            assert!(requests.pending.is_empty());
            assert_eq!(caller.is_some_and(|mut c| c.try_recv().is_ok()), !late);
            let log = capture.text();
            let lines = lines_with(&log, "CoA/Disconnect answered by the NAS");
            assert_eq!(lines.len(), 1, "{log}");
            let outcome = format!(
                "request_id={number} nas=\"switch-eth0\" code=DisconnectNak identifier=7 \
                 error_causes=[503, 9999] late={late} {JOB_ORIGIN}"
            );
            assert!(lines[0].contains(&outcome), "{log}");
        }
    }

    /// Send [`disconnect_job`] and return its Identifier and the caller's end.
    async fn send_disconnect(
        requests: &mut SentRequests,
        next_id: &mut u8,
    ) -> (u8, oneshot::Receiver<Result<Packet, CoaError>>) {
        let (job, caller) = disconnect_job("sess-1");
        let mut written = Vec::new();
        let sent = send_coa(job, &mut written, requests, next_id, Duration::from_secs(5)).await;
        assert!(sent.unwrap());
        (written[1], caller)
    }

    /// RFC 5176 §2.3: the Identifier MUST change with the attributes and after
    /// a valid reply. Abandoned requests do not take theirs out of the rotation.
    #[tokio::test]
    async fn identifiers_keep_rotating_past_abandoned_requests() {
        let mut requests = SentRequests {
            pending: (0..u8::MAX)
                .map(|id| (id, pending_request(Code::DisconnectRequest).0))
                .collect(),
            ..SentRequests::default()
        };
        let mut next_id = u8::MAX;
        for expected in [255, 0, 1, 2, 3, 4] {
            let (id, _caller) = send_disconnect(&mut requests, &mut next_id).await;
            assert_eq!(id, expected);
            // Answered.
            assert!(requests.pending.remove(&id).is_some());
        }
    }

    /// An abandoned request keeps its place for 255 further requests, so its
    /// late answer is still recognised. The next one takes it, and the log says so.
    #[tokio::test]
    async fn abandoned_request_is_replaced_after_one_rotation() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let (mut requests, mut next_id) = (SentRequests::default(), 0);
        let (id, caller) = send_disconnect(&mut requests, &mut next_id).await;
        assert_eq!(id, 0);
        drop(caller);
        let number = requests.pending[&0].origin.request_id;
        let capture = LogCapture::start();
        let given_up = "CoA/Disconnect given up: no valid answer before its Identifier was reused";
        for expected in 1..=u8::MAX {
            let (id, _caller) = send_disconnect(&mut requests, &mut next_id).await;
            assert_eq!(id, expected);
            requests.pending.remove(&id);
        }
        assert!(requests.pending.contains_key(&0));
        assert!(lines_with(&capture.text(), given_up).is_empty());

        let (id, caller) = send_disconnect(&mut requests, &mut next_id).await;
        assert_eq!(id, 0);
        assert_eq!(requests.pending.len(), 1);
        drop(caller);
        let log = capture.text();
        let lines = lines_with(&log, given_up);
        assert_eq!(lines.len(), 1, "{log}");
        let request = format!("request_id={number} nas=\"switch-eth0\" identifier=0 {JOB_ORIGIN}");
        assert!(lines[0].contains(&request), "{log}");
        assert_ne!(requests.pending[&0].origin.request_id, number);
    }

    /// Send a Disconnect-Request for the session `name` with Identifier `id`,
    /// which is free. The request as the NAS gets it, and the caller's end.
    async fn send_as(
        requests: &mut SentRequests,
        id: u8,
        name: &str,
    ) -> (Packet, oneshot::Receiver<Result<Packet, CoaError>>) {
        let (job, caller) = disconnect_job(name);
        let (mut written, mut next_id) = (Vec::new(), id);
        let wait = Duration::from_secs(5);
        let sent = send_coa(job, &mut written, requests, &mut next_id, wait).await;
        assert!(sent.unwrap());
        let request = Packet::decode(&written).unwrap();
        assert_eq!(request.identifier, id);
        (request, caller)
    }

    /// The NAS's reply to `request`, with this attribute, if any.
    fn reply_to(code: Code, request: &Packet, attribute: Option<(u8, Vec<u8>)>) -> Vec<u8> {
        let mut reply = Packet::new(code, request.identifier, [0; 16]);
        if let Some((kind, value)) = attribute {
            reply.add_attribute(radius_proto::Attribute::new(kind, value).unwrap());
        }
        reply.authenticator = radius_proto::calculate_response_authenticator(
            &reply,
            &request.authenticator,
            RADSEC_SECRET,
        );
        reply.encode().unwrap()
    }

    /// The answer to a request that a later one replaced is logged as late, for
    /// the old request; the new one still gets its own answer, before or after.
    /// The old answer counts once: a second copy is an ordinary bad reply.
    #[tokio::test]
    async fn late_answer_to_a_replaced_request_is_no_fault() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let peer = SocketAddr::new(LOOPBACK, 40_000);
        for old_first in [true, false] {
            let mut requests = SentRequests::default();
            let (old, caller) = send_as(&mut requests, 7, "sess-old").await;
            let number = requests.pending[&7].origin.request_id;
            drop(caller);
            let (new, mut caller) = send_as(&mut requests, 7, "sess-new").await;
            let late = reply_to(Code::DisconnectNak, &old, Some((101, vec![0, 0, 1, 0xf7])));
            let right = reply_to(Code::DisconnectAck, &new, None);

            let capture = LogCapture::start();
            if old_first {
                resolve_coa_reply(&late, peer, &mut requests).unwrap();
                assert!(caller.try_recv().is_err(), "not the answer to the new one");
                assert!(requests.pending.contains_key(&7) && requests.replaced.is_empty());
                assert!(matches!(
                    resolve_coa_reply(&late, peer, &mut requests),
                    Err(RadSecError::ProtocolFault(_))
                ));
                resolve_coa_reply(&right, peer, &mut requests).unwrap();
            } else {
                resolve_coa_reply(&right, peer, &mut requests).unwrap();
                // Nothing is pending now, so this copy is only unsolicited.
                resolve_coa_reply(&right, peer, &mut requests).unwrap();
                resolve_coa_reply(&late, peer, &mut requests).unwrap();
            }
            assert!(requests.pending.is_empty() && requests.replaced.is_empty());
            let answer = caller.try_recv().unwrap().unwrap();
            assert_eq!(answer.code, Code::DisconnectAck);

            let log = capture.text();
            let lines = lines_with(&log, "late=true");
            assert_eq!(lines.len(), 1, "{log}");
            let outcome = format!(
                "request_id={number} nas=\"switch-eth0\" code=DisconnectNak identifier=7 \
                 error_causes=[503] late=true"
            );
            assert!(lines[0].contains(&outcome), "{log}");
            assert!(lines[0].contains("sess-old"), "{log}");
        }
    }

    /// Two equal requests with one Identifier have the same Request
    /// Authenticator, so the answer to either is for the caller that waits.
    #[tokio::test]
    async fn answer_to_the_same_request_again_reaches_its_caller() {
        let peer = SocketAddr::new(LOOPBACK, 40_000);
        let mut requests = SentRequests::default();
        let (old, _) = send_as(&mut requests, 7, "sess-1").await;
        let (new, mut caller) = send_as(&mut requests, 7, "sess-1").await;
        assert_eq!(old.authenticator, new.authenticator);
        let reply = reply_to(Code::DisconnectAck, &old, None);
        resolve_coa_reply(&reply, peer, &mut requests).unwrap();
        assert!(caller.try_recv().unwrap().is_ok());
    }

    /// With a replaced request behind the pending one, a reply is accepted only
    /// if it is right for one of the two. Of the replaced ones, only the latest
    /// for an Identifier is kept.
    #[tokio::test]
    async fn bad_replies_are_faults_beside_a_replaced_request() {
        let peer = SocketAddr::new(LOOPBACK, 40_000);
        let mut requests = SentRequests::default();
        let (oldest, _) = send_as(&mut requests, 7, "sess-1").await;
        let (old, _) = send_as(&mut requests, 7, "sess-2").await;
        let (new, _caller) = send_as(&mut requests, 7, "sess-3").await;
        assert_eq!((requests.pending.len(), requests.replaced.len()), (1, 1));

        let mut forged = reply_to(Code::DisconnectAck, &old, None);
        forged[4] ^= 1;
        let bad_mac = |request| reply_to(Code::DisconnectAck, request, Some((80, vec![0; 16])));
        for (name, reply) in [
            ("forged", forged),
            ("wrong MAC, replaced", bad_mac(&old)),
            ("wrong MAC, pending", bad_mac(&new)),
            (
                "replaced twice",
                reply_to(Code::DisconnectAck, &oldest, None),
            ),
        ] {
            assert!(
                matches!(
                    resolve_coa_reply(&reply, peer, &mut requests),
                    Err(RadSecError::ProtocolFault(_))
                ),
                "{name}"
            );
        }
        // Authentic, but no answer: discarded without closing, as for a
        // pending request.
        let family = reply_to(Code::CoaAck, &old, None);
        resolve_coa_reply(&family, peer, &mut requests).unwrap();
        assert_eq!((requests.pending.len(), requests.replaced.len()), (1, 1));
    }

    /// The same over TLS: 256 callers give up, request 257 takes the Identifier
    /// of the first, and the NAS then answers in order. The connection survives
    /// and the waiting caller gets its answer.
    #[tokio::test]
    async fn slow_nas_that_answers_in_order_keeps_its_connection() {
        let chain = gen_chain();
        let (addr, registry, _dir) = start_listener(&chain).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        assert!(eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await);
        let job = |n: usize| disconnect_job(&format!("sess-{n}")).0.request;

        let mut requests = Vec::new();
        for n in 0..=usize::from(u8::MAX) {
            // The caller stops waiting once the NAS has the request.
            let send = registry.send("switch-eth0", job(n), Duration::from_secs(60));
            tokio::select! {
                outcome = send => panic!("{outcome:?}"),
                frame = read_frame(&mut tls, Duration::from_secs(5)) => {
                    requests.push(Packet::decode(&frame.unwrap()).unwrap());
                }
            }
        }
        let nas = async {
            let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
            requests.push(Packet::decode(&frame).unwrap());
            assert_eq!(requests[0].identifier, requests[256].identifier);
            let ack = |request| reply_to(Code::DisconnectAck, request, None);
            let answers: Vec<u8> = requests.iter().flat_map(ack).collect();
            tls.write_all(&answers).await.unwrap();
            tls.flush().await.unwrap();
        };
        let wait = Duration::from_secs(5);
        let (outcome, ()) = tokio::join!(registry.send("switch-eth0", job(256), wait), nas);
        assert_eq!(outcome.unwrap().code, Code::DisconnectAck);
        send_status(&mut tls, 3).await;
        assert!(read_frame(&mut tls, wait).await.is_some(), "still open");
    }

    /// The first in the rotation that is unused or abandoned. One whose caller
    /// waits is never taken, so there is none if 256 callers wait.
    #[test]
    fn identifier_of_a_waiting_caller_is_never_taken() {
        let mut waiting = Vec::new();
        let mut pending = HashMap::new();
        for id in 0..=u8::MAX {
            let (request, caller) = pending_request(Code::DisconnectRequest);
            pending.insert(id, request);
            if ![3, 200].contains(&id) {
                waiting.push(caller);
            }
        }
        pending.remove(&100);
        let mut next_id = 150;
        for expected in [200, 3, 100] {
            assert_eq!(alloc_identifier(&pending, &mut next_id), Some(expected));
            assert_eq!(next_id, expected + 1);
            let (request, caller) = pending_request(Code::DisconnectRequest);
            pending.insert(expected, request);
            waiting.push(caller);
        }
        assert_eq!(alloc_identifier(&pending, &mut next_id), None);
    }

    /// `packet` with two more octets at the end: the header of an attribute of
    /// Length `length`.
    fn with_bad_attribute(mut packet: Vec<u8>, length: u8) -> Vec<u8> {
        packet.extend([80, length]);
        let total = u16::try_from(packet.len()).unwrap().to_be_bytes();
        packet[2..4].copy_from_slice(&total);
        packet
    }

    /// The log lines about closed connections.
    const CLOSED: &str = "RadSec connection closed: protocol fault";

    /// RFC 6613 §2.6.4: the packets for which the connection MUST be closed.
    /// One line says which check failed, and for which NAS.
    #[tokio::test]
    async fn protocol_faults_close_the_connection() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let mut bad_mac = status_server_packet(9);
        bad_mac[37] ^= 1;
        let mut login = Packet::new(Code::AccessRequest, 9, [7; 16]);
        for (kind, value) in [(1, vec![b'a']), (80, vec![0; 16])] {
            login.add_attribute(radius_proto::Attribute::new(kind, value).unwrap());
        }
        let two_macs = {
            let mut packet = Packet::decode(&status_server_packet(9)).unwrap();
            packet.attributes.push(packet.attributes[0].clone());
            packet.encode().unwrap()
        };
        let mut accounting = accounting_start_packet(9).0;
        accounting[4] ^= 1;
        let plain = status_server_packet(9);
        let ack = coa_reply(Code::DisconnectAck, &[]).encode().unwrap();
        let mut unknown = Packet::new(Code::AccessRequest, 9, [7; 16])
            .encode()
            .unwrap();
        unknown[0] = 46;
        let length = |l: u16| [&[1, 9][..], &l.to_be_bytes(), &[0; 16]].concat();
        let attribute = "attribute Length check failed";
        let mac = "Message-Authenticator check failed";

        let chain = gen_chain();
        for (name, frame, check) in [
            ("Status-Server, wrong MAC", bad_mac, mac),
            ("login, wrong MAC", login.encode().unwrap(), mac),
            ("two MACs", two_macs, mac),
            (
                "accounting",
                accounting,
                "Request Authenticator check failed",
            ),
            ("Length 0", with_bad_attribute(plain.clone(), 0), attribute),
            ("Length 1", with_bad_attribute(plain.clone(), 1), attribute),
            ("past the end", with_bad_attribute(plain, 3), attribute),
            ("unknown code", with_bad_attribute(unknown, 0), attribute),
            (
                "CoA reply",
                with_bad_attribute(ack, 0),
                "attribute Length of a CoA/Disconnect reply check failed",
            ),
            ("short", length(19), "invalid RADIUS Length field: 19"),
            ("long", length(4097), "invalid RADIUS Length field: 4097"),
        ] {
            // A listener of its own: the lines are sampled for each NAS.
            let (addr, _registry, _dir) = start_listener(&chain).await;
            let mut tls = connect(&chain, addr).await.unwrap();
            send_status(&mut tls, 1).await;
            assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
            let closed = load(&RADSEC_CLOSED_PROTOCOL_FAULT);
            let capture = LogCapture::start();
            // What follows the bad packet is not read any more.
            let octets = [frame, status_server_packet(2)].concat();
            tls.write_all(&octets).await.unwrap();
            tls.flush().await.unwrap();
            assert_closed_without_reply(&mut tls).await;
            assert!(load(&RADSEC_CLOSED_PROTOCOL_FAULT) > closed, "{name}");
            let log = capture.text();
            let lines = lines_with(&log, CLOSED);
            assert_eq!(lines.len(), 1, "{name}: {log}");
            assert!(lines[0].contains(check), "{name}: {log}");
            assert!(lines[0].contains(r#"nas="switch-eth0""#), "{name}: {log}");
            assert!(!log.contains("RadSec request rejected"), "{name}: {log}");
        }
    }

    /// A NAS that reconnects and fails again gets no second line in the window,
    /// but the counter has every close. Another NAS still gets its own line.
    #[tokio::test]
    async fn closes_are_logged_once_per_nas_and_counted_each_time() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let other = gen_chain_from(&ChainSpec {
            client_cn: "switch-eth1",
            ..ChainSpec::default()
        });
        // One listener for both: it trusts both CAs, and both trust its own.
        let cas = paths._dir.path().join("cas.pem");
        std::fs::write(&cas, format!("{}{}", chain.ca_pem, other.ca_pem)).unwrap();
        let other = TestChain {
            ca_der: chain.ca_der.clone(),
            ..other
        };
        let tls = build_server_config(&RadSecConfig {
            listen_address: "127.0.0.1".to_string(),
            listen_port: 0,
            cert_path: paths.server_cert.clone(),
            key_path: paths.server_key.clone(),
            client_ca_path: cas.to_str().unwrap().to_string(),
            revocation: None,
        });
        let addr = serve_tls(Arc::unwrap_or_clone(tls.unwrap())).await;

        let closed = load(&RADSEC_CLOSED_PROTOCOL_FAULT);
        let capture = LogCapture::start();
        for nas in [&chain, &chain, &chain, &other] {
            let mut tls = connect(nas, addr).await.unwrap();
            tls.write_all(&[0; RADIUS_HEADER_LEN]).await.unwrap();
            tls.flush().await.unwrap();
            assert_closed_without_reply(&mut tls).await;
        }
        assert!(load(&RADSEC_CLOSED_PROTOCOL_FAULT) >= closed + 4);
        let log = capture.text();
        let lines = lines_with(&log, CLOSED);
        assert_eq!(lines.len(), 2, "{log}");
        assert!(
            lines[0].contains(r#"suppressed=0 nas="switch-eth0""#),
            "{log}"
        );
        assert!(
            lines[1].contains(r#"suppressed=0 nas="switch-eth1""#),
            "{log}"
        );
    }

    #[test]
    fn close_log_samples_each_nas_and_is_bounded() {
        let log = CloseLog::default();
        let start = Instant::now();
        let first = Sample::Emit { suppressed: 0 };
        assert_eq!(log.sample("a", start), first);
        assert_eq!(log.sample("a", start), Sample::Suppress);
        assert_eq!(log.sample("b", start), first);
        let later = start + AUDIT_SAMPLE_WINDOW;
        assert_eq!(log.sample("a", later), Sample::Emit { suppressed: 1 });

        // Full of names from this window: "b" (from the last one) makes room
        // for one more, and the rest share a line.
        for n in 2..CLOSE_LOG_MAX_NAMES {
            assert_eq!(log.sample(&n.to_string(), later), first, "{n}");
        }
        assert_eq!(log.names.lock().unwrap().len(), CLOSE_LOG_MAX_NAMES);
        assert_eq!(log.sample("c", later), first);
        assert_eq!(log.sample("d", later), first);
        assert_eq!(log.sample("e", later), Sample::Suppress);
        assert_eq!(log.sample("a", later), Sample::Suppress, "still known");
        assert_eq!(log.names.lock().unwrap().len(), CLOSE_LOG_MAX_NAMES);

        // A window later, all of them are forgotten when a name needs a place.
        assert_eq!(log.sample("d", later + AUDIT_SAMPLE_WINDOW), first);
        assert_eq!(log.names.lock().unwrap().len(), 1);
    }

    /// RFC 8446 §6.1: every close by the listener sends close_notify, without
    /// which the client reads `UnexpectedEof`. By then the cache is purged and
    /// the NAS deregistered.
    #[tokio::test]
    async fn every_close_sends_close_notify() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| {
            c.rate_limit_per_client_rps = Some(1);
            c.rate_limit_per_client_burst = Some(1);
        });
        let cache = Arc::clone(&server_config.request_cache);
        let limits = limits(|l| {
            l.idle_timeout = Duration::from_secs(1);
            l.backpressure_max_wait = Duration::ZERO;
        });
        let (addr, registry, _dir) = start_serve_with(&chain, server_config, limits).await;
        let status = status_server_packet;
        for (name, octets, answers) in [
            ("idle", vec![], 0),
            ("protocol fault", vec![0; RADIUS_HEADER_LEN], 0),
            ("rate limit", [status(1), status(2)].concat(), 1),
        ] {
            let mut tls = connect(&chain, addr).await.unwrap();
            tls.write_all(&octets).await.unwrap();
            tls.flush().await.unwrap();
            let wait = Duration::from_secs(5);
            for _ in 0..answers {
                assert!(read_frame(&mut tls, wait).await.is_some(), "{name}");
            }
            let end = tokio::time::timeout(wait, tls.read(&mut [0; 1])).await;
            assert_eq!(end.unwrap().expect(name), 0, "{name}");
            assert!(registry.connected().is_empty(), "{name}");
            assert_eq!(cache.len(), 0, "{name}");
        }

        // The NAS closes first, with a close_notify of its own.
        let mut tls = connect(&chain, addr).await.unwrap();
        tls.shutdown().await.unwrap();
        let wait = Duration::from_secs(5);
        let end = tokio::time::timeout(wait, tls.read(&mut [0; 1])).await;
        assert_eq!(end.unwrap().unwrap(), 0);
    }

    /// The same if the peer is refused after the handshake, here by a listener
    /// that does not ask for the certificate.
    #[tokio::test]
    async fn refusal_after_the_handshake_sends_close_notify() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let key = crate::tls_certs::load_private_key(&paths.server_key).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(
            usg_fips_tls::provider::fips_provider_arc(),
        )
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            crate::tls_certs::load_cert_chain(&paths.server_cert).unwrap(),
            key.clone_key(),
        )
        .unwrap();
        let addr = serve_tls(tls).await;
        let refused = load(&RADSEC_HANDSHAKE_NO_CLIENT_CERT);
        let mut tls = connect(&chain, addr).await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut [0; 1])).await;
        assert_eq!(end.unwrap().unwrap(), 0);
        assert!(load(&RADSEC_HANDSHAKE_NO_CLIENT_CERT) > refused);
    }

    /// A peer that takes nothing delays the close by the limit and no longer.
    #[tokio::test(start_paused = true)]
    async fn close_notify_does_not_wait_for_a_peer_that_does_not_read() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct Stuck;
        impl AsyncWrite for Stuck {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        let start = tokio::time::Instant::now();
        close_tls(&mut Stuck, SocketAddr::new(LOOPBACK, 40_000)).await;
        let waited = start.elapsed();
        assert!(waited >= CLOSE_NOTIFY_TIMEOUT, "{waited:?}");
        assert!(waited < 2 * CLOSE_NOTIFY_TIMEOUT, "{waited:?}");
    }

    /// Packets that are discarded or refused for another reason leave the
    /// connection open: what follows is answered.
    #[tokio::test]
    async fn other_discards_keep_the_connection() {
        use radius_proto::Attribute;

        let mut unknown = Packet::new(Code::AccessRequest, 9, [7; 16])
            .encode()
            .unwrap();
        unknown[0] = 46;
        let mut eap = Packet::new(Code::AccessRequest, 9, [7; 16]);
        eap.add_attribute(Attribute::string(1, "alice").unwrap());
        eap.add_attribute(Attribute::new(79, vec![2, 1, 0, 5, 1]).unwrap());
        let mut accounting = Packet::decode(&accounting_start_packet(9).0).unwrap();
        // NAS-Port of one octet.
        accounting.add_attribute(Attribute::new(5, vec![1]).unwrap());
        accounting.authenticator =
            calculate_accounting_request_authenticator(&accounting, RADSEC_SECRET);
        let served = Packet::new(Code::StatusServer, 9, [7; 16]);

        let chain = gen_chain();
        let (addr, _registry, _dir) = start_listener(&chain).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        for (id, (name, frame)) in (1u8..).zip([
            ("unknown code", unknown),
            (
                "unserved code",
                Packet::new(Code::AccessAccept, 9, [7; 16])
                    .encode()
                    .unwrap(),
            ),
            (
                "no pending request",
                coa_reply(Code::DisconnectAck, &[]).encode().unwrap(),
            ),
            ("Status-Server without MAC", served.encode().unwrap()),
            ("EAP without MAC", eap.encode().unwrap()),
            ("accounting attribute", accounting.encode().unwrap()),
        ]) {
            tls.write_all(&frame).await.unwrap();
            send_status(&mut tls, id).await;
            let reply = read_frame(&mut tls, Duration::from_secs(5)).await;
            let reply = reply.unwrap_or_else(|| panic!("{name}: closed"));
            assert_eq!((reply[0], reply[1]), (2, id), "{name}");
        }
    }

    /// The errors the connection survives that the test above cannot provoke.
    #[test]
    fn only_protocol_faults_close_the_connection() {
        let frame = status_server_packet(1);
        for error in [
            ServerError::DuplicateRequest,
            ServerError::Discarded,
            ServerError::RateLimited,
            ServerError::ProxyAtCapacity,
            ServerError::AuthFailed,
            ServerError::Validation(String::new()),
        ] {
            assert_eq!(closing_fault(&error, &frame), None, "{error}");
        }
    }

    /// A reply whose authenticators are wrong or that cannot be decoded closes
    /// the connection, and the caller is told so at once. One that is authentic
    /// but not acceptable does not: the right one that follows is delivered.
    #[tokio::test]
    async fn coa_reply_faults_that_close_the_connection() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        type Fault = fn(&Packet) -> Vec<u8>;
        let cases: [(Fault, Option<&str>); 5] = [
            (
                |request| {
                    let mut forged = reply_to(Code::DisconnectAck, request, None);
                    forged[4] ^= 1;
                    forged
                },
                Some("Response Authenticator of a CoA/Disconnect reply check failed"),
            ),
            (
                |request| reply_to(Code::DisconnectAck, request, Some((80, vec![0; 16]))),
                Some("Message-Authenticator of a CoA/Disconnect reply check failed"),
            ),
            (
                |request| with_bad_attribute(reply_to(Code::DisconnectAck, request, None), 0),
                Some("attribute Length of a CoA/Disconnect reply check failed"),
            ),
            (|request| reply_to(Code::CoaAck, request, None), None),
            (
                |request| {
                    reply_to(
                        Code::DisconnectAck,
                        request,
                        Some((EVENT_TIMESTAMP, vec![0; 4])),
                    )
                },
                None,
            ),
        ];
        let chain = gen_chain();
        for (fault, closes) in cases {
            // A listener of its own: the lines are sampled for each NAS.
            let (addr, registry, _dir) = start_listener(&chain).await;
            let connected = || registry.connected().iter().any(|n| n == "switch-eth0");
            let mut tls = connect(&chain, addr).await.unwrap();
            assert!(eventually(connected).await);
            let capture = LogCapture::start();
            let request = disconnect_job("sess-1").0.request;
            let nas = async {
                let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
                let request = Packet::decode(&frame).unwrap();
                let right = reply_to(Code::DisconnectAck, &request, None);
                let octets = [fault(&request), right].concat();
                tls.write_all(&octets).await.unwrap();
                tls.flush().await.unwrap();
            };
            let wait = Duration::from_secs(5);
            let (outcome, ()) = tokio::join!(registry.send("switch-eth0", request, wait), nas);
            let log = capture.text();
            let lines = lines_with(&log, CLOSED);
            if let Some(check) = closes {
                assert!(
                    matches!(outcome, Err(CoaError::ConnectionClosed)),
                    "{check}: {outcome:?}"
                );
                assert_closed_without_reply(&mut tls).await;
                let log = capture.text();
                let lines = lines_with(&log, CLOSED);
                assert_eq!(lines.len(), 1, "{log}");
                assert!(lines[0].contains(check), "{log}");
            } else {
                assert_eq!(outcome.unwrap().code, Code::DisconnectAck);
                assert!(lines.is_empty(), "{log}");
                // Still open.
                send_status(&mut tls, 3).await;
                assert!(read_frame(&mut tls, wait).await.is_some());
            }
        }
    }

    // --- Admission: per-peer rate limit, connection cap, handshake timeout ---

    /// A `ServerConfig` like `lenient_server_config`, with `tweak` applied to
    /// the rate-limit keys.
    fn limited_server_config(tweak: impl FnOnce(&mut crate::config::Config)) -> Arc<ServerConfig> {
        let mut config = crate::config::Config {
            strict_rfc_compliance: false,
            ..crate::config::Config::default()
        };
        tweak(&mut config);
        Arc::new(
            ServerConfig::from_config(config, Arc::new(crate::server::SimpleAuthHandler::new()))
                .unwrap(),
        )
    }

    /// The defaults, with `tweak` applied.
    fn limits(tweak: impl FnOnce(&mut RadSecLimits)) -> RadSecLimits {
        let mut l = RadSecLimits::from_config(None);
        tweak(&mut l);
        l
    }

    /// Like `test_pki::spawn_radsec_home`, through `serve_with` so the
    /// connection bounds can be shortened.
    async fn start_serve_with(
        chain: &TestChain,
        server_config: Arc<ServerConfig>,
        limits: RadSecLimits,
    ) -> (SocketAddr, Arc<NasRegistry>, TestPaths) {
        start_serve_checking(chain, server_config, limits, None).await
    }

    /// [`start_serve_with`], checking NAS certificates per `revocation`.
    async fn start_serve_checking(
        chain: &TestChain,
        server_config: Arc<ServerConfig>,
        limits: RadSecLimits,
        revocation: Option<crate::config::RevocationConfig>,
    ) -> (SocketAddr, Arc<NasRegistry>, TestPaths) {
        let paths = chain.write_to_tempdir();
        let cfg = RadSecConfig {
            listen_address: "127.0.0.1".to_string(),
            listen_port: 0,
            cert_path: paths.server_cert.clone(),
            key_path: paths.server_key.clone(),
            client_ca_path: paths.ca.clone(),
            revocation,
        };
        // On its own thread: with CRL fetching on, this builds a blocking
        // HTTP client, which must not happen on a runtime thread.
        let tls_config = std::thread::spawn(move || build_server_config(&cfg).unwrap())
            .join()
            .unwrap();
        let acceptor = TlsAcceptor::from(tls_config);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = NasRegistry::new();
        let reg = Arc::clone(&registry);
        tokio::spawn(async move {
            let _ = serve_with(listener, acceptor, server_config, reg, limits).await;
        });
        (addr, registry, paths)
    }

    /// While the certificate check of one NAS hangs, on a server with one
    /// async worker, another NAS connects and gets an answer; the first one
    /// gets its answer once the check ends.
    ///
    /// The NASes run on a runtime of their own, so that a blocked server
    /// cannot stop the clock of their time limits.
    #[test]
    fn slow_nas_certificate_check_delays_no_other_connection() {
        use crate::test_pki::{GatedVerifier, OpenOnDrop, PROMPT};

        let slow_nas = gen_chain();
        let other_nas = gen_chain();
        let mut client_cas = RootCertStore::empty();
        client_cas.add(slow_nas.ca_der.clone()).unwrap();
        client_cas.add(other_nas.ca_der.clone()).unwrap();
        // Both trust the CA of the server's certificate.
        let other_nas = TestChain {
            ca_der: slow_nas.ca_der.clone(),
            ..other_nas
        };

        let provider = usg_fips_tls::provider::fips_provider_arc();
        let webpki = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_cas),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let verifier = GatedVerifier::new(webpki, slow_nas.client_cert_der.clone());
        let paths = slow_nas.write_to_tempdir();
        let tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(
                crate::tls_certs::load_cert_chain(&paths.server_cert).unwrap(),
                crate::tls_certs::load_private_key(&paths.server_key)
                    .unwrap()
                    .clone_key(),
            )
            .unwrap();

        let runtime = |workers| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
                .unwrap()
        };
        let (server, clients) = (runtime(1), runtime(2));
        let _gate = OpenOnDrop(Arc::clone(&verifier));
        let listener = server
            .block_on(TcpListener::bind(("127.0.0.1", 0)))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        server.spawn(serve_with(
            listener,
            TlsAcceptor::from(Arc::new(tls_config)),
            lenient_server_config(&[]),
            NasRegistry::new(),
            // The held handshake must not end by its own time limit.
            limits(|l| l.handshake_timeout = 3 * PROMPT),
        ));

        // The reply's code and Identifier. In TLS 1.3 the client finishes its
        // handshake before the server has checked its certificate.
        let ask = |nas: TestChain, id: u8| {
            clients.spawn(async move {
                let mut tls = connect(&nas, addr).await.unwrap();
                send_status(&mut tls, id).await;
                let reply = read_frame(&mut tls, 2 * PROMPT).await?;
                Some((reply[0], reply[1]))
            })
        };
        let slow = ask(slow_nas, 1);
        verifier.wait_started(1, PROMPT);

        let other = ask(other_nas, 2);
        let answered = clients.block_on(async { tokio::time::timeout(PROMPT, other).await });
        assert_eq!(
            answered.expect("answered during the check").unwrap(),
            Some((2, 2)),
            "the other NAS gets its Access-Accept"
        );
        assert!(!slow.is_finished(), "the check is still held");

        verifier.open(false);
        assert_eq!(clients.block_on(slow).unwrap(), Some((2, 1)));
        assert_eq!(verifier.started(), 1);
    }

    async fn connect(
        chain: &TestChain,
        addr: SocketAddr,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(
            chain,
            usg_fips_tls::provider::fips_provider(),
        )));
        let stream = TcpStream::connect(addr).await?;
        connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
    }

    /// Read one whole RADIUS frame, or `None` if nothing arrives in `wait`.
    async fn read_frame(tls: &mut (impl AsyncReadExt + Unpin), wait: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(wait, async {
            let mut header = [0u8; RADIUS_HEADER_LEN];
            tls.read_exact(&mut header).await.ok()?;
            let length = u16::from_be_bytes([header[2], header[3]]) as usize;
            let mut frame = vec![0u8; length];
            frame[..RADIUS_HEADER_LEN].copy_from_slice(&header);
            tls.read_exact(&mut frame[RADIUS_HEADER_LEN..]).await.ok()?;
            Some(frame)
        })
        .await
        .ok()
        .flatten()
    }

    /// Poll until `f` holds or 5 s pass.
    async fn eventually(mut f: impl FnMut() -> bool) -> bool {
        for _ in 0..500 {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        f()
    }

    fn load(c: &std::sync::atomic::AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }

    const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// Write one Status-Server request with identifier `id`.
    async fn send_status(tls: &mut (impl AsyncWriteExt + Unpin), id: u8) {
        tls.write_all(&status_server_packet(id)).await.unwrap();
        tls.flush().await.unwrap();
    }

    /// Wait (bounded) for the server to close `tls`: EOF or an error, with
    /// no RADIUS reply first.
    async fn assert_closed_without_reply(tls: &mut (impl AsyncReadExt + Unpin)) {
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut byte))
            .await
            .expect("the server closes the connection");
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    }

    /// RFC 6613 §2.6.1 / §2.6.4: an over-limit RadSec request is never
    /// silently lost on an open connection. Within the backpressure bound it
    /// is answered late on the same connection; past the bound the server
    /// closes the connection (so the NAS may resend on a new one) and
    /// releases its slot.
    #[tokio::test]
    async fn radsec_rate_limit_backpressure_answers_late_or_closes() {
        let chain = gen_chain();

        // (a) 5 rps, burst 1: the second frame waits about 200 ms, well
        // inside the default 5 s bound, and is answered, not dropped.
        let server_config = limited_server_config(|c| {
            c.rate_limit_per_client_rps = Some(5);
            c.rate_limit_per_client_burst = Some(1);
        });
        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        let delayed = load(&RADSEC_FRAMES_DELAYED);
        send_status(&mut tls, 1).await;
        send_status(&mut tls, 2).await;
        let first = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
        assert_eq!((first[0], first[1]), (2, 1));
        let second = read_frame(&mut tls, Duration::from_secs(5))
            .await
            .expect("an over-limit frame is answered late, not lost");
        assert_eq!((second[0], second[1]), (2, 2));
        assert!(load(&RADSEC_FRAMES_DELAYED) > delayed);

        // (b) 1 rps, burst 1, a 100 ms bound: the second frame would need
        // about 1 s, so the connection is closed and the slot released.
        let server_config = limited_server_config(|c| {
            c.rate_limit_per_client_rps = Some(1);
            c.rate_limit_per_client_burst = Some(1);
            c.max_concurrent_connections = Some(1);
        });
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.backpressure_max_wait = Duration::from_millis(100)),
        )
        .await;
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 1).await;
        let first = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
        assert_eq!((first[0], first[1]), (2, 1));

        let closes = load(&crate::ratelimit::RADSEC_CLOSED_RATE_LIMIT);
        let dropped = load(&crate::ratelimit::REQUESTS_DROPPED_PER_SOURCE_RATE);
        send_status(&mut tls, 2).await;
        assert_closed_without_reply(&mut tls).await;
        assert!(load(&crate::ratelimit::RADSEC_CLOSED_RATE_LIMIT) > closes);
        assert!(load(&crate::ratelimit::REQUESTS_DROPPED_PER_SOURCE_RATE) > dropped);
        assert!(
            eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
            "the closed connection released its slot"
        );

        // Equivalent to the bucket refilling: a new connection is served.
        limiter.forget_source(LOOPBACK);
        let mut tls = connect(&chain, addr).await.expect("the slot is free");
        send_status(&mut tls, 3).await;
        let reply = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
        assert_eq!((reply[0], reply[1]), (2, 3));
    }

    /// An accounting store that fails while `failing` is set and counts calls.
    struct ToggleStore {
        failing: std::sync::atomic::AtomicBool,
        calls: std::sync::atomic::AtomicUsize,
    }

    type AcctFut<'a> = std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        crate::accounting::AccountingResult,
                        radius_proto::AccountingError,
                    >,
                > + Send
                + 'a,
        >,
    >;

    impl ToggleStore {
        fn answer(&self) -> AcctFut<'_> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let failing = self.failing.load(Ordering::SeqCst);
            Box::pin(async move {
                if failing {
                    Err(radius_proto::AccountingError::InvalidAttributeValue {
                        attribute: "file_write",
                        reason: "No space left on device".to_string(),
                    })
                } else {
                    Ok(crate::accounting::AccountingResult::Success)
                }
            })
        }
    }

    impl crate::accounting::AccountingHandler for ToggleStore {
        fn handle_start(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_stop(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_interim_update(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_accounting_on(&self, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_accounting_off(&self, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
    }

    /// An Accounting-Request Start signed with the RadSec secret.
    fn accounting_start_packet(id: u8) -> (Vec<u8>, [u8; 16]) {
        use radius_proto::attributes::{Attribute, AttributeType};
        let mut p = Packet::new(Code::AccountingRequest, id, [0u8; 16]);
        for (kind, value) in [
            (AttributeType::AcctStatusType, vec![0, 0, 0, 1]),
            (AttributeType::AcctSessionId, b"radsec-sess-1".to_vec()),
            (AttributeType::UserName, b"alice".to_vec()),
        ] {
            p.add_attribute(Attribute::new(kind as u8, value).unwrap());
        }
        p.authenticator = calculate_accounting_request_authenticator(&p, RADSEC_SECRET);
        (p.encode().unwrap(), p.authenticator)
    }

    /// RFC 2866 §2 + RFC 6613 §2.6.1: an Accounting-Request whose record is
    /// not stored gets no response, and the server closes the connection so
    /// the NAS may resend it on a new one, where it is processed and
    /// answered. RFC 6613 §2.6.1 also discards a closed connection's cached
    /// replies: a later resend on a third connection is processed again
    /// rather than dropped as a duplicate from another address.
    #[tokio::test]
    async fn radsec_unstored_accounting_closes_connection_and_resend_is_processed() {
        let chain = gen_chain();
        let store = Arc::new(ToggleStore {
            failing: std::sync::atomic::AtomicBool::new(true),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let config = crate::config::Config {
            strict_rfc_compliance: false,
            ..crate::config::Config::default()
        };
        let handler: Arc<dyn crate::accounting::AccountingHandler> = store.clone();
        let server_config = Arc::new(
            ServerConfig::from_config(config, Arc::new(crate::server::SimpleAuthHandler::new()))
                .unwrap()
                .with_accounting_handler(handler),
        );
        let cache = Arc::clone(&server_config.request_cache);
        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;
        let (request, request_auth) = accounting_start_packet(7);

        // (a) Store down: no Accounting-Response, the connection is closed.
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 1).await;
        let status = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
        assert_eq!((status[0], status[1]), (2, 1), "connection is OKAY first");
        let closes = load(&RADSEC_CLOSED_ACCOUNTING_NOT_STORED);
        tls.write_all(&request).await.unwrap();
        tls.flush().await.unwrap();
        assert_closed_without_reply(&mut tls).await;
        assert!(load(&RADSEC_CLOSED_ACCOUNTING_NOT_STORED) > closes);
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);

        // (b) Store healed: the resend on a new connection is processed.
        store.failing.store(false, Ordering::SeqCst);
        let answer = |reply: Option<Vec<u8>>| {
            let reply = Packet::decode(&reply.expect("answered")).unwrap();
            assert_eq!(
                (reply.code, reply.identifier),
                (Code::AccountingResponse, 7)
            );
            assert!(verify_response_authenticator(
                &reply,
                &request_auth,
                RADSEC_SECRET
            ));
        };
        let mut tls = connect(&chain, addr).await.unwrap();
        tls.write_all(&request).await.unwrap();
        tls.flush().await.unwrap();
        answer(read_frame(&mut tls, Duration::from_secs(5)).await);
        assert_eq!(store.calls.load(Ordering::SeqCst), 2);

        // (c) That connection closes: its cached reply is discarded, so a
        // resend on a third connection is processed (at-least-once), not
        // dropped as a duplicate from another source port.
        drop(tls);
        assert!(
            eventually(|| cache.is_empty()).await,
            "the closed connection's cache entries are purged"
        );
        let mut tls = connect(&chain, addr).await.unwrap();
        tls.write_all(&request).await.unwrap();
        tls.flush().await.unwrap();
        answer(read_frame(&mut tls, Duration::from_secs(5)).await);
        assert_eq!(store.calls.load(Ordering::SeqCst), 3);
    }

    /// SEC-011: the RFC 6613 §2.6.1 close-time purge (a full-cache scan) runs
    /// only for a connection that carried a request. A failed handshake, or
    /// an mTLS connection that sent nothing, leaves the cache untouched (a
    /// planted entry for its source survives); one that sent a request has
    /// that source's entries purged.
    #[tokio::test]
    async fn radsec_purge_runs_only_after_a_request() {
        let chain = gen_chain();
        let server_config = limited_server_config(|_| {});
        let cache = Arc::clone(&server_config.request_cache);
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;
        // An answered entry from `source`, as a request on that connection
        // would leave behind.
        let plant = |source: SocketAddr, id: u8| {
            let fp = crate::cache::RequestFingerprint::new(source.ip(), id, &[id; 16]);
            let digest = [id; crate::cache::DIGEST_LEN];
            cache.admit(fp.clone(), source, digest);
            cache.store_reply(&fp, &digest, &[id]);
        };
        let slot_released = || limiter.get_connection_count(LOOPBACK) == 0;

        // (a) Failed handshake: no purge.
        let mut junk = TcpStream::connect(addr).await.unwrap();
        plant(junk.local_addr().unwrap(), 1);
        junk.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        drop(junk);
        assert!(eventually(slot_released).await);
        assert_eq!(cache.len(), 1, "a failed handshake does not purge");

        // (b) mTLS connection that sends no request: no purge.
        let tls = connect(&chain, addr).await.unwrap();
        plant(tls.get_ref().0.local_addr().unwrap(), 2);
        drop(tls);
        assert!(eventually(slot_released).await);
        assert_eq!(cache.len(), 2, "an unused connection does not purge");

        // (c) A connection that carried a request: its source is purged.
        let mut tls = connect(&chain, addr).await.unwrap();
        plant(tls.get_ref().0.local_addr().unwrap(), 3);
        send_status(&mut tls, 9).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
        drop(tls);
        assert!(
            eventually(|| cache.len() == 2).await,
            "the used connection's entries are purged, the others kept"
        );
    }

    /// A new source that the limiter cannot track (map full) is closed at
    /// once: waiting would not free a slot, and admitting it untracked would
    /// fail open.
    #[tokio::test]
    async fn radsec_tracker_full_closes_connection() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| {
            c.rate_limit_per_client_rps = Some(1);
            c.rate_limit_per_client_burst = Some(100);
            c.rate_limit_global_rps = Some(0);
            c.rate_limit_max_tracked_sources = Some(1);
        });
        let limiter = Arc::clone(&server_config.rate_limiter);
        // Another source holds the only slot, with a drained (unsweepable)
        // bucket.
        let other: IpAddr = "192.0.2.10".parse().unwrap();
        while limiter.check(other).await == RateLimitDecision::Allowed {}

        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        let closes = load(&crate::ratelimit::RADSEC_CLOSED_TRACKER_FULL);
        send_status(&mut tls, 1).await;
        assert_closed_without_reply(&mut tls).await;
        assert!(load(&crate::ratelimit::RADSEC_CLOSED_TRACKER_FULL) > closes);
        assert!(eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await);
    }

    /// RFC 6613 §2.6.7: an established connection with no inbound frame for
    /// the idle timeout is closed and its slot released. RFC 5176 §2.3: a
    /// CoA pending on it is not cut short by the idle close; its caller
    /// times out first (`Timeout`, not `ConnectionClosed`), and the idle
    /// close follows.
    #[tokio::test]
    async fn radsec_idle_connection_is_closed_and_slot_released() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(1));
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.idle_timeout = Duration::from_secs(1)),
        )
        .await;

        let mut tls = connect(&chain, addr).await.unwrap();
        // One frame first: activity resets the idle deadline.
        send_status(&mut tls, 1).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
        assert!(
            eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await,
            "NAS did not register under its cert CN"
        );
        assert_eq!(limiter.get_connection_count(LOOPBACK), 1);

        // The NAS goes silent: it reads the Disconnect-Request but never
        // answers, so nothing inbound arrives. The caller's 2 s timeout is
        // longer than the 1 s idle timeout.
        let idle_closes = load(&RADSEC_CLOSED_IDLE);
        let session = crate::coa::SessionKey {
            acct_session_id: Some("sess-1".into()),
            ..Default::default()
        };
        let err = registry
            .send(
                "switch-eth0",
                crate::coa::disconnect_request(&session).unwrap(),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::coa::CoaError::Timeout),
            "the idle close waits for the pending CoA's own timeout, got {err:?}"
        );
        // The connection outlived the idle timeout while the CoA was pending
        // (the hold runs a grace period past the caller's timeout).
        assert_eq!(limiter.get_connection_count(LOOPBACK), 1);

        // Then the idle close fires and releases the slot.
        assert!(
            eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
            "the idle connection released its slot"
        );
        assert!(load(&RADSEC_CLOSED_IDLE) > idle_closes);

        // The peer sees the close (after the Disconnect-Request it was sent).
        assert!(read_frame(&mut tls, Duration::from_secs(1)).await.is_some());
        assert_closed_without_reply(&mut tls).await;

        // The slot is usable again.
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 2).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
    }

    /// RFC 5176 §2.3: a connection with a CoA/Disconnect still awaiting its
    /// reply is not idle. A NAS that answers after the idle timeout has
    /// passed (and sends nothing else) still delivers its ACK to the caller.
    #[tokio::test]
    async fn radsec_pending_coa_defers_idle_close_until_answered() {
        use radius_proto::calculate_response_authenticator;

        let chain = gen_chain();
        let (addr, registry, _dir) = start_serve_with(
            &chain,
            limited_server_config(|_| {}),
            limits(|l| l.idle_timeout = Duration::from_secs(1)),
        )
        .await;
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 1).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
        assert!(eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await);

        // NAS: read the Disconnect-Request, stay silent for 1.5 x the idle
        // timeout, then answer.
        let nas = tokio::spawn(async move {
            let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
            let req = Packet::decode(&frame).unwrap();
            assert_eq!(req.code, Code::DisconnectRequest);
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let mut ack = Packet::new(Code::DisconnectAck, req.identifier, [0u8; 16]);
            ack.authenticator =
                calculate_response_authenticator(&ack, &req.authenticator, RADSEC_SECRET);
            tls.write_all(&ack.encode().unwrap()).await.unwrap();
            tls.flush().await.unwrap();
            tls
        });

        let session = crate::coa::SessionKey {
            acct_session_id: Some("sess-2".into()),
            ..Default::default()
        };
        let reply = registry
            .send(
                "switch-eth0",
                crate::coa::disconnect_request(&session).unwrap(),
                Duration::from_secs(5),
            )
            .await
            .expect("the ACK arrives after the idle timeout on the same connection");
        assert_eq!(reply.code, Code::DisconnectAck);
        drop(nas.await.unwrap());
    }

    /// SEC-007 / RFC 6613 §2.6.7: a response write to a peer that stops
    /// reading is bounded by the write timeout; the error closes the
    /// connection and is counted.
    #[tokio::test]
    async fn radsec_response_write_to_non_reading_peer_times_out() {
        let server_config = limited_server_config(|_| {});
        let lim = limits(|l| l.write_timeout = Duration::from_millis(100));
        let peer = SocketAddr::new(LOOPBACK, 40_000);
        let frame = status_server_packet(1);
        let mut requests = SentRequests::default();

        // A reading peer gets its response.
        let (mut wr, mut nas) = tokio::io::duplex(RADIUS_MAX_LEN);
        dispatch_inbound(
            &frame,
            peer,
            LOOPBACK,
            &server_config,
            &mut wr,
            &mut requests,
            &lim,
        )
        .await
        .unwrap();
        let reply = read_frame(&mut nas, Duration::from_secs(1)).await.unwrap();
        assert_eq!((reply[0], reply[1]), (2, 1));

        // A peer that never reads: an 8-octet pipe cannot take the
        // 38-octet response.
        // A new Identifier, so the duplicate cache does not absorb it.
        let frame = status_server_packet(2);
        let (mut wr, _nas) = tokio::io::duplex(8);
        let before = load(&RADSEC_CLOSED_WRITE_TIMEOUT);
        let err = dispatch_inbound(
            &frame,
            peer,
            LOOPBACK,
            &server_config,
            &mut wr,
            &mut requests,
            &lim,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RadSecError::WriteTimeout(_)), "{err:?}");
        assert!(load(&RADSEC_CLOSED_WRITE_TIMEOUT) > before);
    }

    /// SEC-007: a CoA/Disconnect write to a peer that stops reading is
    /// bounded too, and its caller fails cleanly once the connection ends.
    #[tokio::test]
    async fn radsec_coa_write_to_non_reading_peer_times_out() {
        let (mut wr, _nas) = tokio::io::duplex(8);
        let mut requests = SentRequests::default();
        let mut next_id = 0u8;
        let (job, reply_rx) = disconnect_job("sess-3");
        let before = load(&RADSEC_CLOSED_WRITE_TIMEOUT);
        let err = send_coa(
            job,
            &mut wr,
            &mut requests,
            &mut next_id,
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RadSecError::WriteTimeout(_)), "{err:?}");
        assert!(load(&RADSEC_CLOSED_WRITE_TIMEOUT) > before);

        // `serve_frames` returns the error, dropping its requests: the
        // caller's await resolves (to `CoaError::ConnectionClosed`).
        drop(requests);
        assert!(reply_rx.await.is_err());
    }

    /// The global connection cap refuses at accept even when the per-IP cap
    /// is unlimited, and a closed connection frees its global permit.
    #[tokio::test]
    async fn radsec_global_connection_cap_refuses_and_releases() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(0));
        let (addr, _registry, _dir) =
            start_serve_with(&chain, server_config, limits(|l| l.max_connections = 1)).await;

        let mut a = connect(&chain, addr)
            .await
            .expect("A holds the only permit");
        send_status(&mut a, 1).await;
        assert!(read_frame(&mut a, Duration::from_secs(5)).await.is_some());

        let before = load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED_GLOBAL);
        assert!(
            connect(&chain, addr).await.is_err(),
            "B is closed at accept by the global cap"
        );
        assert!(load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED_GLOBAL) > before);

        drop(a);
        // The permit is released once A's task ends; retry until then.
        let mut served = false;
        for _ in 0..50 {
            if let Ok(mut c) = connect(&chain, addr).await {
                send_status(&mut c, 3).await;
                served = read_frame(&mut c, Duration::from_secs(5)).await.is_some();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(served, "closing A frees the global permit");
    }

    #[test]
    fn radsec_limits_come_from_config() {
        let d = RadSecLimits::from_config(None);
        assert_eq!(d.handshake_timeout, RADSEC_HANDSHAKE_TIMEOUT);
        assert_eq!(d.idle_timeout, RADSEC_IDLE_TIMEOUT);
        assert_eq!(d.max_connections, RADSEC_MAX_CONNECTIONS);
        assert_eq!(d.backpressure_max_wait, RADSEC_BACKPRESSURE_MAX_WAIT);
        assert_eq!(
            RadSecLimits::from_config(Some(&crate::config::Config::default())),
            d
        );

        let config = crate::config::Config {
            radsec_handshake_timeout_secs: Some(45),
            radsec_idle_timeout_secs: Some(600),
            radsec_max_connections: Some(10),
            ..crate::config::Config::default()
        };
        let l = RadSecLimits::from_config(Some(&config));
        assert_eq!(l.handshake_timeout, Duration::from_secs(45));
        assert_eq!(l.idle_timeout, Duration::from_secs(600));
        assert_eq!(l.max_connections, 10);
    }

    #[tokio::test]
    async fn radsec_connection_cap_refuses_and_releases() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(1));
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;

        let mut a = connect(&chain, addr).await.expect("A holds the only slot");
        a.write_all(&status_server_packet(1)).await.unwrap();
        a.flush().await.unwrap();
        assert!(read_frame(&mut a, Duration::from_secs(5)).await.is_some());
        assert_eq!(limiter.get_connection_count(LOOPBACK), 1);

        let before = load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED);
        assert!(
            connect(&chain, addr).await.is_err(),
            "B is closed at accept, before the handshake"
        );
        assert!(load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED) > before);

        drop(a);
        assert!(
            eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
            "closing A releases its slot"
        );
        let mut c = connect(&chain, addr).await.expect("C gets the freed slot");
        c.write_all(&status_server_packet(3)).await.unwrap();
        c.flush().await.unwrap();
        let reply = read_frame(&mut c, Duration::from_secs(5)).await.unwrap();
        assert_eq!((reply[0], reply[1]), (2, 3));
    }

    #[tokio::test]
    async fn radsec_handshake_timeout_frees_slot() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(1));
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.handshake_timeout = Duration::from_secs(1)),
        )
        .await;

        // Open TCP and send nothing: the slot is held from accept ...
        let before = load(&RADSEC_HANDSHAKE_TIMEOUTS);
        let mut idle = TcpStream::connect(addr).await.unwrap();
        assert!(eventually(|| limiter.get_connection_count(LOOPBACK) == 1).await);

        // ... until the handshake timeout closes the connection.
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), idle.read(&mut byte))
            .await
            .expect("the server closes a silent peer");
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
        assert!(
            eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
            "the timed-out handshake released its slot"
        );
        assert!(load(&RADSEC_HANDSHAKE_TIMEOUTS) > before);

        // The slot is usable again.
        let mut tls = connect(&chain, addr).await.unwrap();
        tls.write_all(&status_server_packet(4)).await.unwrap();
        tls.flush().await.unwrap();
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
    }

    #[tokio::test]
    async fn radsec_coa_reply_not_rate_limited() {
        use radius_proto::calculate_response_authenticator;

        let chain = gen_chain();
        let server_config = limited_server_config(|c| {
            c.rate_limit_per_client_rps = Some(1);
            c.rate_limit_per_client_burst = Some(1);
        });
        let (addr, registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;
        let mut tls = connect(&chain, addr).await.unwrap();

        // Spend the burst of one.
        tls.write_all(&status_server_packet(1)).await.unwrap();
        tls.flush().await.unwrap();
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());

        // NAS side: answer the Disconnect-Request with a Disconnect-ACK.
        let nas = tokio::spawn(async move {
            let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
            let req = Packet::decode(&frame).unwrap();
            assert_eq!(req.code, Code::DisconnectRequest);
            let mut ack = Packet::new(Code::DisconnectAck, req.identifier, [0u8; 16]);
            ack.authenticator =
                calculate_response_authenticator(&ack, &req.authenticator, RADSEC_SECRET);
            tls.write_all(&ack.encode().unwrap()).await.unwrap();
            tls.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        assert!(
            eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await,
            "NAS did not register under its cert CN"
        );
        let session = crate::coa::SessionKey {
            acct_session_id: Some("sess-1".into()),
            ..Default::default()
        };
        let reply = registry
            .send(
                "switch-eth0",
                crate::coa::disconnect_request(&session).unwrap(),
                Duration::from_secs(2),
            )
            .await
            .expect("a CoA/Disconnect reply is not rate limited");
        assert_eq!(reply.code, Code::DisconnectAck);
        nas.await.unwrap();
    }

    /// A peer that fails the TLS handshake (sends non-TLS bytes) is closed
    /// and releases its connection slot without waiting for the timeout;
    /// repeated failures never accumulate slots.
    #[tokio::test]
    async fn qa_radsec_tls_failure_releases_slot() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(1));
        let limiter = Arc::clone(&server_config.rate_limiter);
        // A long timeout, so only the TLS error path can free the slot quickly.
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.handshake_timeout = Duration::from_secs(60)),
        )
        .await;

        for _ in 0..5 {
            let mut junk = TcpStream::connect(addr).await.unwrap();
            junk.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut byte = [0u8; 64];
            let closed = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match junk.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => continue, // a TLS alert, then EOF
                    }
                }
            })
            .await;
            assert!(closed.is_ok(), "the server closes a non-TLS peer");
            assert!(
                eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
                "a failed handshake released its slot"
            );
        }

        let mut tls = connect(&chain, addr).await.expect("slot available");
        tls.write_all(&status_server_packet(7)).await.unwrap();
        tls.flush().await.unwrap();
        let reply = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
        assert_eq!((reply[0], reply[1]), (2, 7));
    }

    /// Status-Server is rate limited like every request code on RadSec (no
    /// watchdog bypass). Under the global limit an over-limit frame is
    /// answered late (backpressure); one that cannot be admitted within the
    /// bound closes the connection, counted as `global_rate`, and releases
    /// its slot.
    #[tokio::test]
    async fn qa_radsec_global_limit_backpressure_answers_late_or_closes() {
        let chain = gen_chain();

        // (a) Global 5 rps, burst 1: the second frame waits about 200 ms.
        let server_config = limited_server_config(|c| {
            c.rate_limit_global_rps = Some(5);
            c.rate_limit_global_burst = Some(1);
        });
        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        let delayed = load(&RADSEC_FRAMES_DELAYED);
        send_status(&mut tls, 1).await;
        send_status(&mut tls, 2).await;
        assert_eq!(
            read_frame(&mut tls, Duration::from_secs(5)).await.unwrap()[1],
            1
        );
        let second = read_frame(&mut tls, Duration::from_secs(5))
            .await
            .expect("a frame over the global limit is answered late, not lost");
        assert_eq!((second[0], second[1]), (2, 2));
        assert!(load(&RADSEC_FRAMES_DELAYED) > delayed);

        // (b) Global 1 rps, burst 1, 100 ms bound: closed, slot released.
        let server_config = limited_server_config(|c| {
            c.rate_limit_global_rps = Some(1);
            c.rate_limit_global_burst = Some(1);
        });
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.backpressure_max_wait = Duration::from_millis(100)),
        )
        .await;
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 1).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
        assert_eq!(limiter.get_connection_count(LOOPBACK), 1);

        let closes = load(&crate::ratelimit::RADSEC_CLOSED_RATE_LIMIT);
        let dropped = load(&crate::ratelimit::REQUESTS_DROPPED_GLOBAL_RATE);
        send_status(&mut tls, 2).await;
        assert_closed_without_reply(&mut tls).await;
        assert!(load(&crate::ratelimit::RADSEC_CLOSED_RATE_LIMIT) > closes);
        assert!(load(&crate::ratelimit::REQUESTS_DROPPED_GLOBAL_RATE) > dropped);
        assert!(
            eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
            "the closed connection released its slot"
        );
    }

    // --- QA round 2: connection bounds, idle/CoA hold, backpressure ---

    /// Read until the server closes `rd` (EOF or error) and return how many
    /// octets arrived first, or `None` if it is still open after `wait`.
    async fn octets_before_close(
        rd: &mut (impl AsyncReadExt + Unpin),
        wait: Duration,
    ) -> Option<usize> {
        tokio::time::timeout(wait, async {
            let mut total = 0;
            let mut chunk = [0u8; 256];
            loop {
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => return total,
                    Ok(n) => total += n,
                }
            }
        })
        .await
        .ok()
    }

    /// The three new keys reach the listener through `serve` (the production
    /// path, `RadSecLimits::from_config`), not only through `serve_with`:
    /// a 1 s handshake timeout closes a silent peer long before the 30 s
    /// default, a global cap of 1 refuses a second connection, and a 1 s
    /// idle timeout closes an established one.
    #[tokio::test]
    async fn qa_radsec_config_keys_reach_the_listener() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| {
            c.radsec_handshake_timeout_secs = Some(1);
            c.radsec_idle_timeout_secs = Some(1);
            c.radsec_max_connections = Some(1);
            c.max_concurrent_connections = Some(0); // per-IP cap off
        });
        let (addr, _registry, _dir) =
            crate::test_pki::spawn_radsec_home(&chain, false, server_config).await;

        // Handshake timeout from the config.
        let before = load(&RADSEC_HANDSHAKE_TIMEOUTS);
        let start = tokio::time::Instant::now();
        let mut silent = TcpStream::connect(addr).await.unwrap();
        assert_eq!(
            octets_before_close(&mut silent, Duration::from_secs(10)).await,
            Some(0),
            "a silent peer is closed by the configured 1 s handshake timeout"
        );
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(load(&RADSEC_HANDSHAKE_TIMEOUTS) > before);

        // Global cap from the config. The silent peer's permit is freed when
        // its task ends; retry until then.
        let mut a = None;
        for _ in 0..50 {
            if let Ok(c) = connect(&chain, addr).await {
                a = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut a = a.expect("A gets the only permit");
        send_status(&mut a, 1).await;
        assert!(read_frame(&mut a, Duration::from_secs(5)).await.is_some());
        let refused = load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED_GLOBAL);
        assert!(
            connect(&chain, addr).await.is_err(),
            "radsec_max_connections = 1 refuses B"
        );
        assert!(load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED_GLOBAL) > refused);

        // Idle timeout from the config.
        let idle = load(&RADSEC_CLOSED_IDLE);
        assert_eq!(
            octets_before_close(&mut a, Duration::from_secs(10)).await,
            Some(0),
            "the configured 1 s idle timeout closes A with nothing sent"
        );
        assert!(load(&RADSEC_CLOSED_IDLE) > idle);
    }

    /// SEC-002: the global cap refuses at accept, before any TLS byte is
    /// read and before the per-IP slot is taken. The refused peer is closed
    /// at once (not after the 60 s handshake timeout), and the per-IP count
    /// is unchanged by the refusal.
    #[tokio::test]
    async fn qa_radsec_global_cap_refuses_before_tls_and_per_ip_slot() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(10));
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| {
                l.max_connections = 1;
                l.handshake_timeout = Duration::from_secs(60);
            }),
        )
        .await;

        let mut a = connect(&chain, addr).await.unwrap();
        send_status(&mut a, 1).await;
        assert!(read_frame(&mut a, Duration::from_secs(5)).await.is_some());
        assert_eq!(limiter.get_connection_count(LOOPBACK), 1);

        for _ in 0..3 {
            let refused = load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED_GLOBAL);
            let mut b = TcpStream::connect(addr).await.unwrap();
            // A ClientHello would be ignored too: the server never reads.
            assert_eq!(
                octets_before_close(&mut b, Duration::from_secs(5)).await,
                Some(0),
                "refused at accept, well before the 60 s handshake timeout"
            );
            assert!(load(&crate::ratelimit::RADSEC_CONNECTIONS_REFUSED_GLOBAL) > refused);
            assert_eq!(
                limiter.get_connection_count(LOOPBACK),
                1,
                "a globally refused connection never takes a per-IP slot"
            );
        }

        // A is still served.
        send_status(&mut a, 2).await;
        let reply = read_frame(&mut a, Duration::from_secs(5)).await.unwrap();
        assert_eq!((reply[0], reply[1]), (2, 2));
    }

    /// RFC 6613 §2.6.7 idle timeout: a peer that trickles one octet of a
    /// frame at a time never completes a frame, so it does not reset the
    /// idle deadline and cannot keep its slot.
    #[tokio::test]
    async fn qa_radsec_partial_frame_trickle_does_not_reset_idle() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(1));
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.idle_timeout = Duration::from_secs(1)),
        )
        .await;
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 1).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());

        let idle = load(&RADSEC_CLOSED_IDLE);
        let (mut rd, mut wr) = tokio::io::split(tls);
        // 38 octets at one per 200 ms: the frame would complete after 7.6 s.
        let trickle = tokio::spawn(async move {
            for byte in status_server_packet(2) {
                if wr.write_all(&[byte]).await.is_err() || wr.flush().await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        let start = tokio::time::Instant::now();
        assert_eq!(
            octets_before_close(&mut rd, Duration::from_secs(6)).await,
            Some(0),
            "the trickling peer is closed by the idle timeout, with no reply"
        );
        assert!(start.elapsed() < Duration::from_millis(7600));
        assert!(load(&RADSEC_CLOSED_IDLE) > idle);
        assert!(
            eventually(|| limiter.get_connection_count(LOOPBACK) == 0).await,
            "the idle-closed connection released its slot"
        );
        trickle.abort();
    }

    /// The idle deadline is reset by every complete inbound frame: a NAS
    /// sending a request every 400 ms keeps its connection for three times
    /// the 1 s idle timeout, then is closed once it goes silent.
    #[tokio::test]
    async fn qa_radsec_active_connection_outlives_idle_timeout() {
        let chain = gen_chain();
        let server_config = limited_server_config(|c| c.max_concurrent_connections = Some(1));
        let limiter = Arc::clone(&server_config.rate_limiter);
        let (addr, _registry, _dir) = start_serve_with(
            &chain,
            server_config,
            limits(|l| l.idle_timeout = Duration::from_secs(1)),
        )
        .await;
        let mut tls = connect(&chain, addr).await.unwrap();
        for id in 1..=8u8 {
            send_status(&mut tls, id).await;
            let reply = read_frame(&mut tls, Duration::from_secs(5))
                .await
                .expect("an active connection is not idle-closed");
            assert_eq!((reply[0], reply[1]), (2, id));
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(limiter.get_connection_count(LOOPBACK), 1);

        let idle = load(&RADSEC_CLOSED_IDLE);
        assert_eq!(
            octets_before_close(&mut tls, Duration::from_secs(5)).await,
            Some(0)
        );
        assert!(load(&RADSEC_CLOSED_IDLE) > idle);
    }

    /// RFC-009: an inbound frame while a CoA is pending cannot cut the hold
    /// short (the reset is `max(now + idle, coa_hold)`). The NAS answers a
    /// Status-Server right after the Disconnect-Request, then sends the ACK
    /// 2 s later, past `frame + idle timeout` but inside the hold.
    #[tokio::test]
    async fn qa_radsec_inbound_frame_does_not_cut_coa_hold_short() {
        use radius_proto::calculate_response_authenticator;

        let chain = gen_chain();
        let (addr, registry, _dir) = start_serve_with(
            &chain,
            limited_server_config(|_| {}),
            limits(|l| l.idle_timeout = Duration::from_secs(1)),
        )
        .await;
        let mut tls = connect(&chain, addr).await.unwrap();
        send_status(&mut tls, 1).await;
        assert!(read_frame(&mut tls, Duration::from_secs(5)).await.is_some());
        assert!(eventually(|| registry.connected().iter().any(|n| n == "switch-eth0")).await);

        let nas = tokio::spawn(async move {
            let frame = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
            let req = Packet::decode(&frame).unwrap();
            assert_eq!(req.code, Code::DisconnectRequest);
            // Inbound traffic while the CoA is pending.
            send_status(&mut tls, 2).await;
            let reply = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
            assert_eq!((reply[0], reply[1]), (2, 2));
            tokio::time::sleep(Duration::from_millis(2000)).await;
            let mut ack = Packet::new(Code::DisconnectAck, req.identifier, [0u8; 16]);
            ack.authenticator =
                calculate_response_authenticator(&ack, &req.authenticator, RADSEC_SECRET);
            tls.write_all(&ack.encode().unwrap()).await.unwrap();
            tls.flush().await.unwrap();
            tls
        });

        let session = crate::coa::SessionKey {
            acct_session_id: Some("sess-qa".into()),
            ..Default::default()
        };
        let reply = registry
            .send(
                "switch-eth0",
                crate::coa::disconnect_request(&session).unwrap(),
                Duration::from_secs(4),
            )
            .await
            .expect("the hold survives the inbound frame; the late ACK is delivered");
        assert_eq!(reply.code, Code::DisconnectAck);
        drop(nas.await.unwrap());
    }

    fn qa_limiter(rps: u32, burst: u32, global_rps: u32, global_burst: u32) -> RateLimiter {
        RateLimiter::new(crate::ratelimit::RateLimitConfig {
            per_client_rps: rps,
            per_client_burst: burst,
            global_rps,
            global_burst,
            max_concurrent_connections: 0,
            ..Default::default()
        })
    }

    /// Backpressure fails closed at once when no token can ever come (a
    /// zero per-source or global burst), without sleeping to the bound.
    #[tokio::test]
    async fn qa_backpressure_zero_burst_fails_closed_immediately() {
        let bound = Duration::from_secs(5);
        let start = tokio::time::Instant::now();
        assert_eq!(
            admit_with_backpressure(&qa_limiter(10, 0, 0, 0), LOOPBACK, bound).await,
            Err(RateLimitDecision::PerSource)
        );
        assert_eq!(
            admit_with_backpressure(&qa_limiter(0, 0, 10, 0), LOOPBACK, bound).await,
            Err(RateLimitDecision::Global)
        );
        assert!(
            start.elapsed() < bound,
            "no wait for a token that never comes"
        );
    }

    /// A wait that would pass the bound closes at once instead of sleeping
    /// to the deadline, and `TrackerFull` is never waited on.
    #[tokio::test]
    async fn qa_backpressure_denies_without_waiting_past_bound() {
        // 1 rps, burst 1: after one request the next token is ~1 s away.
        let limiter = qa_limiter(1, 1, 0, 0);
        assert_eq!(limiter.check(LOOPBACK).await, RateLimitDecision::Allowed);
        let bound = Duration::from_millis(500);
        let start = tokio::time::Instant::now();
        assert_eq!(
            admit_with_backpressure(&limiter, LOOPBACK, bound).await,
            Err(RateLimitDecision::PerSource)
        );
        assert!(
            start.elapsed() < bound,
            "closed without sleeping to the bound"
        );

        // Cap of one tracked source, held by another IP with a drained bucket.
        let limiter = RateLimiter::new(crate::ratelimit::RateLimitConfig {
            per_client_rps: 1,
            per_client_burst: 1,
            global_rps: 0,
            max_concurrent_connections: 0,
            max_tracked_sources: 1,
            ..Default::default()
        });
        let other: IpAddr = "192.0.2.20".parse().unwrap();
        assert_eq!(limiter.check(other).await, RateLimitDecision::Allowed);
        let start = tokio::time::Instant::now();
        assert_eq!(
            admit_with_backpressure(&limiter, LOOPBACK, Duration::from_secs(5)).await,
            Err(RateLimitDecision::TrackerFull)
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(limiter.client_count(), 1, "no state for the denied source");
    }

    /// An over-limit frame within the bound waits for the next token and
    /// is admitted (counted as delayed); an in-limit frame is not delayed.
    #[tokio::test]
    async fn qa_backpressure_waits_for_the_next_token() {
        let limiter = qa_limiter(20, 1, 0, 0); // a token every 50 ms
        let delayed = load(&RADSEC_FRAMES_DELAYED);
        assert_eq!(
            admit_with_backpressure(&limiter, LOOPBACK, Duration::from_secs(5)).await,
            Ok(())
        );
        let start = tokio::time::Instant::now();
        assert_eq!(
            admit_with_backpressure(&limiter, LOOPBACK, Duration::from_secs(5)).await,
            Ok(())
        );
        let waited = start.elapsed();
        assert!(waited >= Duration::from_millis(30), "waited {waited:?}");
        assert!(waited < Duration::from_secs(5));
        assert!(load(&RADSEC_FRAMES_DELAYED) > delayed);
    }

    /// RadSecLimits edge values: zero is raised to the minimum (validation
    /// rejects it first), a connection cap above `Semaphore::MAX_PERMITS`
    /// is clamped (`Semaphore::new` would panic), and huge timeouts are
    /// accepted and do not overflow when the listener uses them.
    #[tokio::test]
    async fn qa_radsec_limits_edge_values() {
        let zero = crate::config::Config {
            radsec_handshake_timeout_secs: Some(0),
            radsec_idle_timeout_secs: Some(0),
            radsec_max_connections: Some(0),
            ..crate::config::Config::default()
        };
        let l = RadSecLimits::from_config(Some(&zero));
        assert_eq!(l.handshake_timeout, Duration::from_secs(1));
        assert_eq!(l.idle_timeout, Duration::from_secs(1));
        assert_eq!(l.max_connections, 1);

        let huge = crate::config::Config {
            radsec_handshake_timeout_secs: Some(u64::MAX),
            radsec_idle_timeout_secs: Some(u64::MAX),
            radsec_max_connections: Some(usize::MAX),
            ..crate::config::Config::default()
        };
        let l = RadSecLimits::from_config(Some(&huge));
        assert_eq!(l.max_connections, Semaphore::MAX_PERMITS);
        assert_eq!(l.idle_timeout, Duration::from_secs(u64::MAX));

        // The listener runs with them: no overflow panic on accept, on the
        // handshake timeout or on the idle reset after a frame.
        let chain = gen_chain();
        let (addr, _registry, _dir) =
            start_serve_with(&chain, limited_server_config(|_| {}), l).await;
        let mut tls = connect(&chain, addr).await.unwrap();
        for id in 1..=2u8 {
            send_status(&mut tls, id).await;
            let reply = read_frame(&mut tls, Duration::from_secs(5)).await.unwrap();
            assert_eq!((reply[0], reply[1]), (2, id));
        }
    }

    /// A pre-existing configuration without the three new keys still loads
    /// through `Config::from_file` (the production path, which validates)
    /// and gets the documented defaults.
    #[test]
    fn qa_legacy_radsec_config_loads_with_default_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.json");
        std::fs::write(
            &path,
            r#"{
                "listen_address": "0.0.0.0",
                "listen_port": 1812,
                "secret": "legacy-shared-secret",
                "transport": "radsec",
                "clients": [{"address": "10.0.0.0/8", "secret": "legacy-client", "enabled": true}],
                "radsec": {
                    "listen_address": "::",
                    "listen_port": 2083,
                    "cert_path": "/etc/radius/radsec/server.pem",
                    "key_path": "/etc/radius/radsec/server.key",
                    "client_ca_path": "/etc/radius/radsec/nas-ca.pem"
                },
                "rate_limit_per_client_rps": 100,
                "max_concurrent_connections": 100
            }"#,
        )
        .unwrap();
        let config = crate::config::Config::from_file(&path).expect("legacy config loads");
        assert_eq!(config.radsec_handshake_timeout_secs, None);
        assert_eq!(config.radsec_idle_timeout_secs, None);
        assert_eq!(config.radsec_max_connections, None);
        let l = RadSecLimits::from_config(Some(&config));
        assert_eq!(l, RadSecLimits::from_config(None));
        assert_eq!(l.handshake_timeout, Duration::from_secs(30));
        assert_eq!(l.idle_timeout, Duration::from_secs(300));
        assert_eq!(l.max_connections, 4096);
    }

    /// CWE-117: the line about a refused request carries the NAS-Identifier the
    /// peer sent; it is written escaped.
    #[tokio::test]
    async fn radsec_rejected_request_log_escapes_nas_identifier() {
        use crate::log_escape::test_support::{LogCapture, assert_escaped_on, forged_value};
        use radius_proto::attributes::{Attribute, AttributeType};
        use radius_proto::auth::generate_request_authenticator;
        use radius_proto::{Code, Packet};

        const REJECTED: &str = "NAS-Identifier mismatch";

        let chain = gen_chain();
        let server_config = limited_server_config(|c| {
            c.clients = vec![crate::config::Client {
                address: "127.0.0.1/32".to_string(),
                // Unused over RadSec (RFC 6614 §2.3 fixes the secret).
                secret: hex::encode(rand::RngExt::random::<[u8; 16]>(&mut rand::rng())).into(),
                name: Some("nas".to_string()),
                enabled: true,
                nas_identifier: Some("expected-nas".to_string()),
                require_message_authenticator: None,
            }];
        });
        let capture = LogCapture::start();
        let (addr, _registry, _paths) =
            start_serve_with(&chain, server_config, limits(|_| {})).await;
        let mut tls = connect(&chain, addr).await.unwrap();

        let mut p = Packet::new(Code::AccessRequest, 9, generate_request_authenticator());
        p.add_attribute(Attribute::string(AttributeType::UserName as u8, "nas-user").unwrap());
        p.add_attribute(
            Attribute::string(AttributeType::NasIdentifier as u8, forged_value("n")).unwrap(),
        );
        // Never decrypted: the NAS-Identifier check rejects first.
        p.add_attribute(Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap());
        tls.write_all(&p.encode().unwrap()).await.unwrap();
        tls.flush().await.unwrap();

        assert!(
            eventually(|| capture.text().contains(REJECTED)).await,
            "the rejection is logged"
        );
        assert_escaped_on(&capture.text(), REJECTED);
    }

    /// CWE-117: the `established as NAS` line carries the Common Name of the
    /// NAS certificate, written escaped.
    #[tokio::test]
    async fn radsec_established_log_escapes_nas_certificate_cn() {
        use crate::log_escape::test_support::{LogCapture, assert_escaped_on, forged_value};

        const ESTABLISHED: &str = "established as NAS";
        let chain = gen_chain_from(&ChainSpec {
            client_cn: &forged_value("nas"),
            ..ChainSpec::default()
        });
        let capture = LogCapture::start();
        let (addr, _registry, _paths) =
            start_serve_with(&chain, limited_server_config(|_| {}), limits(|_| {})).await;
        let _tls = connect(&chain, addr).await.unwrap();
        assert!(
            eventually(|| capture.text().contains(ESTABLISHED)).await,
            "the connection is logged"
        );
        assert_escaped_on(&capture.text(), ESTABLISHED);
    }

    /// CWE-117: the `RadSec connection ... ended` line carries the TLS error,
    /// which embeds the CRL Distribution Point URI of the NAS certificate
    /// when it cannot be used; it is written escaped. The URI does not parse,
    /// so nothing is fetched.
    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn radsec_connection_ended_log_escapes_certificate_text() {
        use crate::config::{CrlSettings, RevocationConfig};
        use crate::log_escape::test_support::{
            FORGED, LogCapture, forged_value, has_forged_line, lines_with,
        };

        const ENDED: &str = " ended: ";
        let uri = forged_value("crl");
        let chain = gen_chain_from(&ChainSpec {
            client_crl_uri: Some(&uri),
            ..ChainSpec::default()
        });
        let revocation = RevocationConfig {
            crl: CrlSettings {
                fetch: true,
                ..CrlSettings::default()
            },
            ..RevocationConfig::default()
        };
        let capture = LogCapture::start();
        let (addr, _registry, _paths) = start_serve_checking(
            &chain,
            limited_server_config(|_| {}),
            limits(|_| {}),
            Some(revocation),
        )
        .await;
        // TLS 1.3: the client may finish before the server refuses it.
        let _tls = connect(&chain, addr).await;
        assert!(
            eventually(|| capture.text().contains(ENDED)).await,
            "the refused connection is logged"
        );
        let log = capture.text();
        assert!(!has_forged_line(&log, FORGED), "forged log line");
        // rustls formats the verifier's error with `Debug`, which escapes the
        // URI once; `LogEscaped` at the call site escapes that text again.
        let once = LogEscaped(&uri).to_string();
        let twice = LogEscaped(&once).to_string();
        let lines = lines_with(&log, ENDED);
        assert!(
            !lines.is_empty() && lines.iter().all(|l| l.contains(&twice)),
            "certificate text not escaped on its log line"
        );
    }
}
