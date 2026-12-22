//! The in-process TLS bridge between sqlx and a PostgreSQL server.
//!
//! sqlx connects with `sslmode=disable` to a Unix-domain socket in a private
//! 0700 directory; for each accepted connection from this process the bridge
//! opens TCP to the server, negotiates TLS with the PostgreSQL `SSLRequest`,
//! runs the CNSA handshake and parameter gate, refuses cleartext/MD5 password
//! authentication, and then relays bytes in both directions.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::pid_t;
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::{debug, warn};

use super::wire::{self, GateStep};
use super::{Negotiated, PgConnectError, PgConnectionConfig, PgTlsFailure};
use crate::log_escape::LogEscaped;

/// `sun_path` capacity on macOS (104; Linux has 108). A path that does not
/// fit, including its NUL, is refused rather than truncated.
const SUN_PATH_MAX: usize = 104;

/// How long `PgTlsBridge::shutdown` lets relays finish (sqlx's Terminate,
/// both close_notify alerts) before aborting them.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Attempts at a fresh random directory name before giving up.
const DIR_CREATE_ATTEMPTS: usize = 16;

/// State the connection tasks report back to the owner.
#[derive(Default)]
struct Shared {
    last_failure: Mutex<Option<(Instant, PgTlsFailure)>>,
    last_negotiated: Mutex<Option<Negotiated>>,
}

impl Shared {
    fn record_failure(&self, failure: PgTlsFailure) {
        *self
            .last_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), failure));
    }

    fn record_negotiated(&self, negotiated: Negotiated) {
        *self
            .last_negotiated
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(negotiated);
    }
}

/// Where and how each bridged connection reaches the server.
struct Upstream {
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    connector: TlsConnector,
    timeout: Duration,
}

/// The bridge's private socket directory: created with an exclusive
/// `mkdir` (never an existing path or symlink) at mode 0700 under a random
/// name, and removed on drop.
struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    fn create_in(base: &Path) -> std::io::Result<Self> {
        use rand::RngExt;
        use std::os::unix::fs::DirBuilderExt;

        let mut last = None;
        for _ in 0..DIR_CREATE_ATTEMPTS {
            // 40 random bits: unpredictable enough with an exclusive create
            // in a vetted parent, short enough for `sun_path`.
            let suffix = rand::rng().random::<u64>() & 0xFF_FFFF_FFFF;
            let path = base.join(format!("usg-radius-pg-{suffix:010x}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(PrivateDir { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::ErrorKind::AlreadyExists.into()))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // std's `remove_dir_all` does not follow symlinks inside the tree.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A running bridge. Dropping it stops the accept task (which aborts every
/// relay task) and removes the socket directory; [`PgTlsBridge::shutdown`]
/// first lets relays close their TLS sessions.
pub(crate) struct PgTlsBridge {
    accept_task: JoinHandle<()>,
    stop: Arc<Notify>,
    shared: Arc<Shared>,
    dir: PrivateDir,
}

impl Drop for PgTlsBridge {
    fn drop(&mut self) {
        // Dropping the accept future drops its JoinSet, which aborts the relay
        // tasks; `dir` is removed after this, taking the socket with it.
        self.accept_task.abort();
    }
}

/// The TLS client configuration for the bridge: the shared CNSA profile
/// (`tls_certs::cnsa_client_config`) plus ALPN `postgresql`, which PostgreSQL
/// 17+ checks on TLS connections (RFC 7301; a server answering with another
/// protocol is a handshake failure in rustls).
fn build_client_config(ca_path: &str) -> Result<Arc<rustls::ClientConfig>, PgConnectError> {
    let mut config = crate::tls_certs::cnsa_client_config(ca_path).map_err(|e| {
        if e.is_ca_error() {
            PgConnectError::Config(format!("ca_path {ca_path}: {e}"))
        } else {
            PgConnectError::Config(format!("TLS configuration: {e}"))
        }
    })?;
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    // RFC 8446 §2.3 / §4.2.10: no 0-RTT (rustls' default; stated for review).
    config.enable_early_data = false;
    // TODO(gap): the PostgreSQL server certificate is not checked for
    // revocation (CRL/OCSP); `server_verifier::build_server_verifier` is the
    // hook, as for LDAP.
    Ok(Arc::new(config))
}

/// Whether a local peer may use the bridge: same uid as the directory owner
/// and the same process. A missing PID refuses.
pub(crate) fn peer_allowed(uid: u32, pid: Option<pid_t>, owner_uid: u32, own_pid: u32) -> bool {
    uid == owner_uid && pid.is_some_and(|p| i64::from(p) == i64::from(own_pid))
}

impl PgTlsBridge {
    /// Load the CA bundle, create the private socket directory, bind the
    /// socket and start accepting. Must be called inside a Tokio runtime.
    pub(crate) fn start(conn: &PgConnectionConfig, max_conns: u32) -> Result<Self, PgConnectError> {
        let ca_path = conn
            .ca_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| PgConnectError::Config("ca_path is required".into()))?;
        let config = build_client_config(ca_path)?;
        let server_name = ServerName::try_from(conn.host.clone()).map_err(|_| {
            PgConnectError::Config(format!("host {}: not a valid TLS server name", conn.host))
        })?;

        let configured = conn
            .socket_dir
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        // CWE-59 / CWE-367: resolve the configured path exactly once. Every
        // check below, the bridge directory, and the path sqlx re-resolves
        // on each new connection (`PgConnectOptions::socket`) are built from
        // the canonical path only, so a symlink in `socket_dir` that is
        // repointed after start-up cannot redirect sqlx.
        let base = std::fs::canonicalize(&configured).map_err(|e| {
            PgConnectError::Config(format!(
                "socket_dir {}: cannot resolve the directory: {e}",
                configured.display()
            ))
        })?;
        let dir_err = |what: &str, e: std::io::Error| {
            PgConnectError::Config(format!("socket_dir {}: {what}: {e}", base.display()))
        };
        let refuse =
            |what: String| PgConnectError::Config(format!("socket_dir {}: {what}", base.display()));
        // CWE-379: another uid that can write to the parent could rename our
        // directory away and plant its own socket under the same name, and
        // sqlx (sslmode=disable towards the bridge) would talk to it. The
        // parent must be a directory owned by root or by us, and not
        // writable by group or others unless the sticky bit is set.
        // `base` is canonical, so `symlink_metadata` sees the directory
        // itself, not a link to it.
        let parent = std::fs::symlink_metadata(&base)
            .map_err(|e| dir_err("cannot inspect the directory", e))?;
        if !parent.is_dir() {
            return Err(refuse("not a directory".into()));
        }
        if parent.mode() & 0o022 != 0 && parent.mode() & 0o1000 == 0 {
            return Err(refuse(format!(
                "writable by group or others without the sticky bit (mode {:o})",
                parent.mode() & 0o7777
            )));
        }
        // Exclusive mkdir with a random name, so the directory cannot be
        // pre-created or replaced by a symlink.
        let dir = PrivateDir::create_in(&base)
            .map_err(|e| dir_err("cannot create the bridge directory", e))?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|e| dir_err("cannot restrict the bridge directory", e))?;
        let meta = std::fs::symlink_metadata(dir.path())
            .map_err(|e| dir_err("cannot inspect the bridge directory", e))?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 {
            return Err(PgConnectError::Config(format!(
                "socket_dir {}: the bridge directory is not private (mode {:o})",
                base.display(),
                meta.mode() & 0o7777
            )));
        }
        // A directory we just created is owned by our effective uid.
        let owner_uid = meta.uid();
        if parent.uid() != 0 && parent.uid() != owner_uid {
            // `dir` is removed when it drops here.
            return Err(refuse(format!(
                "owned by uid {}, not root or this process (uid {owner_uid})",
                parent.uid()
            )));
        }

        // sqlx connects to `{dir}/.s.PGSQL.{port}`; `dir` is under the
        // canonical `base`, so the length checked here is the one bound.
        let path = dir.path().join(format!(".s.PGSQL.{}", conn.port));
        if path.as_os_str().len() >= SUN_PATH_MAX {
            return Err(PgConnectError::Config(format!(
                "socket_dir {}: path too long for a Unix socket ({} bytes, limit {})",
                base.display(),
                path.as_os_str().len(),
                SUN_PATH_MAX - 1
            )));
        }
        let listener =
            UnixListener::bind(&path).map_err(|e| dir_err("cannot bind the bridge socket", e))?;
        // The 0700 directory already closes the window between bind and chmod.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| dir_err("cannot restrict the bridge socket", e))?;

        let upstream = Arc::new(Upstream {
            host: conn.host.clone(),
            port: conn.port,
            server_name,
            connector: TlsConnector::from(config),
            timeout: Duration::from_secs(conn.connect_timeout_secs),
        });
        let shared = Arc::new(Shared::default());
        let stop = Arc::new(Notify::new());
        // Twice the pool size: a closing pool connection can still hold its
        // permit while its replacement opens.
        let permits = usize::try_from(max_conns)
            .unwrap_or(usize::MAX)
            .saturating_mul(2)
            .max(1);
        let accept_task = tokio::spawn(accept_loop(
            listener,
            upstream,
            Arc::clone(&shared),
            owner_uid,
            Arc::new(Semaphore::new(permits.min(Semaphore::MAX_PERMITS))),
            Arc::clone(&stop),
        ));

        Ok(PgTlsBridge {
            accept_task,
            stop,
            shared,
            dir,
        })
    }

    /// Stop accepting, give live relays up to [`CLOSE_GRACE`] to finish
    /// (each sends close_notify, RFC 8446 §6.1), then abort what is left and
    /// remove the socket directory. Call after the pool has closed.
    pub(crate) async fn shutdown(mut self) {
        self.stop.notify_one();
        // The accept task bounds its own wait by CLOSE_GRACE; the margin
        // only covers scheduling. Dropping `self` then aborts it regardless.
        let _ = timeout(CLOSE_GRACE + Duration::from_secs(1), &mut self.accept_task).await;
    }

    /// The private directory sqlx is pointed at (`PgConnectOptions::socket`).
    pub(crate) fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The most recent connection failure recorded at or after `since`.
    pub(crate) fn failure_since(&self, since: Instant) -> Option<PgTlsFailure> {
        self.shared
            .last_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| *at >= since)
            .map(|(_, f)| f.clone())
    }

    /// The parameters of the most recent established TLS session.
    pub(crate) fn last_negotiated(&self) -> Option<Negotiated> {
        *self
            .shared
            .last_negotiated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

async fn accept_loop(
    listener: UnixListener,
    upstream: Arc<Upstream>,
    shared: Arc<Shared>,
    owner_uid: u32,
    semaphore: Arc<Semaphore>,
    stop: Arc<Notify>,
) {
    let own_pid = std::process::id();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = stop.notified() => break,
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        debug!(error = ?LogEscaped(&e.to_string()), "PostgreSQL TLS bridge: accept failed");
                        // Back off so a persistent error (EMFILE) cannot spin.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let (uid, pid) = match stream.peer_cred() {
                    Ok(cred) => (Some(cred.uid()), cred.pid()),
                    Err(_) => (None, None),
                };
                if !uid.is_some_and(|uid| peer_allowed(uid, pid, owner_uid, own_pid)) {
                    warn!(
                        peer_uid = ?uid,
                        peer_pid = ?pid,
                        "PostgreSQL TLS bridge refused a local connection from another process"
                    );
                    continue;
                }
                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    warn!(
                        host = ?LogEscaped(&upstream.host),
                        port = upstream.port,
                        "PostgreSQL TLS bridge connection limit reached; connection dropped"
                    );
                    continue;
                };
                let upstream = Arc::clone(&upstream);
                let shared = Arc::clone(&shared);
                tasks.spawn(async move {
                    let _permit = permit;
                    serve_connection(stream, &upstream, &shared).await;
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    // Shutting down: no new connections; let the relays end on their own
    // (sqlx has closed its sockets) for a bounded time. Dropping `tasks`
    // aborts whatever is still running.
    drop(listener);
    let _ = timeout(CLOSE_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

/// Bridge one sqlx connection. A failure is recorded (and logged) before the
/// local socket is dropped, so the pool's constructor sees the reason when
/// sqlx reports the closed socket.
async fn serve_connection(uds: UnixStream, up: &Upstream, shared: &Shared) {
    let (mut uds_r, mut uds_w) = uds.into_split();
    let result = match establish(up).await {
        Ok((tls, negotiated)) => {
            shared.record_negotiated(negotiated);
            relay(&mut uds_r, &mut uds_w, tls, up.timeout).await
        }
        Err(f) => Err(f),
    };
    if let Err(failure) = result {
        match failure {
            PgTlsFailure::DisallowedParameters(_) | PgTlsFailure::AuthMethodRefused(_) => warn!(
                host = ?LogEscaped(&up.host),
                port = up.port,
                error = ?LogEscaped(&failure.to_string()),
                "PostgreSQL TLS bridge refused the server"
            ),
            _ => debug!(
                host = ?LogEscaped(&up.host),
                port = up.port,
                error = ?LogEscaped(&failure.to_string()),
                "PostgreSQL TLS bridge connection failed"
            ),
        }
        shared.record_failure(failure);
    }
    // `uds_r`/`uds_w` drop here: sqlx sees the connection close.
}

fn io_failure(e: std::io::Error) -> PgTlsFailure {
    PgTlsFailure::Io(e.kind())
}

/// TCP connect, `SSLRequest`, TLS handshake and the negotiated-parameter
/// gate. Nothing from sqlx is sent before this succeeds.
async fn establish(up: &Upstream) -> Result<(TlsStream<TcpStream>, Negotiated), PgTlsFailure> {
    let mut tcp = timeout(up.timeout, TcpStream::connect((up.host.as_str(), up.port)))
        .await
        .map_err(|_| PgTlsFailure::Timeout("TCP connect"))?
        .map_err(|e| PgTlsFailure::Connect(e.kind()))?;
    tcp.set_nodelay(true).map_err(io_failure)?;

    // PostgreSQL protocol, "SSL Session Encryption": send SSLRequest and read
    // exactly one byte, unbuffered, straight from the socket. Anything the
    // server (or a man in the middle) sends after `S` reaches rustls as TLS
    // records, never the protocol stream (CVE-2021-23222 class).
    let mut answer = [0u8; 1];
    timeout(up.timeout, async {
        tcp.write_all(&wire::SSL_REQUEST).await?;
        tcp.read_exact(&mut answer).await
    })
    .await
    .map_err(|_| PgTlsFailure::Timeout("SSLRequest"))?
    .map_err(io_failure)?;
    wire::classify_ssl_response(answer[0])?;

    let mut tls = timeout(
        up.timeout,
        up.connector.connect(up.server_name.clone(), tcp),
    )
    .await
    .map_err(|_| PgTlsFailure::Timeout("TLS handshake"))?
    .map_err(|e| PgTlsFailure::Handshake(e.to_string()))?;

    // Fail closed on anything outside the allow-list before a byte of the
    // PostgreSQL protocol is relayed (same gate as RadSec). RFC 8446 §4.1.3 /
    // §4.2.8 already make rustls abort on an unoffered suite or group; this
    // re-checks what was actually negotiated.
    let (_, c) = tls.get_ref();
    let negotiated = Negotiated {
        version: c.protocol_version(),
        suite: c.negotiated_cipher_suite().map(|s| s.suite()),
        group: c.negotiated_key_exchange_group().map(|g| g.name()),
    };
    if let Err(e) = usg_fips_tls::params::enforce_fips_parameters(
        negotiated.version,
        negotiated.suite,
        negotiated.group,
    ) {
        // RFC 8446 §6.1: close_notify before closing (best effort, bounded).
        let _ = close_tls(&mut tls, up.timeout).await;
        return Err(PgTlsFailure::DisallowedParameters(e.to_string()));
    }
    debug!(
        host = ?LogEscaped(&up.host),
        port = up.port,
        version = ?negotiated.version,
        suite = ?negotiated.suite,
        group = ?negotiated.group,
        "PostgreSQL TLS established"
    );
    Ok((tls, negotiated))
}

/// Send close_notify and shut the TCP write half, bounded by `linger`.
/// tokio-rustls sends the alert once; a repeat call only re-flushes.
async fn close_tls<W: AsyncWrite + Unpin>(w: &mut W, linger: Duration) -> Result<(), PgTlsFailure> {
    timeout(linger, w.shutdown())
        .await
        .map_err(|_| PgTlsFailure::Timeout("TLS close"))?
        .map_err(io_failure)
}

/// Relay between sqlx (UDS) and the server (TLS). The server-to-sqlx
/// direction goes through the authentication gate first.
async fn relay<R, W>(
    uds_r: &mut R,
    uds_w: &mut W,
    tls: TlsStream<TcpStream>,
    linger: Duration,
) -> Result<(), PgTlsFailure>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut tls_r, mut tls_w) = tokio::io::split(tls);
    let result = {
        let up = async {
            tokio::io::copy(uds_r, &mut tls_w)
                .await
                .map_err(io_failure)?;
            // sqlx closed: close_notify now, so the server ends its side.
            close_tls(&mut tls_w, linger).await
        };
        let down = async {
            if gate(&mut tls_r, uds_w).await? {
                tokio::io::copy(&mut tls_r, uds_w)
                    .await
                    .map_err(io_failure)?;
            }
            uds_w.shutdown().await.map_err(io_failure)
        };
        tokio::pin!(up, down);
        tokio::select! {
            // The server ended, failed, or the gate refused it: nothing more
            // can be relayed.
            r = &mut down => r,
            // sqlx closed its socket: let the server's side drain briefly.
            r = &mut up => match r {
                Ok(()) => timeout(linger, &mut down).await.unwrap_or(Ok(())),
                Err(e) => Err(e),
            },
        }
        // `up` and `down` drop here, releasing the TLS halves.
    };
    // RFC 8446 §6.1: each party MUST send close_notify before closing its
    // write side. This covers every exit after the handshake (server close,
    // auth-gate refusal, malformed stream, I/O error); the fail-closed
    // result is unchanged, the close is best effort and bounded.
    let _ = close_tls(&mut tls_w, linger).await;
    result
}

/// Read one backend message header; `None` on a clean end of stream at a
/// message boundary.
async fn read_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<[u8; 5]>, PgTlsFailure> {
    let mut header = [0u8; 5];
    let mut filled = 0;
    while filled < header.len() {
        let buf = header.get_mut(filled..).unwrap_or_default();
        let n = r.read(buf).await.map_err(io_failure)?;
        if n == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(PgTlsFailure::Io(std::io::ErrorKind::UnexpectedEof))
            };
        }
        filled += n;
    }
    Ok(Some(header))
}

// TODO(gap): no SCRAM channel binding (SCRAM-SHA-256-PLUS with RFC 5929
// `tls-server-end-point`): sqlx always sends the GS2 header `n,,`. The
// CA-only, hostname-checked server verification is the compensating control.
/// The authentication gate: forward backend messages one at a time until
/// authentication ends, refusing cleartext and MD5 password requests without
/// forwarding them (sqlx then never sends the password or its MD5 hash).
/// Returns `false` if the server closed cleanly before authentication ended,
/// or sent an ErrorResponse (forwarded; nothing after it is).
async fn gate<R, W>(tls_r: &mut R, uds_w: &mut W) -> Result<bool, PgTlsFailure>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    for _ in 0..wire::MAX_GATED_MESSAGES {
        let Some(header) = read_header(tls_r).await? else {
            return Ok(false);
        };
        let (msg_type, body_len) = wire::parse_backend_header(header)?;
        let mut body = vec![0u8; body_len];
        tls_r.read_exact(&mut body).await.map_err(io_failure)?;
        let step = wire::gate_step(msg_type, &body)?;
        if let GateStep::Refuse(code) = step {
            return Err(PgTlsFailure::AuthMethodRefused(code));
        }
        uds_w.write_all(&header).await.map_err(io_failure)?;
        uds_w.write_all(&body).await.map_err(io_failure)?;
        uds_w.flush().await.map_err(io_failure)?;
        match step {
            GateStep::ForwardAndOpen => return Ok(true),
            GateStep::ForwardAndClose => return Ok(false),
            GateStep::Forward | GateStep::Refuse(_) => {}
        }
    }
    Err(PgTlsFailure::Malformed(
        "too many messages before authentication",
    ))
}

#[cfg(test)]
mod tests {
    use super::super::{PgTransportPool, connect_pool};
    use super::*;
    use crate::test_pki::{TestChain, TestPaths, gen_chain, gen_chain_with};
    use rustls::SupportedProtocolVersion;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::version::{TLS12, TLS13};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    /// Runtime-built password so no credential literal appears in source.
    fn test_password() -> String {
        ["pw-", &std::process::id().to_string()].concat()
    }

    /// Text a mock server puts where it must never be shown.
    const SENTINEL: &str = "MOCK-SERVER-SECRET-DIAGNOSTIC";

    /// How the mock answers the SSLRequest.
    #[derive(Clone, Copy)]
    enum Ssl {
        /// `S`, then the TLS handshake.
        Accept,
        /// `S` followed by bytes that are not TLS.
        AcceptThenGarbage,
        Refuse,
        /// `E` and an ErrorResponse carrying [`SENTINEL`].
        Error,
        Byte(u8),
        /// Read the request, never answer.
        Silent,
        /// QA: answer `S`, then never start the TLS handshake.
        AcceptThenSilent,
    }

    /// What the mock asks for after the StartupMessage.
    #[derive(Clone, Copy)]
    enum Auth {
        Ok,
        Request(u32),
        /// QA: write these backend bytes after the StartupMessage.
        Raw(fn() -> Vec<u8>),
    }

    #[derive(Default)]
    struct Counters {
        ssl_requests_kat: AtomicUsize,
        tls_sessions: AtomicUsize,
        alpn_postgresql: AtomicUsize,
        startups: AtomicUsize,
        password_messages: AtomicUsize,
        /// The bridge ended the TLS session with close_notify (read Ok(0)).
        clean_closes: AtomicUsize,
        /// The TLS session ended without close_notify (UnexpectedEof) or
        /// mid-message.
        unclean_closes: AtomicUsize,
    }

    fn get(c: &AtomicUsize) -> usize {
        c.load(Ordering::SeqCst)
    }

    /// Wait (bounded) until `c` reaches `n`.
    async fn wait_for(c: &AtomicUsize, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while get(c) < n && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Read one frontend message header. At the end of the stream, count
    /// whether the bridge closed TLS cleanly (close_notify: `read` returns
    /// Ok(0)) or truncated it (rustls reports UnexpectedEof).
    async fn read_frontend_header<S: AsyncRead + Unpin>(
        tls: &mut S,
        c: &Counters,
    ) -> Option<[u8; 5]> {
        let mut header = [0u8; 5];
        let mut filled = 0;
        while filled < header.len() {
            match tls.read(&mut header[filled..]).await {
                Ok(0) if filled == 0 => {
                    c.clean_closes.fetch_add(1, Ordering::SeqCst);
                    return None;
                }
                Ok(0) | Err(_) => {
                    c.unclean_closes.fetch_add(1, Ordering::SeqCst);
                    return None;
                }
                Ok(n) => filled += n,
            }
        }
        Some(header)
    }

    fn server_config(
        chain: &TestChain,
        provider: CryptoProvider,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Arc<rustls::ServerConfig> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(chain.server_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(chain.server_key_pem.as_bytes()).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        config.alpn_protocols = vec![b"postgresql".to_vec()];
        Arc::new(config)
    }

    /// What a conformant PostgreSQL 18 / OpenSSL 3.5 server negotiates.
    fn fips_server(chain: &TestChain) -> Arc<rustls::ServerConfig> {
        server_config(chain, usg_fips_tls::provider::fips_provider(), &[&TLS13])
    }

    fn msg(ty: u8, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len() + 4).unwrap();
        let mut m = vec![ty];
        m.extend_from_slice(&len.to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    /// Spawn the mock on 127.0.0.1; returns its port and counters.
    async fn spawn_mock(
        ssl: Ssl,
        tls: Arc<rustls::ServerConfig>,
        auth: Auth,
    ) -> (u16, Arc<Counters>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counters = Arc::new(Counters::default());
        let c = Arc::clone(&counters);
        let acceptor = TlsAcceptor::from(tls);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let c = Arc::clone(&c);
                let acceptor = acceptor.clone();
                tokio::spawn(async move { serve_mock(tcp, ssl, acceptor, auth, &c).await });
            }
        });
        (port, counters)
    }

    async fn serve_mock(
        mut tcp: TcpStream,
        ssl: Ssl,
        acceptor: TlsAcceptor,
        auth: Auth,
        c: &Counters,
    ) {
        let mut req = [0u8; 8];
        if tcp.read_exact(&mut req).await.is_err() {
            return;
        }
        // KAT from the protocol docs, independent of `wire::SSL_REQUEST`.
        if req == [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F] {
            c.ssl_requests_kat.fetch_add(1, Ordering::SeqCst);
        }
        match ssl {
            Ssl::Accept => tcp.write_all(b"S").await.unwrap(),
            Ssl::AcceptThenGarbage => tcp.write_all(b"Sgarbage").await.unwrap(),
            Ssl::Refuse => {
                let _ = tcp.write_all(b"N").await;
                return;
            }
            Ssl::Error => {
                let mut body = b"SFATAL\0M".to_vec();
                body.extend_from_slice(SENTINEL.as_bytes());
                body.extend_from_slice(b"\0\0");
                let _ = tcp.write_all(&msg(b'E', &body)).await;
                return;
            }
            Ssl::Byte(b) => {
                let _ = tcp.write_all(&[b]).await;
                return;
            }
            Ssl::Silent => {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
            Ssl::AcceptThenSilent => {
                tcp.write_all(b"S").await.unwrap();
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
        }
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        c.tls_sessions.fetch_add(1, Ordering::SeqCst);
        if tls.get_ref().1.alpn_protocol() == Some(b"postgresql") {
            c.alpn_postgresql.fetch_add(1, Ordering::SeqCst);
        }
        // StartupMessage: Int32 length (inclusive), Int32 protocol, params.
        let mut len = [0u8; 4];
        if tls.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap() - 4];
        if tls.read_exact(&mut body).await.is_err() {
            return;
        }
        c.startups.fetch_add(1, Ordering::SeqCst);
        match auth {
            Auth::Ok => {
                let mut out = msg(b'R', &0u32.to_be_bytes());
                out.extend(msg(b'S', b"server_version\x0018.0\0"));
                out.extend(msg(b'K', &[0, 0, 0, 7, 0, 0, 0, 9]));
                out.extend(msg(b'Z', b"I"));
                tls.write_all(&out).await.unwrap();
            }
            Auth::Request(code) => {
                let mut body = code.to_be_bytes().to_vec();
                if code == 5 {
                    body.extend_from_slice(&[1, 2, 3, 4]);
                }
                tls.write_all(&msg(b'R', &body)).await.unwrap();
            }
            Auth::Raw(bytes) => {
                if tls.write_all(&bytes()).await.is_err() {
                    return;
                }
            }
        }
        tls.flush().await.unwrap();
        // Frontend messages: Byte1 type, Int32 length, body.
        loop {
            let Some(header) = read_frontend_header(&mut tls, c).await else {
                return;
            };
            let [ty, a, b, cc, d] = header;
            let n = usize::try_from(u32::from_be_bytes([a, b, cc, d])).unwrap() - 4;
            let mut body = vec![0u8; n];
            if tls.read_exact(&mut body).await.is_err() {
                return;
            }
            match ty {
                b'p' => {
                    c.password_messages.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                b'S' => {
                    if tls.write_all(&msg(b'Z', b"I")).await.is_err() {
                        return;
                    }
                }
                b'Q' => {
                    let mut out = msg(b'I', b"");
                    out.extend(msg(b'Z', b"I"));
                    if tls.write_all(&out).await.is_err() {
                        return;
                    }
                }
                // Terminate: close our side as PostgreSQL does, then wait for
                // the bridge's own close to be counted.
                b'X' => {
                    let _ = tls.shutdown().await;
                }
                _ => {}
            }
        }
    }

    fn conn_config(port: u16, ca: &TestPaths) -> PgConnectionConfig {
        PgConnectionConfig {
            host: "localhost".into(),
            port,
            database: "radius".into(),
            username: "radius".into(),
            password: test_password().into(),
            ca_path: Some(ca.ca.clone()),
            allow_cleartext: false,
            connect_timeout_secs: 2,
            socket_dir: None,
        }
    }

    /// A temporary `socket_dir` with a short canonical path. The bridge
    /// checks `sun_path` on the canonical path, and macOS `$TMPDIR`
    /// resolves under `/private/var/folders/...`, which leaves too little
    /// room for a nested test directory.
    fn short_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new().tempdir_in("/tmp").unwrap()
    }

    async fn connect(conn: &PgConnectionConfig) -> Result<PgTransportPool, PgConnectError> {
        connect_pool(conn, 2, Duration::from_secs(5)).await
    }

    /// The TLS failure from a refused connection.
    async fn tls_failure(conn: &PgConnectionConfig) -> PgTlsFailure {
        match connect(conn).await {
            Err(PgConnectError::Tls(f)) => {
                let shown = PgConnectError::Tls(f.clone()).to_string();
                assert!(!shown.contains(&test_password()), "{shown}");
                assert!(!shown.contains(SENTINEL), "{shown}");
                f
            }
            Err(e) => panic!("expected a TLS failure, got {e}"),
            Ok(_) => panic!("expected a TLS failure, got a pool"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_connects_with_cnsa_profile() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let transport = connect(&conn_config(port, &paths)).await.unwrap();

        assert_eq!(
            transport.last_negotiated(),
            Some(Negotiated {
                version: Some(rustls::ProtocolVersion::TLSv1_3),
                suite: Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
                group: Some(rustls::NamedGroup::MLKEM1024),
            })
        );
        // Two connections held at once: two TLS sessions, each a full handshake.
        let a = transport.pool().acquire().await.unwrap();
        let b = transport.pool().acquire().await.unwrap();
        assert_eq!(get(&c.tls_sessions), 2);
        assert_eq!(get(&c.alpn_postgresql), 2);
        assert_eq!(get(&c.ssl_requests_kat), 2);
        assert_eq!(get(&c.startups), 2);
        drop((a, b));
        transport.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_dir_modes_and_cleanup() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, _c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let base = short_tempdir();
        let conn = PgConnectionConfig {
            socket_dir: Some(base.path().to_str().unwrap().to_string()),
            ..conn_config(port, &paths)
        };
        let transport = connect(&conn).await.unwrap();
        let dir = transport.bridge_dir().unwrap();
        assert!(dir.starts_with(std::fs::canonicalize(base.path()).unwrap()));
        let own_uid = std::fs::metadata(base.path()).unwrap().uid();

        let meta = std::fs::symlink_metadata(&dir).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o700);
        assert_eq!(meta.uid(), own_uid);
        let socket = dir.join(format!(".s.PGSQL.{port}"));
        let meta = std::fs::symlink_metadata(&socket).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.uid(), own_uid);

        transport.close().await;
        assert!(!dir.exists(), "bridge directory removed on close");

        // Dropping (without close) also removes it.
        let transport = connect(&conn).await.unwrap();
        let dir = transport.bridge_dir().unwrap();
        assert!(dir.exists());
        drop(transport);
        assert!(!dir.exists(), "bridge directory removed on drop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_ca_refused() {
        let chain = gen_chain();
        let other = gen_chain().write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let f = tls_failure(&conn_config(port, &other)).await;
        // Both test CAs share a subject DN, so webpki finds a candidate issuer
        // and rejects its signature; an unrelated DN gives UnknownIssuer.
        assert!(
            matches!(&f, PgTlsFailure::Handshake(m)
                if m.contains("UnknownIssuer") || m.contains("BadSignature")),
            "{f}"
        );
        assert_eq!(get(&c.startups), 0, "nothing relayed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hostname_mismatch_refused() {
        let chain = gen_chain_with(&["other.test"], false);
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let f = tls_failure(&conn_config(port, &paths)).await;
        assert!(
            matches!(&f, PgTlsFailure::Handshake(m) if m.contains("not valid for name")),
            "{f}"
        );
        assert_eq!(get(&c.startups), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ssl_request_answers_other_than_s_are_refused() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        for (ssl, check) in [
            (
                Ssl::Refuse,
                (|f: &PgTlsFailure| matches!(f, PgTlsFailure::ServerRefusedTls))
                    as fn(&PgTlsFailure) -> bool,
            ),
            (Ssl::Error, |f| {
                matches!(f, PgTlsFailure::ServerErrorBeforeTls)
            }),
            (Ssl::Byte(0x42), |f| {
                matches!(f, PgTlsFailure::UnexpectedSslResponse(0x42))
            }),
        ] {
            let (port, c) = spawn_mock(ssl, fips_server(&chain), Auth::Ok).await;
            let f = tls_failure(&conn_config(port, &paths)).await;
            assert!(check(&f), "{f}");
            assert_eq!(get(&c.ssl_requests_kat), 1);
            assert_eq!(get(&c.startups), 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bytes_after_s_refused() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::AcceptThenGarbage, fips_server(&chain), Auth::Ok).await;
        let f = tls_failure(&conn_config(port, &paths)).await;
        assert!(matches!(f, PgTlsFailure::Handshake(_)), "{f}");
        assert_eq!(get(&c.tls_sessions), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_cnsa_servers_refused() {
        use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};

        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let servers = [
            // TLS 1.2 only.
            server_config(&chain, default_provider(), &[&TLS12]),
            // TLS 1.3 limited to X25519.
            server_config(
                &chain,
                CryptoProvider {
                    kx_groups: vec![kx_group::X25519],
                    ..default_provider()
                },
                &[&TLS13],
            ),
            // TLS 1.3 limited to the ML-KEM-768 hybrid.
            server_config(
                &chain,
                CryptoProvider {
                    kx_groups: vec![kx_group::X25519MLKEM768],
                    ..default_provider()
                },
                &[&TLS13],
            ),
            // CRYPTO-003: TLS 1.3 + ML-KEM-1024, but only AES-128-GCM.
            server_config(
                &chain,
                CryptoProvider {
                    cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
                    kx_groups: vec![kx_group::MLKEM1024],
                    ..default_provider()
                },
                &[&TLS13],
            ),
            // CRYPTO-003: TLS 1.3 + ML-KEM-1024, but only ChaCha20-Poly1305.
            server_config(
                &chain,
                CryptoProvider {
                    cipher_suites: vec![cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
                    kx_groups: vec![kx_group::MLKEM1024],
                    ..default_provider()
                },
                &[&TLS13],
            ),
        ];
        for server in servers {
            let (port, c) = spawn_mock(Ssl::Accept, server, Auth::Ok).await;
            let f = tls_failure(&conn_config(port, &paths)).await;
            assert!(matches!(f, PgTlsFailure::Handshake(_)), "{f}");
            assert_eq!(get(&c.tls_sessions), 0);
            assert_eq!(get(&c.startups), 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate_refuses_md5_and_cleartext() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        for code in [5u32, 3] {
            let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Request(code)).await;
            let f = tls_failure(&conn_config(port, &paths)).await;
            assert!(
                matches!(f, PgTlsFailure::AuthMethodRefused(got) if got == code),
                "{f}"
            );
            assert_eq!(get(&c.startups), 1);
            // Give a (wrongly) forwarded request time to produce a reply.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(get(&c.password_messages), 0, "no PasswordMessage sent");
            // RFC-001 / RFC 8446 §6.1: the refusal ends TLS with close_notify,
            // not a bare TCP close the server would log as a truncation.
            wait_for(&c.clean_closes, 1).await;
            assert_eq!(get(&c.clean_closes), 1, "close_notify on refusal");
            assert_eq!(get(&c.unclean_closes), 0, "no truncated TLS session");
        }
    }

    // RFC-001: a pool close lets each relay finish its TLS session with
    // close_notify before the bridge stops. A current-thread runtime makes
    // this deterministic: without the drain, the relays would be aborted
    // before they are next polled.
    #[tokio::test]
    async fn close_ends_tls_sessions_with_close_notify() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let transport = connect(&conn_config(port, &paths)).await.unwrap();
        let a = transport.pool().acquire().await.unwrap();
        let b = transport.pool().acquire().await.unwrap();
        drop((a, b));
        let sessions = get(&c.tls_sessions);
        assert_eq!(sessions, 2);
        transport.close().await;
        wait_for(&c.clean_closes, sessions).await;
        assert_eq!(get(&c.clean_closes), sessions);
        assert_eq!(get(&c.unclean_closes), 0);
    }

    // RFC-001: Malformed and too-many-messages refusals also close cleanly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_refusal_ends_tls_with_close_notify() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let flood: fn() -> Vec<u8> = || {
            let mut v = Vec::new();
            for _ in 0..20 {
                v.extend(msg(b'N', b"SNOTICE\0\0"));
            }
            v
        };
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Raw(flood)).await;
        let f = tls_failure(&conn_config(port, &paths)).await;
        assert!(matches!(f, PgTlsFailure::Malformed(_)), "{f}");
        wait_for(&c.clean_closes, 1).await;
        assert_eq!(get(&c.clean_closes), 1);
        assert_eq!(get(&c.unclean_closes), 0);
    }

    // CRYPTO-002: the bridge's ClientConfig, field by field. The shared CNSA
    // body is also pinned by LDAP's test; this pins what the bridge adds or
    // relies on.
    #[test]
    fn bridge_client_config_is_pinned() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let config = build_client_config(&paths.ca).unwrap();
        let provider = config.crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::MLKEM1024]);
        let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(suites, vec![rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]);
        assert!(provider.cipher_suites.iter().all(|s| s.version() == &TLS13));
        assert_eq!(config.alpn_protocols, vec![b"postgresql".to_vec()]);
        assert!(!config.enable_early_data);
        assert_eq!(
            format!("{:?}", config.resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );
        assert!(!config.client_auth_cert_resolver.has_certs());
        assert_eq!(
            format!("{:?}", config.key_log),
            format!("{:?}", rustls::NoKeyLog)
        );
        assert!(!config.enable_secret_extraction);
        assert!(config.enable_sni);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ssl_request_timeout() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, _c) = spawn_mock(Ssl::Silent, fips_server(&chain), Auth::Ok).await;
        let conn = PgConnectionConfig {
            connect_timeout_secs: 1,
            ..conn_config(port, &paths)
        };
        let started = Instant::now();
        let f = tls_failure(&conn).await;
        assert!(matches!(f, PgTlsFailure::Timeout("SSLRequest")), "{f}");
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_connect_failure_is_reported() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        // Bind then drop: nothing listens on this port.
        let port = {
            let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            l.local_addr().unwrap().port()
        };
        let conn = PgConnectionConfig {
            host: "127.0.0.1".into(),
            ..conn_config(port, &paths)
        };
        let f = tls_failure(&conn).await;
        assert!(matches!(f, PgTlsFailure::Connect(_)), "{f}");
    }

    #[tokio::test]
    async fn socket_path_too_long_refused() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let base = tempfile::tempdir().unwrap();
        let mut long = base.path().to_path_buf();
        long.push("d".repeat(120));
        std::fs::create_dir(&long).unwrap();
        let conn = PgConnectionConfig {
            socket_dir: Some(long.to_str().unwrap().to_string()),
            ..conn_config(5432, &paths)
        };
        match connect(&conn).await {
            Err(PgConnectError::Config(msg)) => assert!(msg.contains("too long"), "{msg}"),
            Err(e) => panic!("expected Config, got {e}"),
            Ok(_) => panic!("expected Config, got a pool"),
        }
    }

    #[tokio::test]
    async fn bad_ca_bundle_is_a_config_error() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        for ca in [
            empty.to_str().unwrap().to_string(),
            dir.path().join("missing.pem").to_str().unwrap().to_string(),
        ] {
            let conn = PgConnectionConfig {
                host: "localhost".into(),
                password: test_password().into(),
                ca_path: Some(ca),
                ..PgConnectionConfig::default()
            };
            assert!(matches!(
                connect(&conn).await,
                Err(PgConnectError::Config(m)) if m.contains("ca_path")
            ));
        }
    }

    #[test]
    fn peer_allowed_requires_same_uid_and_pid() {
        let pid = std::process::id();
        let own = pid_t::try_from(pid).unwrap();
        assert!(peer_allowed(1000, Some(own), 1000, pid));
        assert!(!peer_allowed(1000, Some(own.wrapping_add(1)), 1000, pid));
        assert!(!peer_allowed(1001, Some(own), 1000, pid));
        assert!(!peer_allowed(1000, None, 1000, pid));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_caps_connections() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        // The server never answers, so every bridged connection holds its
        // permit until the 5 s stage timeout.
        let (port, _c) = spawn_mock(Ssl::Silent, fips_server(&chain), Auth::Ok).await;
        let conn = PgConnectionConfig {
            connect_timeout_secs: 5,
            ..conn_config(port, &paths)
        };
        let bridge = PgTlsBridge::start(&conn, 1).unwrap();
        let socket = bridge.dir().join(format!(".s.PGSQL.{port}"));

        // max_connections = 1 → 2 permits.
        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(UnixStream::connect(&socket).await.unwrap());
        }
        let mut third = UnixStream::connect(&socket).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), third.read(&mut buf))
            .await
            .expect("third connection is closed at once")
            .unwrap_or(0);
        assert_eq!(n, 0);
        // The first two are still open (no EOF within the window).
        for s in &mut held {
            assert!(
                tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf))
                    .await
                    .is_err()
            );
        }
    }

    // ---------------------------------------------------------------------
    // QA additions (plan §8 gap analysis).
    // ---------------------------------------------------------------------

    /// Run `gate` over an in-memory server stream; returns its result, what
    /// it forwarded to sqlx, and what it left unread.
    async fn run_gate(input: &[u8]) -> (Result<bool, PgTlsFailure>, Vec<u8>, Vec<u8>) {
        let mut reader: &[u8] = input;
        let mut out: Vec<u8> = Vec::new();
        let r = gate(&mut reader, &mut out).await;
        (r, out, reader.to_vec())
    }

    fn notice() -> Vec<u8> {
        msg(b'N', b"SNOTICE\0\0")
    }

    fn auth(code: u32, extra: &[u8]) -> Vec<u8> {
        let mut body = code.to_be_bytes().to_vec();
        body.extend_from_slice(extra);
        msg(b'R', &body)
    }

    // A full SCRAM exchange (R 10, 11, 12, then 0) is forwarded byte for
    // byte, and the gate stops reading at the AuthenticationOk boundary:
    // post-auth bytes are left for the raw relay.
    #[tokio::test]
    async fn gate_forwards_sasl_verbatim_and_stops_at_auth_ok() {
        let mut input = auth(10, b"SCRAM-SHA-256\0\0");
        input.extend(auth(11, b"r=abc,s=c2FsdA==,i=4096"));
        input.extend(auth(12, b"v=c2lnbmF0dXJl"));
        input.extend(auth(0, b""));
        let gated = input.clone();
        let after = msg(b'Z', b"I");
        input.extend_from_slice(&after);

        let (r, out, rest) = run_gate(&input).await;
        assert_eq!(r.ok(), Some(true));
        assert_eq!(out, gated, "forwarded verbatim");
        assert_eq!(rest, after, "nothing read past AuthenticationOk");
    }

    // A refused request is not forwarded, and messages before it are.
    #[tokio::test]
    async fn gate_refusal_forwards_nothing_of_the_refused_message() {
        for code in [3u32, 5] {
            let mut input = notice();
            input.extend(auth(code, if code == 5 { &[1, 2, 3, 4] } else { &[] }));
            let (r, out, _) = run_gate(&input).await;
            assert!(
                matches!(r, Err(PgTlsFailure::AuthMethodRefused(c)) if c == code),
                "{r:?}"
            );
            assert_eq!(out, notice(), "only the notice reached sqlx");
        }
        // A refused request after a SASL start is still refused.
        let mut input = auth(10, b"SCRAM-SHA-256\0\0");
        input.extend(auth(5, &[9, 9, 9, 9]));
        let (r, out, _) = run_gate(&input).await;
        assert!(
            matches!(r, Err(PgTlsFailure::AuthMethodRefused(5))),
            "{r:?}"
        );
        assert_eq!(out, auth(10, b"SCRAM-SHA-256\0\0"));
    }

    // SEC-002: an ErrorResponse is forwarded and ends the gate without
    // opening the relay; nothing the server sends after it is forwarded.
    #[tokio::test]
    async fn gate_error_response_ends_the_relay() {
        let error = msg(b'E', b"SFATAL\0C28P01\0\0");
        let mut input = error.clone();
        let trailing = auth(3, b"");
        input.extend_from_slice(&trailing);
        let (r, out, rest) = run_gate(&input).await;
        assert_eq!(r.ok(), Some(false));
        assert_eq!(out, error, "only the ErrorResponse reached sqlx");
        assert_eq!(rest, trailing, "nothing read after the ErrorResponse");
    }

    // MAX_GATED_MESSAGES boundary: 15 non-final messages then
    // AuthenticationOk opens; 16 non-final messages are refused.
    #[tokio::test]
    async fn gate_message_count_boundary() {
        assert_eq!(wire::MAX_GATED_MESSAGES, 16);
        let mut ok = Vec::new();
        for _ in 0..15 {
            ok.extend(notice());
        }
        ok.extend(auth(0, b""));
        let (r, out, _) = run_gate(&ok).await;
        assert_eq!(r.ok(), Some(true));
        assert_eq!(out, ok);

        let mut flood = Vec::new();
        for _ in 0..17 {
            flood.extend(notice());
        }
        flood.extend(auth(0, b""));
        let (r, _, _) = run_gate(&flood).await;
        assert!(
            matches!(
                r,
                Err(PgTlsFailure::Malformed(
                    "too many messages before authentication"
                ))
            ),
            "{r:?}"
        );
    }

    // An oversized or undersized length is refused before any body is read
    // or anything is forwarded.
    #[tokio::test]
    async fn gate_refuses_bad_lengths_without_forwarding() {
        for header in [
            [b'R', 0x7F, 0xFF, 0xFF, 0xFF],
            [b'R', 0, 1, 0, 1],
            [b'R', 0, 0, 0, 3],
            [b'E', 0xFF, 0xFF, 0xFF, 0xFF],
        ] {
            let mut input = header.to_vec();
            input.extend_from_slice(&[0u8; 16]);
            let (r, out, rest) = run_gate(&input).await;
            assert!(matches!(r, Err(PgTlsFailure::Malformed(_))), "{r:?}");
            assert!(out.is_empty());
            assert_eq!(rest.len(), 16, "body not consumed");
        }
    }

    // End of stream: clean at a boundary is Ok(false); inside a header or a
    // body is an I/O error. Neither forwards a partial message.
    #[tokio::test]
    async fn gate_end_of_stream_cases() {
        let (r, out, _) = run_gate(&[]).await;
        assert_eq!(r.ok(), Some(false));
        assert!(out.is_empty());

        let (r, out, _) = run_gate(&notice()).await;
        assert_eq!(r.ok(), Some(false));
        assert_eq!(out, notice());

        let (r, out, _) = run_gate(&[b'R', 0, 0]).await;
        assert!(
            matches!(r, Err(PgTlsFailure::Io(std::io::ErrorKind::UnexpectedEof))),
            "{r:?}"
        );
        assert!(out.is_empty());

        let truncated = &auth(10, b"SCRAM-SHA-256\0\0")[..10];
        let (r, out, _) = run_gate(truncated).await;
        assert!(
            matches!(r, Err(PgTlsFailure::Io(std::io::ErrorKind::UnexpectedEof))),
            "{r:?}"
        );
        assert!(out.is_empty());
    }

    // A header that arrives one octet at a time is reassembled.
    #[tokio::test]
    async fn gate_reassembles_a_fragmented_header() {
        let (mut server, mut tls_r) = tokio::io::duplex(1);
        let input = auth(0, b"");
        let expected = input.clone();
        let writer = tokio::spawn(async move {
            for b in input {
                server.write_all(&[b]).await.unwrap();
                server.flush().await.unwrap();
            }
            server
        });
        let mut out: Vec<u8> = Vec::new();
        let r = gate(&mut tls_r, &mut out).await;
        assert_eq!(r.ok(), Some(true));
        assert_eq!(out, expected);
        drop(writer.await.unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_handshake_timeout() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::AcceptThenSilent, fips_server(&chain), Auth::Ok).await;
        let conn = PgConnectionConfig {
            connect_timeout_secs: 1,
            ..conn_config(port, &paths)
        };
        let started = Instant::now();
        let f = tls_failure(&conn).await;
        assert!(matches!(f, PgTlsFailure::Timeout("TLS handshake")), "{f}");
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(get(&c.startups), 0);
    }

    // End to end through sqlx: an oversized or endless pre-auth stream is a
    // TLS failure, and sqlx is never handed the bad message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_server_streams_refused_end_to_end() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let oversized: fn() -> Vec<u8> = || vec![b'R', 0x7F, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0];
        let flood: fn() -> Vec<u8> = || {
            let mut v = Vec::new();
            for _ in 0..20 {
                v.extend(msg(b'N', b"SNOTICE\0\0"));
            }
            v
        };
        for (raw, want) in [
            (oversized, "backend message length"),
            (flood, "too many messages before authentication"),
        ] {
            let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Raw(raw)).await;
            let f = tls_failure(&conn_config(port, &paths)).await;
            assert!(matches!(f, PgTlsFailure::Malformed(m) if m == want), "{f}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(get(&c.password_messages), 0);
        }
    }

    // A server ErrorResponse during authentication (wrong password) is
    // forwarded to sqlx and surfaces as a Connect error, never a pool. The
    // error carries the server's text but not the password.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_error_during_auth_fails_closed_without_the_password() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let fatal: fn() -> Vec<u8> = || {
            msg(
                b'E',
                b"SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"radius\"\0\0",
            )
        };
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Raw(fatal)).await;
        match connect(&conn_config(port, &paths)).await {
            Err(PgConnectError::Connect(m)) => {
                assert!(m.contains("password authentication failed"), "{m}");
                let shown = PgConnectError::Connect(m.clone()).to_string();
                let debug = format!("{:?}", PgConnectError::Connect(m));
                for s in [shown, debug] {
                    assert!(!s.contains(&test_password()), "{s}");
                }
            }
            Err(e) => panic!("expected Connect, got {e}"),
            Ok(_) => panic!("expected an error, got a pool"),
        }
        // SEC-002 / RFC-001: the bridge ends the session after the
        // ErrorResponse, with close_notify.
        wait_for(&c.clean_closes, 1).await;
        assert_eq!(get(&c.clean_closes), 1);
        assert_eq!(get(&c.unclean_closes), 0);
    }

    // SEC-001: a socket_dir that other users can write to without the
    // sticky bit is refused before anything is created in it; a sticky one
    // (like /tmp) is accepted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socket_dir_parent_must_be_safe() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, _c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let base = short_tempdir();
        let shared = base.path().join("w");
        std::fs::create_dir(&shared).unwrap();
        let conn = PgConnectionConfig {
            socket_dir: Some(shared.to_str().unwrap().to_string()),
            ..conn_config(port, &paths)
        };
        for mode in [0o777, 0o770, 0o722] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            match connect(&conn).await {
                Err(PgConnectError::Config(m)) => {
                    assert!(m.contains("socket_dir") && m.contains("sticky"), "{m}");
                    assert!(!m.contains(&test_password()), "{m}");
                }
                Err(e) => panic!("expected Config for mode {mode:o}, got {e}"),
                Ok(_) => panic!("expected Config for mode {mode:o}, got a pool"),
            }
            assert_eq!(
                std::fs::read_dir(&shared).unwrap().count(),
                0,
                "nothing created in a refused socket_dir"
            );
        }
        for mode in [0o1777, 0o755, 0o700] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            let transport = connect(&conn)
                .await
                .unwrap_or_else(|e| panic!("mode {mode:o}: {e}"));
            let canonical = std::fs::canonicalize(&shared).unwrap();
            assert!(transport.bridge_dir().unwrap().starts_with(&canonical));
            transport.close().await;
        }
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // SEC-003: a socket_dir that is a symlink is resolved once; the bridge
    // directory and the path handed to sqlx are under the canonical target,
    // and repointing the symlink afterwards does not move new connections.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn symlinked_socket_dir_is_canonicalized_once() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let base = short_tempdir();
        let real = base.path().join("real");
        let decoy = base.path().join("decoy");
        std::fs::create_dir(&real).unwrap();
        std::fs::create_dir(&decoy).unwrap();
        for d in [&real, &decoy] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let conn = PgConnectionConfig {
            socket_dir: Some(link.to_str().unwrap().to_string()),
            ..conn_config(port, &paths)
        };
        let transport = connect(&conn).await.unwrap();
        let real_canonical = std::fs::canonicalize(&real).unwrap();
        let dir = transport.bridge_dir().unwrap();
        assert!(!dir.starts_with(&link), "{}", dir.display());
        assert_eq!(dir.parent(), Some(real_canonical.as_path()));
        assert_eq!(dir, std::fs::canonicalize(&dir).unwrap(), "no symlink left");
        // The pool's connect options carry the canonical directory.
        let opts = transport.pool().connect_options();
        assert_eq!(opts.get_socket(), Some(&dir));
        assert_eq!(get(&c.startups), 1);

        // Repoint the symlink at a different directory: new connections
        // still reach the bridge in the canonical directory.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&decoy, &link).unwrap();
        let a = transport.pool().acquire().await.unwrap();
        let b = transport.pool().acquire().await.unwrap();
        assert_eq!(
            get(&c.startups),
            2,
            "second connection went through the bridge"
        );
        assert_eq!(std::fs::read_dir(&decoy).unwrap().count(), 0);
        drop((a, b));
        transport.close().await;
        assert!(!dir.exists(), "bridge directory removed on close");
        assert!(real.exists() && decoy.exists());
    }

    // QA-004: the std-based private directory is created exclusively at 0700
    // and removed on drop, without following a symlink planted inside it.
    #[test]
    fn private_dir_is_exclusive_and_symlink_safe() {
        let base = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();

        let a = PrivateDir::create_in(base.path()).unwrap();
        let b = PrivateDir::create_in(base.path()).unwrap();
        assert_ne!(a.path(), b.path());
        let meta = std::fs::symlink_metadata(a.path()).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.mode() & 0o077, 0);
        std::os::unix::fs::symlink(outside.path(), a.path().join("link")).unwrap();
        let path = a.path().to_path_buf();
        drop(a);
        assert!(!path.exists());
        assert!(victim.exists(), "symlink target untouched");
        drop(b);
    }

    #[tokio::test]
    async fn unusable_socket_dir_is_a_config_error() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let base = tempfile::tempdir().unwrap();
        let file = base.path().join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        for dir in [base.path().join("does-not-exist"), file] {
            let conn = PgConnectionConfig {
                socket_dir: Some(dir.to_str().unwrap().to_string()),
                ..conn_config(5432, &paths)
            };
            match connect(&conn).await {
                Err(PgConnectError::Config(m)) => {
                    assert!(m.contains("socket_dir"), "{m}");
                    assert!(!m.contains(&test_password()), "{m}");
                }
                Err(e) => panic!("expected Config, got {e}"),
                Ok(_) => panic!("expected Config, got a pool"),
            }
        }
    }

    /// Open a raw (non-sqlx) session through the bridge up to the end of
    /// the server's post-auth burst; the relay is then idle and open.
    async fn open_raw_session(socket: &Path) -> UnixStream {
        let mut s = UnixStream::connect(socket).await.unwrap();
        // StartupMessage: protocol 3.0, user=radius.
        let params = b"user\0radius\0\0";
        let len = u32::try_from(8 + params.len()).unwrap();
        let mut startup = len.to_be_bytes().to_vec();
        startup.extend_from_slice(&196_608u32.to_be_bytes());
        startup.extend_from_slice(params);
        s.write_all(&startup).await.unwrap();
        let mut first = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut first))
            .await
            .expect("AuthenticationOk relayed")
            .unwrap();
        assert_eq!(first, [b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
        // Drain the rest of the burst; the relay stays open (no EOF).
        let mut buf = [0u8; 256];
        loop {
            match tokio::time::timeout(Duration::from_millis(300), s.read(&mut buf)).await {
                Err(_) => break,
                Ok(Ok(n)) => assert!(n > 0, "relay closed early"),
                Ok(Err(e)) => panic!("relay failed early: {e}"),
            }
        }
        s
    }

    // RFC-001: `shutdown` lets a relay whose client closes during the grace
    // period end its TLS session with close_notify; a relay still open when
    // the grace period ends is aborted, and `shutdown` returns in bounded
    // time either way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_shutdown_drains_relays_within_grace() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let bridge = PgTlsBridge::start(&conn_config(port, &paths), 1).unwrap();
        let socket = bridge.dir().join(format!(".s.PGSQL.{port}"));
        let closing = open_raw_session(&socket).await;
        let mut lingering = open_raw_session(&socket).await;
        let dir = bridge.dir().to_path_buf();

        let started = Instant::now();
        let stopping = tokio::spawn(bridge.shutdown());
        // The client closes after shutdown began (as sqlx does when the
        // pool closes); its relay must still send close_notify.
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(closing);
        stopping.await.unwrap();
        assert!(started.elapsed() < CLOSE_GRACE + Duration::from_secs(2));
        assert!(!dir.exists());
        wait_for(&c.clean_closes, 1).await;
        assert_eq!(get(&c.clean_closes), 1, "drained relay closed cleanly");
        // The lingering client is cut off once the grace period ends.
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), lingering.read(&mut buf))
            .await
            .expect("lingering relay aborted")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    // Dropping the bridge aborts a live relay (sqlx sees EOF) and removes
    // the socket, so new connections cannot be made either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_drop_aborts_live_relays() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let bridge = PgTlsBridge::start(&conn_config(port, &paths), 1).unwrap();
        let socket = bridge.dir().join(format!(".s.PGSQL.{port}"));

        let mut s = open_raw_session(&socket).await;
        assert_eq!(get(&c.startups), 1);
        let mut buf = [0u8; 256];

        let dir = bridge.dir().to_path_buf();
        drop(bridge);
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .expect("relay aborted on drop")
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert!(!dir.exists());
        assert!(UnixStream::connect(&socket).await.is_err());
    }

    const PEER_CHILD_ENV: &str = "USG_RADIUS_QA_PG_BRIDGE_SOCKET";
    const PEER_CHILD_TEST: &str = "pg_transport::bridge::tests::qa_peer_cred_child";

    /// Helper run in a child process by `other_process_is_refused`: connect
    /// to the bridge socket and report whether it was closed at once.
    #[test]
    #[ignore = "helper: spawned as a child process by other_process_is_refused"]
    fn qa_peer_cred_child() {
        use std::io::{Read, Write};
        let Ok(path) = std::env::var(PEER_CHILD_ENV) else {
            return;
        };
        let mut s = std::os::unix::net::UnixStream::connect(path).unwrap();
        // macOS fails setsockopt with EINVAL once the peer has closed the
        // socket, which is the refusal this helper is looking for.
        match s.set_read_timeout(Some(Duration::from_secs(3))) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                println!("QA_CHILD_CLOSED");
                return;
            }
            Err(e) => panic!("set_read_timeout: {e}"),
        }
        let _ = s.write_all(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]);
        let mut b = [0u8; 1];
        match s.read(&mut b) {
            Ok(0) => println!("QA_CHILD_CLOSED"),
            Ok(_) => println!("QA_CHILD_DATA"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                println!("QA_CHILD_OPEN")
            }
            Err(_) => println!("QA_CHILD_CLOSED"),
        }
    }

    // The peer-credential check on a real socket: another process of the
    // same uid is refused before any upstream connection is opened; this
    // process is bridged (control).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn other_process_is_refused() {
        let chain = gen_chain();
        let paths = chain.write_to_tempdir();
        let (port, c) = spawn_mock(Ssl::Silent, fips_server(&chain), Auth::Ok).await;
        let bridge = PgTlsBridge::start(&conn_config(port, &paths), 1).unwrap();
        let socket = bridge.dir().join(format!(".s.PGSQL.{port}"));

        let exe = std::env::current_exe().unwrap();
        let sock = socket.clone();
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new(exe)
                .args([
                    "--exact",
                    PEER_CHILD_TEST,
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(PEER_CHILD_ENV, sock)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "child failed: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("QA_CHILD_CLOSED"), "child: {stdout}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            get(&c.ssl_requests_kat),
            0,
            "no upstream for another process"
        );

        // Control: this process is bridged (the mock sees the SSLRequest).
        let _s = UnixStream::connect(&socket).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while get(&c.ssl_requests_kat) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(get(&c.ssl_requests_kat), 1);
    }

    /// CWE-117: the handshake error embeds the subjectAltNames of a server
    /// certificate that does not match `host`; it stays inside one quoted
    /// field. The current-thread runtime keeps the bridge task on the thread
    /// whose log is captured.
    #[tokio::test]
    async fn handshake_failure_log_quotes_certificate_names() {
        use crate::log_escape::test_support::{
            LogCapture, assert_hostile_field_contained, hostile_value,
        };
        let chain = gen_chain_with(&[&hostile_value("db")], false);
        let paths = chain.write_to_tempdir();
        let (port, _c) = spawn_mock(Ssl::Accept, fips_server(&chain), Auth::Ok).await;
        let capture = LogCapture::start();
        assert!(matches!(
            connect(&conn_config(port, &paths)).await,
            Err(PgConnectError::Tls(PgTlsFailure::Handshake(_)))
        ));
        let log = capture.text();
        assert_hostile_field_contained(&log, "PostgreSQL TLS bridge connection failed", "error");
        assert!(log.contains("host=\"localhost\""), "host is quoted");
    }
}
