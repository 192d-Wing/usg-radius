//! Accounting persistence through the public API (`accounting_backend`):
//! `Config` -> `backends::build_accounting` -> `ServerConfig::from_config`
//! with the built handler -> `RadiusServer` on 127.0.0.1, Accounting-Request
//! over UDP to the dedicated accounting socket.
//!
//! RFC 2866 §2: the server answers an Accounting-Request only after it has
//! recorded it, and sends nothing when it could not; RFC 5080 §2.2.2: an
//! answered request's byte-identical retransmission gets the same reply
//! again and is never recorded twice. PostgreSQL is covered by the interop
//! suite (scenario 29); the Linux `/dev/full` pipeline test is in-crate
//! (`accounting::durable`).

use radius_proto::auth::{
    calculate_accounting_request_authenticator, verify_response_authenticator,
};
use radius_proto::{AccountingError, AcctStatusType, Attribute, AttributeType, Code, Packet};
use radius_server::backends::build_accounting;
use radius_server::{
    AccountingBackend, AccountingHandler, AccountingPort, AccountingResult, Config,
    DurableAccounting, RadiusServer, ServerConfig, SimpleAccountingHandler, SimpleAuthHandler,
};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::net::UdpSocket;
use tokio::time::Duration;

/// How long a test waits for a reply that must not come.
const SILENCE: Duration = Duration::from_secs(1);
/// How long a test waits for a reply that must come. Only an upper bound: a
/// busy CI disk can hold up the file store's `sync_data` for seconds.
const ANSWER: Duration = Duration::from_secs(30);

/// Runtime-built shared secret, so no credential literal appears in source.
fn runtime_secret(tag: &str) -> String {
    [
        "acct-persistence-",
        tag,
        "-",
        &std::process::id().to_string(),
    ]
    .concat()
}

fn base_config(secret: &str) -> Config {
    Config {
        listen_address: "127.0.0.1".to_string(),
        listen_port: 0,
        accounting_port: AccountingPort::Dedicated(0),
        secret: secret.into(),
        clients: vec![radius_server::config::Client {
            address: "127.0.0.1".into(),
            secret: secret.into(),
            name: None,
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        }],
        ..Default::default()
    }
}

/// Start a server with `accounting` installed; returns the accounting
/// socket's address.
async fn start(config: Config, accounting: Arc<dyn AccountingHandler>) -> SocketAddr {
    let server_config = ServerConfig::from_config(config, Arc::new(SimpleAuthHandler::new()))
        .expect("server config")
        .with_accounting_handler(accounting);
    let server = RadiusServer::new(server_config).await.expect("server");
    let addr = server
        .accounting_local_addr()
        .expect("accounting address")
        .expect("a dedicated accounting socket");
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    addr
}

/// A signed Accounting-Request (RFC 2866 §3 Request Authenticator).
fn accounting_request(
    id: u8,
    status: AcctStatusType,
    session_id: &str,
    username: &str,
    secret: &[u8],
    extra: &[(AttributeType, Vec<u8>)],
) -> Packet {
    let mut packet = Packet::new(Code::AccountingRequest, id, [0u8; 16]);
    let attrs = [
        (
            AttributeType::AcctStatusType,
            (status as u32).to_be_bytes().to_vec(),
        ),
        (AttributeType::AcctSessionId, session_id.as_bytes().to_vec()),
        (AttributeType::UserName, username.as_bytes().to_vec()),
    ];
    for (kind, value) in attrs.iter().chain(extra) {
        packet.add_attribute(Attribute::new(*kind as u8, value.clone()).unwrap());
    }
    packet.authenticator = calculate_accounting_request_authenticator(&packet, secret);
    packet
}

/// Send `bytes` from `socket` and wait up to `wait` for a reply.
async fn exchange(
    socket: &UdpSocket,
    bytes: &[u8],
    server: SocketAddr,
    wait: Duration,
) -> Option<Vec<u8>> {
    socket.send_to(bytes, server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => Some(buf[..len].to_vec()),
        _ => None,
    }
}

/// The reply is an Accounting-Response with a valid Response Authenticator
/// for `request` under `secret`.
fn assert_accounting_response(reply: &[u8], request: &Packet, secret: &[u8]) {
    let reply = Packet::decode(reply).unwrap();
    assert_eq!(reply.code, Code::AccountingResponse);
    assert_eq!(reply.identifier, request.identifier);
    assert!(verify_response_authenticator(
        &reply,
        &request.authenticator,
        secret
    ));
}

/// (a) Memory mode: a Stop for a session the live view never saw is
/// answered (the record is the live view; its semantic errors are not
/// fatal). Before, the server sent nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_stop_for_unknown_session_is_answered() {
    let secret = runtime_secret("memory");
    let config = base_config(&secret);
    assert_eq!(config.accounting_backend, AccountingBackend::Memory);
    let built = build_accounting(&config).await.expect("memory accounting");
    let server = start(config, built.handler.clone()).await;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stop = accounting_request(
        1,
        AcctStatusType::Stop,
        "never-started",
        "alice",
        secret.as_bytes(),
        &[],
    );
    let reply = exchange(&socket, &stop.encode().unwrap(), server, ANSWER)
        .await
        .expect("RFC 2866 §2: a recorded Stop is answered");
    assert_accounting_response(&reply, &stop, secret.as_bytes());
    assert_eq!(built.live.session_count(), 0);
}

#[cfg(unix)]
fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[cfg(unix)]
fn file_config(secret: &str, path: &std::path::Path) -> Config {
    Config {
        accounting_backend: AccountingBackend::File,
        accounting_log_path: Some(path.to_string_lossy().into_owned()),
        ..base_config(secret)
    }
}

/// (b) File backend: Start, Interim-Update and Stop are answered with a
/// valid Response Authenticator, written as three lines to a 0600 file,
/// and a hostile User-Name stays inside its line.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_backend_records_start_interim_stop() {
    use std::os::unix::fs::MetadataExt;

    let secret = runtime_secret("file");
    let dir = private_dir();
    let path = dir.path().join("accounting.jsonl");
    let config = file_config(&secret, &path);
    let built = build_accounting(&config).await.expect("file accounting");
    let server = start(config, built.handler.clone()).await;

    let hostile = "acct-file\n{\"event\":\"forged\"}";
    let counters = [
        (AttributeType::AcctSessionTime, vec![0, 0, 0, 30]),
        (AttributeType::AcctInputOctets, vec![0, 0, 0x03, 0xE8]),
        (AttributeType::AcctInputGigawords, vec![0, 0, 0, 1]),
    ];
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (id, status) in [
        (1, AcctStatusType::Start),
        (2, AcctStatusType::InterimUpdate),
        (3, AcctStatusType::Stop),
    ] {
        let request = accounting_request(
            id,
            status,
            "acct-file-1",
            hostile,
            secret.as_bytes(),
            &counters,
        );
        let reply = exchange(&socket, &request.encode().unwrap(), server, ANSWER)
            .await
            .expect("a recorded event is answered");
        assert_accounting_response(&reply, &request, secret.as_bytes());
    }

    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 3, "one line per event");
    for (line, event) in lines.iter().zip(["start", "interim_update", "stop"]) {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["event"], event);
        assert_eq!(record["session_id"], "acct-file-1");
        assert_eq!(record["username"], hostile);
        assert!(!line.starts_with("{\"event\":\"forged\""));
    }
    assert!(content.contains(r#"\n{\"event\":\"forged\"}"#));
    let stop: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(stop["input_octets"], 4_294_968_296u64);
    assert_eq!(stop["session_time"], 30);
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
}

/// A store double that fails until healed, counting calls.
struct FlakyStore {
    calls: AtomicUsize,
    healthy: AtomicBool,
}

type AcctFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + 'a>>;

impl FlakyStore {
    fn answer(&self) -> AcctFuture<'_> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let healthy = self.healthy.load(Ordering::SeqCst);
        Box::pin(async move {
            if healthy {
                Ok(AccountingResult::Success)
            } else {
                Err(AccountingError::InvalidAttributeValue {
                    attribute: "file_write",
                    reason: "No space left on device".to_string(),
                })
            }
        })
    }
}

impl AccountingHandler for FlakyStore {
    fn handle_start(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
        self.answer()
    }
    fn handle_stop(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
        self.answer()
    }
    fn handle_interim_update(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
        self.answer()
    }
    fn handle_accounting_on(&self, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
        self.answer()
    }
    fn handle_accounting_off(&self, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
        self.answer()
    }
}

/// (c) RFC 2866 §2 with RFC 5080 §2.2.2: a store failure gets no reply and
/// releases the cache entry, so each retransmission is tried again; once
/// the store recovers the event is recorded and answered, and a further
/// retransmission gets the same bytes without a second record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_failure_gets_no_response_then_retransmission_is_processed() {
    let secret = runtime_secret("flaky");
    let store = Arc::new(FlakyStore {
        calls: AtomicUsize::new(0),
        healthy: AtomicBool::new(false),
    });
    let live = Arc::new(SimpleAccountingHandler::new());
    let handler = Arc::new(DurableAccounting::new(
        Arc::clone(&live),
        Some(store.clone() as Arc<dyn AccountingHandler>),
    ));
    let server = start(base_config(&secret), handler).await;

    let request = accounting_request(
        7,
        AcctStatusType::Start,
        "flaky-1",
        "alice",
        secret.as_bytes(),
        &[],
    );
    let bytes = request.encode().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for expected in 1..=2 {
        assert!(
            exchange(&socket, &bytes, server, SILENCE).await.is_none(),
            "RFC 2866 §2: no Accounting-Response without a stored record"
        );
        assert_eq!(store.calls.load(Ordering::SeqCst), expected);
    }
    assert_eq!(live.session_count(), 0, "the live view follows the store");

    store.healthy.store(true, Ordering::SeqCst);
    let first = exchange(&socket, &bytes, server, ANSWER)
        .await
        .expect("recorded after the store recovered");
    assert_accounting_response(&first, &request, secret.as_bytes());
    assert_eq!(store.calls.load(Ordering::SeqCst), 3);
    assert_eq!(live.session_count(), 1);

    let again = exchange(&socket, &bytes, server, ANSWER)
        .await
        .expect("the answered request's retransmission is replayed");
    assert_eq!(again, first, "byte-identical replay");
    assert_eq!(
        store.calls.load(Ordering::SeqCst),
        3,
        "never recorded twice"
    );
}

/// (d) RFC 2866 §3: a bad Request Authenticator is silently discarded
/// before anything is written.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_authenticator_writes_nothing() {
    let secret = runtime_secret("badauth");
    let dir = private_dir();
    let path = dir.path().join("accounting.jsonl");
    let config = file_config(&secret, &path);
    let built = build_accounting(&config).await.expect("file accounting");
    let server = start(config, built.handler.clone()).await;

    let wrong = runtime_secret("other");
    let forged = accounting_request(
        9,
        AcctStatusType::Start,
        "forged-1",
        "mallory",
        wrong.as_bytes(),
        &[],
    );
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(
        exchange(&socket, &forged.encode().unwrap(), server, SILENCE)
            .await
            .is_none()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    assert_eq!(built.live.session_count(), 0);

    // Control: the same request under the right secret is recorded.
    let good = accounting_request(
        10,
        AcctStatusType::Start,
        "good-1",
        "alice",
        secret.as_bytes(),
        &[],
    );
    let reply = exchange(&socket, &good.encode().unwrap(), server, ANSWER)
        .await
        .expect("a correctly signed request is answered");
    assert_accounting_response(&reply, &good, secret.as_bytes());
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
}

/// (e) QA, file backend over UDP: a byte-identical retransmission of an
/// answered Start is replayed (same bytes) and written once; a User-Name
/// carrying CR, LF, NEL, U+2028, U+2029 and DEL stays inside one line and
/// decodes back to the original value.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_file_backend_retransmission_written_once_and_separators_escaped() {
    let secret = runtime_secret("qa-file");
    let dir = private_dir();
    let path = dir.path().join("accounting.jsonl");
    let config = file_config(&secret, &path);
    let built = build_accounting(&config).await.expect("file accounting");
    let server = start(config, built.handler.clone()).await;

    let hostile = "qa\r\n{\"event\":\"forged\"}\u{85}a\u{2028}b\u{2029}c\u{7f}";
    let request = accounting_request(
        20,
        AcctStatusType::Start,
        "qa-file-1",
        hostile,
        secret.as_bytes(),
        &[],
    );
    let bytes = request.encode().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = exchange(&socket, &bytes, server, ANSWER)
        .await
        .expect("answered");
    assert_accounting_response(&first, &request, secret.as_bytes());
    let again = exchange(&socket, &bytes, server, ANSWER)
        .await
        .expect("replayed");
    assert_eq!(first, again, "byte-identical replay");

    let raw = std::fs::read(&path).unwrap();
    assert_eq!(
        raw.iter().filter(|b| **b == b'\n').count(),
        1,
        "one record for the event and its retransmission"
    );
    assert!(!raw.contains(&b'\r'));
    let text = String::from_utf8(raw).unwrap();
    for c in ['\u{85}', '\u{2028}', '\u{2029}', '\u{7f}'] {
        assert!(!text.contains(c), "raw U+{:04X}", u32::from(c));
    }
    let record: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
    assert_eq!(record["username"], hostile);
    assert_eq!(record["event"], "start");
    assert_eq!(built.live.session_count(), 1);
}

/// (f) QA: an Accounting-Request whose counter attribute is malformed (3
/// octets) is not recorded and not answered (RFC 2866 §2), in file mode:
/// the file stays empty and the live view untouched.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_malformed_counter_gets_no_response_and_writes_nothing() {
    let secret = runtime_secret("qa-malformed");
    let dir = private_dir();
    let path = dir.path().join("accounting.jsonl");
    let config = file_config(&secret, &path);
    let built = build_accounting(&config).await.expect("file accounting");
    let server = start(config, built.handler.clone()).await;

    let request = accounting_request(
        21,
        AcctStatusType::Stop,
        "qa-bad-1",
        "alice",
        secret.as_bytes(),
        &[(AttributeType::AcctInputOctets, vec![0, 0, 1])],
    );
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(
        exchange(&socket, &request.encode().unwrap(), server, SILENCE)
            .await
            .is_none()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    assert_eq!(built.live.session_count(), 0);
}
