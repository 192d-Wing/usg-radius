//! Throwaway PKI and RadSec peers for tests (`cfg(all(test, feature = "tls"))`).
//!
//! One CA, a server certificate, a client certificate and a CRL, generated
//! with `rcgen` per test so nothing is checked in. The inbound listener tests
//! (`radsec`), the client verifier tests, the outbound link tests
//! (`proxy::radsec_client`), the health probe tests and the server end-to-end
//! test all draw from here, so the same material is exercised from both ends.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use radius_proto::Packet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::ClientCertVerifier;
use rustls::version::TLS13;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::coa::NasRegistry;
use crate::config::{Config, RadSecConfig};
use crate::radsec_frame::{RADIUS_MAX_LEN, take_frame};
use crate::revocation_gate::RevocationGate;
use crate::server::{ServerConfig, SimpleAuthHandler};

/// A throwaway CA plus a CA-signed server cert and client cert.
pub(crate) struct TestChain {
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub client_cert_der: CertificateDer<'static>,
    pub client_key_der: PrivateKeyDer<'static>,
    /// DER CRL from the test CA. [`gen_chain`] revokes `client_cert_der`;
    /// [`gen_chain_with`] with `revoke_server` revokes the server certificate
    /// instead (for outbound-verifier tests).
    pub crl_der: Vec<u8>,
}

/// What [`gen_chain_from`] puts in the certificates and the CRL.
pub(crate) struct ChainSpec<'a> {
    /// subjectAltName dNSNames of the server certificate, as is.
    pub server_sans: &'a [&'a str],
    /// The CRL revokes the server certificate instead of the client's.
    pub revoke_server: bool,
    /// Common Name of the client certificate, as is.
    pub client_cn: &'a str,
    /// CRL Distribution Point URI of the client certificate, as is.
    pub client_crl_uri: Option<&'a str>,
    /// The client certificate expires at the start of this year.
    pub client_expires: Option<i32>,
    /// Further extensions of the server certificate.
    pub server_extensions: Vec<rcgen::CustomExtension>,
}

impl Default for ChainSpec<'_> {
    fn default() -> Self {
        ChainSpec {
            server_sans: &["localhost"],
            revoke_server: false,
            client_cn: "switch-eth0",
            client_crl_uri: None,
            client_expires: None,
            server_extensions: Vec::new(),
        }
    }
}

/// The default chain: server cert for `localhost`, CRL revoking the client.
pub(crate) fn gen_chain() -> TestChain {
    gen_chain_from(&ChainSpec::default())
}

/// A chain whose server certificate carries `server_sans` and whose CRL
/// revokes either the client (`revoke_server == false`) or the server
/// certificate (`revoke_server == true`).
pub(crate) fn gen_chain_with(server_sans: &[&str], revoke_server: bool) -> TestChain {
    gen_chain_from(&ChainSpec {
        server_sans,
        revoke_server,
        ..ChainSpec::default()
    })
}

/// A chain built from `spec`.
pub(crate) fn gen_chain_from(spec: &ChainSpec<'_>) -> TestChain {
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
        DnType, IsCa, Issuer, KeyIdMethod, KeyPair, RevocationReason, RevokedCertParams,
        SerialNumber, date_time_ymd,
    };

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "USG Test NAS CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(
        spec.server_sans
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let server_serial = SerialNumber::from(vec![0x53, 0x52, 0x56, 0x01]);
    server_params.serial_number = Some(server_serial.clone());
    server_params.custom_extensions = spec.server_extensions.clone();
    let server = server_params.signed_by(&server_key, &issuer).unwrap();

    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(vec!["nas-1.usg.test".to_string()]).unwrap();
    client_params
        .distinguished_name
        .push(DnType::CommonName, spec.client_cn);
    client_params.crl_distribution_points = spec
        .client_crl_uri
        .iter()
        .map(|uri| CrlDistributionPoint {
            uris: vec![uri.to_string()],
        })
        .collect();
    if let Some(year) = spec.client_expires {
        client_params.not_after = date_time_ymd(year, 1, 1);
    }
    let client_serial = SerialNumber::from(vec![0x4e, 0x41, 0x53, 0x01]);
    client_params.serial_number = Some(client_serial.clone());
    let client = client_params.signed_by(&client_key, &issuer).unwrap();

    // A CRL from the same CA that revokes one of the two end-entity certs.
    let revoked_serial = if spec.revoke_server {
        server_serial
    } else {
        client_serial
    };
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: revoked_serial,
            revocation_time: date_time_ymd(2026, 1, 2),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap();

    TestChain {
        ca_pem: ca.pem(),
        ca_der: ca.der().clone(),
        server_cert_pem: server.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client.pem(),
        client_key_pem: client_key.serialize_pem(),
        client_cert_der: client.der().clone(),
        client_key_der: PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
        crl_der: crl.der().as_ref().to_vec(),
    }
}

/// `der` as a PEM section with the given label.
pub(crate) fn pem_section(label: &str, der: &[u8]) -> String {
    use base64ct::{Base64, Encoding as _};
    let body = Base64::encode_string(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// A self-signed certificate and its private key, as PEM, in each encoding a
/// key file may use: `(name, certificate, key)`. The keys are real ones, made
/// here by aws-lc-rs.
pub(crate) fn identities_in_every_key_encoding() -> Vec<(&'static str, String, String)> {
    use aws_lc_rs::encoding::{AsDer, EcPrivateKeyRfc5915Der, Pkcs8V1Der};
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair};

    let certificate = |pkcs8: &[u8]| {
        let key = rcgen::KeyPair::try_from(pkcs8).unwrap();
        rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem()
    };

    let ec = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let ec_pkcs8 = ec.to_pkcs8v1().unwrap();
    let ec_sec1: EcPrivateKeyRfc5915Der = ec.private_key().as_der().unwrap();
    let ec_cert = certificate(ec_pkcs8.as_ref());

    let rsa = aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa3072).unwrap();
    let rsa_pkcs8: Pkcs8V1Der = rsa.as_der().unwrap();
    let rsa_pkcs8 = rsa_pkcs8.as_ref();
    // PKCS#8 wraps the PKCS#1 key in an OCTET STRING: 4 octets of SEQUENCE
    // header, 3 of version, 15 of AlgorithmIdentifier, 4 of OCTET STRING
    // header (RFC 5208 §5).
    assert!(rsa_pkcs8[22] == 0x04, "not the expected PKCS#8 layout");
    let rsa_cert = certificate(rsa_pkcs8);

    vec![
        (
            "EC PKCS#8",
            ec_cert.clone(),
            pem_section("PRIVATE KEY", ec_pkcs8.as_ref()),
        ),
        (
            "EC SEC1",
            ec_cert,
            pem_section("EC PRIVATE KEY", ec_sec1.as_ref()),
        ),
        (
            "RSA PKCS#8",
            rsa_cert.clone(),
            pem_section("PRIVATE KEY", rsa_pkcs8),
        ),
        (
            "RSA PKCS#1",
            rsa_cert,
            pem_section("RSA PRIVATE KEY", &rsa_pkcs8[26..]),
        ),
    ]
}

/// A private key PEM file that lost its line breaks, in the ways templates and
/// environment variables lose them, by name. The decoder takes the line with
/// the BEGIN marker, which here holds the key, for the marker.
pub(crate) fn key_files_without_line_breaks() -> Vec<(&'static str, Vec<u8>)> {
    let key = gen_chain().server_key_pem;
    let key = key.trim_end();
    let body_start = key.find("KEY-----").unwrap() + "KEY-----".len();
    let (begin, rest) = key.split_at(body_start);
    let body = &rest[..rest.find("-----END").unwrap()];
    vec![
        ("one line", key.replace('\n', "").into_bytes()),
        ("literal \\n", key.replace('\n', "\\n").into_bytes()),
        (
            "spaces for line breaks",
            key.replace('\n', " ").into_bytes(),
        ),
        (
            "BEGIN and body joined, no END",
            format!("{begin}{}", body.trim_start()).into_bytes(),
        ),
    ]
}

/// Everything `error` can print: `Display` and `Debug` of it and of each of
/// its sources.
pub(crate) fn printed(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = String::new();
    let mut next = Some(error);
    while let Some(e) = next {
        text.push_str(&format!("{e}\n{e:?}\n"));
        next = e.source();
    }
    text
}

/// Whether `printed` holds any run of 8 octets of the file, or of the DER in
/// it, as text, as decimal octets, or in base64 (12 octets, any alignment).
/// The PEM markers do not count.
pub(crate) fn quotes_file(printed: &str, contents: &[u8]) -> bool {
    use base64ct::{Base64, Encoding as _};
    let mut text = String::from_utf8_lossy(contents).into_owned();
    for marker in ["BEGIN", "END"] {
        for label in [
            "CERTIFICATE",
            "PRIVATE KEY",
            "EC PRIVATE KEY",
            "RSA PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            text = text.replace(&format!("-----{marker} {label}-----"), "\n");
        }
    }
    let base64: String = text
        .replace("\\n", "")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    let der = Base64::decode_vec(&base64).unwrap_or_default();
    let decimal = |octets: &[u8]| {
        let list = format!("{octets:?}");
        list.trim_matches(['[', ']']).to_string()
    };
    [text.as_bytes(), der.as_slice()].iter().any(|octets| {
        octets.windows(8).any(|w| {
            std::str::from_utf8(w).is_ok_and(|w| printed.contains(w))
                || printed.contains(&decimal(w))
        }) || octets
            .windows(12)
            .any(|w| printed.contains(&Base64::encode_string(w)))
    })
}

/// Contents of key files that hold no usable private key, by name.
pub(crate) fn unusable_key_files() -> Vec<(&'static str, Vec<u8>)> {
    let chain = gen_chain();
    let key = chain.server_key_pem.as_str();
    let random: [u8; 48] = rand::random();
    let mut files = vec![
        ("empty", Vec::new()),
        ("blank", b"\n \r\n\n".to_vec()),
        (
            "binary",
            (0..4096).map(|_| rand::random::<u8>() | 0x80).collect(),
        ),
        (
            "certificate only",
            chain.server_cert_pem.clone().into_bytes(),
        ),
        (
            "no END line",
            key.as_bytes()[..key.find("-----END").unwrap()].to_vec(),
        ),
        (
            "not base64",
            key.replacen("KEY-----\n", "KEY-----\n!!!!", 1).into_bytes(),
        ),
        (
            "encrypted PKCS#8",
            pem_section("ENCRYPTED PRIVATE KEY", &random).into_bytes(),
        ),
        (
            "PKCS#8 label over random octets",
            pem_section("PRIVATE KEY", &random).into_bytes(),
        ),
        (
            "truncated DER",
            pem_section("PRIVATE KEY", &chain.client_key_der.secret_der()[..60]).into_bytes(),
        ),
    ];
    files.extend(key_files_without_line_breaks());
    files
}

/// The chain written to disk, as the config loaders read it. Dropping this
/// deletes the files.
pub(crate) struct TestPaths {
    pub _dir: tempfile::TempDir,
    pub ca: String,
    pub server_cert: String,
    pub server_key: String,
    pub client_cert: String,
    pub client_key: String,
    pub crl: String,
}

impl TestChain {
    /// Write every artefact to a fresh temp dir.
    pub(crate) fn write_to_tempdir(&self) -> TestPaths {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, data: &[u8]| {
            let path = dir.path().join(name);
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(data).unwrap();
            path.to_str().unwrap().to_string()
        };
        TestPaths {
            ca: write("ca.pem", self.ca_pem.as_bytes()),
            server_cert: write("server.pem", self.server_cert_pem.as_bytes()),
            server_key: write("server.key", self.server_key_pem.as_bytes()),
            client_cert: write("client.pem", self.client_cert_pem.as_bytes()),
            client_key: write("client.key", self.client_key_pem.as_bytes()),
            crl: write("ca.crl", &self.crl_der),
            _dir: dir,
        }
    }
}

/// A `ServerConfig` with lenient validation (so a bare Status-Server is
/// accepted without a Message-Authenticator) and the given PAP users.
pub(crate) fn lenient_server_config(users: &[(&str, &str)]) -> Arc<ServerConfig> {
    let config = Config {
        strict_rfc_compliance: false,
        ..Config::default()
    };
    let mut handler = SimpleAuthHandler::new();
    for (user, password) in users {
        handler.add_user(*user, *password);
    }
    Arc::new(ServerConfig::from_config(config, Arc::new(handler)).unwrap())
}

/// Start the real RadSec listener (`radsec::serve`) on an ephemeral loopback
/// port with `chain`'s server certificate, verifying client certificates
/// against `chain`'s CA — and, with `check_crl`, against its CRL. Returns the
/// bound address, the CoA registry and the paths (kept alive by the caller).
pub(crate) async fn spawn_radsec_home(
    chain: &TestChain,
    check_crl: bool,
    server_config: Arc<ServerConfig>,
) -> (SocketAddr, Arc<NasRegistry>, TestPaths) {
    let paths = chain.write_to_tempdir();
    let revocation = check_crl.then(|| crate::config::RevocationConfig {
        crl: crate::config::CrlSettings {
            static_files: vec![paths.crl.clone()],
            fetch: false,
            ..Default::default()
        },
        ..Default::default()
    });
    let cfg = RadSecConfig {
        listen_address: "127.0.0.1".to_string(),
        listen_port: 0,
        cert_path: paths.server_cert.clone(),
        key_path: paths.server_key.clone(),
        client_ca_path: paths.ca.clone(),
        revocation,
    };

    let tls_config = crate::radsec::build_server_config(&cfg).unwrap();
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry = NasRegistry::new();
    let reg = Arc::clone(&registry);
    tokio::spawn(async move {
        let _ = crate::radsec::serve(listener, acceptor, server_config, reg).await;
    });
    (addr, registry, paths)
}

/// What a scripted fake home server does with one inbound frame.
pub(crate) enum FakeAction {
    /// Write these frames back, in order, and keep the connection.
    Reply(Vec<Vec<u8>>),
    /// Drop the connection without replying.
    Close,
}

/// A scripted RadSec home server: mTLS acceptor over `chain` (client
/// certificates verified against the CA) using the given provider, one task
/// per connection, each decoded frame handed to `on_frame(connection_index,
/// &packet)`. Undecodable frames close the connection. Connections are
/// numbered from 1 in accept order.
pub(crate) async fn spawn_fake_tls_home_with_provider(
    chain: &TestChain,
    provider: rustls::crypto::CryptoProvider,
    on_frame: impl Fn(u64, &Packet) -> FakeAction + Send + Sync + 'static,
) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::server::WebPkiClientVerifier;

    let provider = Arc::new(provider);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain.ca_der.clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain.server_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_slice(chain.server_key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let on_frame = Arc::new(on_frame);
    let connections = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let n = connections.fetch_add(1, Ordering::SeqCst) + 1;
            let acceptor = acceptor.clone();
            let on_frame = Arc::clone(&on_frame);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf: Vec<u8> = Vec::with_capacity(RADIUS_MAX_LEN);
                loop {
                    while let Ok(Some(frame)) = take_frame(&mut buf) {
                        let Ok(packet) = Packet::decode(&frame) else {
                            return;
                        };
                        match on_frame(n, &packet) {
                            FakeAction::Reply(frames) => {
                                for f in frames {
                                    if tls.write_all(&f).await.is_err() {
                                        return;
                                    }
                                }
                                if tls.flush().await.is_err() {
                                    return;
                                }
                            }
                            FakeAction::Close => return,
                        }
                    }
                    match tls.read_buf(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    addr
}

/// A RadSec home server that completes the mTLS handshake and then never
/// reads again, keeping the TCP connection open (no FIN, no RST): a wedged
/// peer as the link's writer sees it. Its sockets get a small receive buffer
/// so the kernel stops accepting our bytes after a handful of frames rather
/// than after megabytes.
pub(crate) async fn spawn_fake_tls_home_that_never_reads(chain: &TestChain) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::server::WebPkiClientVerifier;
    use tokio::net::TcpSocket;

    let provider = Arc::new(usg_fips_tls::provider::fips_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain.ca_der.clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain.server_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_slice(chain.server_key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    // Accepted sockets inherit the listener's receive buffer size.
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                // Hold the connection open and never read from it.
                let _deaf = tls;
                std::future::pending::<()>().await;
            });
        }
    });
    addr
}

/// [`spawn_fake_tls_home_with_provider`] with the project's ML-KEM-1024-only
/// FIPS provider — what a conformant usg-radius / FreeRADIUS peer offers.
pub(crate) async fn spawn_fake_tls_home(
    chain: &TestChain,
    on_frame: impl Fn(u64, &Packet) -> FakeAction + Send + Sync + 'static,
) -> SocketAddr {
    spawn_fake_tls_home_with_provider(chain, usg_fips_tls::provider::fips_provider(), on_frame)
        .await
}

/// The clock of a TLS listener under test: the system's, until the test moves
/// it forward.
#[derive(Debug, Default)]
pub(crate) struct TestClock {
    ahead_secs: AtomicU64,
}

impl TestClock {
    /// Put the clock `years` (of 365 days) ahead of the system's.
    pub(crate) fn advance_years(&self, years: u64) {
        self.ahead_secs
            .store(years * 365 * 86_400, Ordering::SeqCst);
    }
}

impl rustls::time_provider::TimeProvider for TestClock {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let now = rustls::pki_types::UnixTime::now().as_secs();
        let now = now + self.ahead_secs.load(Ordering::SeqCst);
        Some(rustls::pki_types::UnixTime::since_unix_epoch(
            Duration::from_secs(now),
        ))
    }
}

/// Assert that `config` neither keeps sessions nor issues tickets.
pub(crate) fn assert_no_resumption(config: &rustls::ServerConfig) {
    assert!(!config.session_storage.can_cache());
    assert!(!config.ticketer.enabled());
    assert_eq!(config.send_tls13_tickets, 0);
    assert_eq!(config.max_tls13_tickets, 0);
}

/// Longest wait for something that should happen at once. Generous: it is
/// reached only when the property under test is broken.
pub(crate) const PROMPT: Duration = Duration::from_secs(20);

/// Longest time a check stays held if a failing test never opens the gate.
const HELD_AT_MOST: Duration = Duration::from_secs(60);

/// A client verifier whose check of one certificate waits until the test
/// opens it, as for a responder that does not answer. Other certificates are
/// checked at once.
///
/// It waits inside the production [`RevocationGate`], where the real verifier
/// waits for its network requests.
#[derive(Debug)]
pub(crate) struct GatedVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    slow: CertificateDer<'static>,
    gate: RevocationGate,
    check: Mutex<HeldCheck>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct HeldCheck {
    open: bool,
    /// The check panics instead of returning a verdict.
    panics: bool,
    /// Checks of the slow certificate started so far.
    started: usize,
}

impl GatedVerifier {
    pub(crate) fn new(
        inner: Arc<dyn ClientCertVerifier>,
        slow: CertificateDer<'static>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            slow,
            gate: RevocationGate::new("test"),
            check: Mutex::default(),
            changed: Condvar::new(),
        })
    }

    /// Let the held check, and every later one, go on to its verdict, or to a
    /// panic.
    pub(crate) fn open(&self, panics: bool) {
        let mut check = self.check.lock().unwrap();
        check.open = true;
        check.panics = panics;
        self.changed.notify_all();
    }

    pub(crate) fn started(&self) -> usize {
        self.check.lock().unwrap().started
    }

    /// Wait until `n` checks of the slow certificate have started; fail after
    /// `limit`.
    pub(crate) fn wait_started(&self, n: usize, limit: Duration) {
        let check = self.check.lock().unwrap();
        let (check, _) = self
            .changed
            .wait_timeout_while(check, limit, |c| c.started < n)
            .unwrap();
        let started = check.started;
        drop(check);
        assert!(started >= n, "the slow check never started");
    }

    fn hold(&self) {
        let mut check = self.check.lock().unwrap();
        check.started += 1;
        self.changed.notify_all();
        let (check, _) = self
            .changed
            .wait_timeout_while(check, HELD_AT_MOST, |c| !c.open)
            .unwrap();
        let panics = check.panics;
        drop(check);
        assert!(!panics, "the test asked this check to panic");
    }
}

/// Opens the gate when the test ends, also by a failed assertion, so that
/// dropping the runtime does not wait for the held check.
pub(crate) struct OpenOnDrop(pub(crate) Arc<GatedVerifier>);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open(false);
    }
}

impl ClientCertVerifier for GatedVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.slow.as_ref() && !self.gate.run(end_entity, || self.hold()) {
            return Err(rustls::Error::General("check refused".to_string()));
        }
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// DER TLV with a length below 128.
#[cfg(feature = "revocation")]
fn short_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    assert!(content.len() < 0x80, "short-form length");
    [&[tag, content.len() as u8], content].concat()
}

/// An OCSP responder that takes a connection and does not answer. Dropping
/// it closes the connection, which ends the client's request with an error.
#[cfg(feature = "revocation")]
pub(crate) struct HeldResponder {
    url: String,
    asked: std::sync::mpsc::Receiver<()>,
    _held: std::sync::mpsc::Sender<()>,
}

#[cfg(feature = "revocation")]
impl HeldResponder {
    pub(crate) fn start() -> Self {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let (tx, asked) = std::sync::mpsc::channel();
        let (held, until_dropped) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let connection = listener.accept();
            let _ = tx.send(());
            let _ = until_dropped.recv();
            drop(connection);
        });
        Self {
            url,
            asked,
            _held: held,
        }
    }

    /// Wait until a client has connected.
    pub(crate) fn wait_asked(&self) {
        self.asked
            .recv_timeout(PROMPT)
            .expect("the check asks the responder");
    }

    /// The Authority Information Access extension (RFC 5280 §4.2.2.1) that
    /// names this responder.
    pub(crate) fn extension(&self) -> rcgen::CustomExtension {
        // SEQUENCE { SEQUENCE { OID id-ad-ocsp, [6] IA5String url } }
        let id_ad_ocsp = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
        let access = [
            short_tlv(0x06, &id_ad_ocsp),
            short_tlv(0x86, self.url.as_bytes()),
        ]
        .concat();
        rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            short_tlv(0x30, &short_tlv(0x30, &access)),
        )
    }

    /// A configuration that asks only the responder a certificate names. Its
    /// timeout is longer than any test waits, so it decides nothing.
    pub(crate) fn config(
        on_error: crate::config::RevocationFailurePolicy,
    ) -> crate::config::RevocationConfig {
        crate::config::RevocationConfig {
            mode: crate::config::RevocationMode::OcspOnly,
            on_error,
            ocsp: crate::config::OcspSettings {
                fetch_timeout_secs: 60,
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

/// A CRL server that counts the requests it gets and answers none before the
/// test says with what. Dropping it answers those that wait with an error.
#[cfg(feature = "revocation")]
pub(crate) struct HeldCrlServer {
    address: SocketAddr,
    state: Arc<(Mutex<CrlAnswers>, Condvar)>,
}

#[cfg(feature = "revocation")]
#[derive(Default)]
struct CrlAnswers {
    requests: usize,
    /// `None` until the test decides; then the CRL, or `None` for an error.
    answer: Option<Option<Vec<u8>>>,
    stopped: bool,
}

#[cfg(feature = "revocation")]
impl HeldCrlServer {
    pub(crate) fn start() -> Self {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::<(Mutex<CrlAnswers>, Condvar)>::default();
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if shared.0.lock().unwrap().stopped {
                    return;
                }
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    // An error here is a client that went away.
                    let _ = serve_crl(stream?, &shared);
                    std::io::Result::Ok(())
                });
            }
        });
        Self { address, state }
    }

    /// Answer the requests that wait, and later ones, with `crl`, or with an
    /// HTTP error.
    pub(crate) fn answer(&self, crl: Option<Vec<u8>>) {
        self.state.0.lock().unwrap().answer = Some(crl);
        self.state.1.notify_all();
    }

    pub(crate) fn requests(&self) -> usize {
        self.state.0.lock().unwrap().requests
    }

    pub(crate) fn url(&self) -> String {
        format!("http://{}/ca.crl", self.address)
    }

    /// `check` checks one certificate that names this server, with a verifier
    /// that fails open. Of one more check at the same time than a certificate
    /// has places, exactly one is refused, before the CRL is there. The others
    /// pass once it is `crl`, after one download.
    pub(crate) fn assert_shared_and_bounded(
        &self,
        crl: &[u8],
        check: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        use crate::revocation_gate::MAX_PER_CERTIFICATE;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let check = Arc::new(check);
        let (tx, verdicts) = std::sync::mpsc::channel();
        for _ in 0..=MAX_PER_CERTIFICATE {
            let (check, tx) = (Arc::clone(&check), tx.clone());
            runtime.spawn(async move { tx.send(check()) });
        }
        // Only a check that found every place taken ends before the answer.
        let first = verdicts.recv_timeout(PROMPT);
        let second = verdicts.try_recv();
        let mut accepted = 0;
        self.answer(Some(crl.to_vec()));
        for _ in 0..MAX_PER_CERTIFICATE {
            accepted += usize::from(verdicts.recv_timeout(PROMPT) == Ok(true));
        }
        assert_eq!(first, Ok(false), "one check is refused at once");
        assert!(second.is_err(), "the others wait");
        assert_eq!(accepted, MAX_PER_CERTIFICATE);
        assert_eq!(self.requests(), 1);
    }

    /// The CRL Distribution Points extension (RFC 5280 §4.2.1.13) that names
    /// this server.
    pub(crate) fn extension(&self) -> rcgen::CustomExtension {
        // SEQUENCE { DistributionPoint SEQUENCE { distributionPoint [0] {
        //   fullName [0] { uniformResourceIdentifier [6] IA5String } } } }
        let url = self.url();
        let full_name = short_tlv(0xa0, &short_tlv(0x86, url.as_bytes()));
        let point = short_tlv(0x30, &short_tlv(0xa0, &full_name));
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 31], short_tlv(0x30, &point))
    }

    /// A configuration that downloads the CRL a certificate names. Its timeout
    /// is longer than any test waits, so it decides nothing.
    pub(crate) fn config(
        on_error: crate::config::RevocationFailurePolicy,
    ) -> crate::config::RevocationConfig {
        crate::config::RevocationConfig {
            mode: crate::config::RevocationMode::CrlOnly,
            on_error,
            crl: crate::config::CrlSettings {
                fetch_timeout_secs: 120,
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

#[cfg(feature = "revocation")]
impl Drop for HeldCrlServer {
    fn drop(&mut self) {
        // Not `unwrap`: this may run while a failed test unwinds.
        if let Ok(mut state) = self.state.0.lock() {
            state.stopped = true;
            state.answer = Some(None);
        }
        self.state.1.notify_all();
        // Wakes the thread that accepts.
        let _ = std::net::TcpStream::connect(self.address);
    }
}

#[cfg(feature = "revocation")]
fn serve_crl(
    mut stream: std::net::TcpStream,
    (state, changed): &(Mutex<CrlAnswers>, Condvar),
) -> std::io::Result<()> {
    use std::io::Read as _;

    // The head must be read: unread data would reset the connection.
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        request.push(byte[0]);
    }
    let answer = {
        let mut state = state.lock().unwrap();
        state.requests += 1;
        let state = changed.wait_while(state, |s| s.answer.is_none()).unwrap();
        state.answer.clone().flatten()
    };
    let (status, body) = match answer {
        Some(crl) => ("200 OK", crl),
        None => ("500 Internal Server Error", Vec::new()),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)
}
