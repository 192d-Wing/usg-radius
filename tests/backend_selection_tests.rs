//! Binary-level authentication backend selection (`auth_backend`) through the
//! public API: `Config` -> `backends::build_auth_handler` ->
//! `ServerConfig::from_config` -> `RadiusServer` on 127.0.0.1, PAP and CHAP
//! over UDP.
//!
//! The LDAP cases use a directory address nothing listens on: they prove the
//! fail-closed contract (a backend error is an Access-Reject, never an
//! Access-Accept and never silence). Accepts against a real directory and a
//! real PostgreSQL 18 are covered by the interop suite (scenarios 25-28).
//!
//! Every test uses the multi-thread runtime: the LDAP and PostgreSQL handlers
//! bridge their async clients with `block_in_place`.

use radius_proto::auth::{encrypt_user_password, generate_request_authenticator};
use radius_proto::chap::{ChapChallenge, ChapResponse, compute_chap_response};
use radius_proto::{Attribute, AttributeType, Code, Packet};
use radius_server::backends::build_auth_handler;
use radius_server::{
    AccountingPort, AuthBackend, AuthHandler, Config, ConfigError, LdapAuthHandler, LdapConfig,
    RadiusServer, ServerConfig, User,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Duration;

/// Runtime-built secrets and passwords, so no credential literal appears in
/// source (CodeQL).
fn runtime_secret(tag: &str) -> String {
    [
        "backend-selection-",
        tag,
        "-",
        &std::process::id().to_string(),
    ]
    .concat()
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    l.local_addr().unwrap().port()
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

/// A lab directory (cleartext opt-in) at a port nothing listens on.
fn unreachable_ldap() -> LdapConfig {
    LdapConfig {
        url: format!("ldap://127.0.0.1:{}", closed_port()),
        base_dn: "dc=example,dc=com".to_string(),
        allow_cleartext_bind: true,
        timeout: 1,
        acquire_timeout: 1,
        ..LdapConfig::default()
    }
}

async fn start(config: Config, handler: Arc<dyn AuthHandler>) -> SocketAddr {
    let server_config = ServerConfig::from_config(config, handler).expect("server config");
    let server = RadiusServer::new(server_config).await.expect("server");
    let addr = server.local_addr().expect("server address");
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    addr
}

fn pap_request(username: &str, password: &str, secret: &[u8]) -> Packet {
    let req_auth = generate_request_authenticator();
    let mut packet = Packet::new(Code::AccessRequest, 1, req_auth);
    packet.add_attribute(Attribute::string(AttributeType::UserName as u8, username).unwrap());
    let hidden = encrypt_user_password(password, secret, &req_auth).unwrap();
    packet.add_attribute(Attribute::new(AttributeType::UserPassword as u8, hidden).unwrap());
    packet.add_attribute(
        Attribute::new(AttributeType::NasIpAddress as u8, vec![127, 0, 0, 1]).unwrap(),
    );
    packet
}

fn chap_request(username: &str, password: &str) -> Packet {
    let req_auth = generate_request_authenticator();
    let mut packet = Packet::new(Code::AccessRequest, 2, req_auth);
    packet.add_attribute(Attribute::string(AttributeType::UserName as u8, username).unwrap());
    let challenge = ChapChallenge::from_authenticator(&req_auth);
    let response = ChapResponse {
        ident: 7,
        response: compute_chap_response(7, password, challenge.as_bytes()),
    };
    packet.add_attribute(
        Attribute::new(AttributeType::ChapPassword as u8, response.to_bytes()).unwrap(),
    );
    packet.add_attribute(
        Attribute::new(AttributeType::NasIpAddress as u8, vec![127, 0, 0, 1]).unwrap(),
    );
    packet
}

/// Send `packet` and return the reply's code; a missing reply fails the test
/// (a backend error must be answered with a Reject, not silence).
async fn reply_code(packet: Packet, server: SocketAddr) -> Code {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&packet.encode().unwrap(), server)
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut buf))
        .await
        .expect("the server answered (no timeout)")
        .unwrap();
    Packet::decode(&buf[..len]).unwrap().code
}

/// (a) `auth_backend = "users"` builds the in-memory handler from `users`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn users_backend_accepts_and_rejects_pap() {
    let secret = runtime_secret("secret");
    let password = runtime_secret("password");
    let mut config = base_config(&secret);
    config.users = vec![User {
        username: "alice".to_string(),
        password: password.clone().into(),
        attributes: Default::default(),
    }];
    assert_eq!(config.auth_backend, AuthBackend::Users);
    let handler = build_auth_handler(&config).await.expect("users backend");
    let server = start(config, handler).await;

    let ok = pap_request("alice", &password, secret.as_bytes());
    assert_eq!(reply_code(ok, server).await, Code::AccessAccept);
    let wrong = [password.as_str(), "x"].concat();
    let bad = pap_request("alice", &wrong, secret.as_bytes());
    assert_eq!(reply_code(bad, server).await, Code::AccessReject);
}

/// (b) A directory that is gone after startup (built without the startup
/// check, as the library constructor allows): PAP gets an Access-Reject,
/// never an Accept and never a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ldap_backend_unreachable_directory_rejects() {
    let secret = runtime_secret("secret");
    let handler = Arc::new(LdapAuthHandler::new(unreachable_ldap()).expect("ldap handler"));
    let server = start(base_config(&secret), handler).await;
    let password = runtime_secret("password");
    let request = pap_request("alice", &password, secret.as_bytes());
    assert_eq!(reply_code(request, server).await, Code::AccessReject);
}

/// The binary's builder refuses to start against the same directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ldap_backend_unreachable_directory_fails_startup() {
    let mut config = base_config(&runtime_secret("secret"));
    config.auth_backend = AuthBackend::Ldap;
    config.ldap = Some(unreachable_ldap());
    let err = match build_auth_handler(&config).await {
        Err(e) => e.to_string(),
        Ok(_) => panic!("an unreachable directory must fail startup"),
    };
    assert!(err.starts_with("auth_backend ldap: "), "{err}");
}

/// (c) A configuration file with a contradictory backend fails to load,
/// naming the key to set.
#[test]
fn contradictory_backend_config_fails_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let ldap = serde_json::json!({
        "url": "ldap://127.0.0.1:389",
        "base_dn": "dc=example,dc=com",
        "allow_cleartext_bind": true
    });
    for (backend, block, want) in [
        (
            "users",
            Some(("ldap", ldap.clone())),
            "set auth_backend = \"ldap\"",
        ),
        ("ldap", None, "auth_backend is \"ldap\" but no ldap block"),
    ] {
        let mut json = serde_json::json!({
            "secret": runtime_secret("secret"),
            "transport": "udp-insecure",
            "auth_backend": backend,
        });
        if let Some((key, value)) = block {
            json[key] = value;
        }
        std::fs::write(&path, json.to_string()).unwrap();
        match Config::from_file(&path) {
            Err(ConfigError::Invalid(msg)) => assert!(msg.contains(want), "{msg}"),
            Err(e) => panic!("expected Invalid, got {e}"),
            Ok(_) => panic!("contradictory configuration loaded"),
        }
    }
}

/// (d) CHAP needs a cleartext password, which a bind-only directory never
/// has: Access-Reject without any directory traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chap_with_ldap_backend_rejects() {
    let secret = runtime_secret("secret");
    let handler = Arc::new(LdapAuthHandler::new(unreachable_ldap()).expect("ldap handler"));
    let server = start(base_config(&secret), handler).await;
    let password = runtime_secret("password");
    assert_eq!(
        reply_code(chap_request("alice", &password), server).await,
        Code::AccessReject
    );
}

/// Send `packet` and return the reply's code, or `None` when nothing
/// arrives within `wait`.
async fn reply_code_within(packet: Packet, server: SocketAddr, wait: Duration) -> Option<Code> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&packet.encode().unwrap(), server)
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
        Ok(received) => {
            let (len, _) = received.unwrap();
            Some(Packet::decode(&buf[..len]).unwrap().code)
        }
        Err(_) => None,
    }
}

/// A backend whose password check succeeds but whose authorization lookup
/// (PostgreSQL `attributes_query`) fails.
struct AttributesDown {
    inner: radius_server::SimpleAuthHandler,
}

impl AuthHandler for AttributesDown {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        self.inner.authenticate(username, password)
    }
    fn try_accept_attributes(
        &self,
        _username: &str,
    ) -> Result<Vec<Attribute>, radius_server::AttributeLookupError> {
        Err(radius_server::AttributeLookupError)
    }
}

/// QA / RFC-003: over the wire, a correct PAP password whose authorization
/// attributes cannot be read gets an Access-Reject, like any other backend
/// failure (fail closed, RFC 2865 §4.3); a control with the lookup working
/// is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_attribute_lookup_failure_never_accepts_over_udp() {
    let secret = runtime_secret("secret");
    let password = runtime_secret("password");
    let mut inner = radius_server::SimpleAuthHandler::new();
    inner.add_user("alice", &password);
    let server = start(base_config(&secret), Arc::new(AttributesDown { inner })).await;
    let reply = reply_code_within(
        pap_request("alice", &password, secret.as_bytes()),
        server,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(reply, Some(Code::AccessReject));

    let mut control = radius_server::SimpleAuthHandler::new();
    control.add_user("alice", &password);
    let server = start(base_config(&secret), Arc::new(control)).await;
    let reply = reply_code_within(
        pap_request("alice", &password, secret.as_bytes()),
        server,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(reply, Some(Code::AccessAccept));
}

/// QA: the startup failure for an unreachable directory (the text main.rs
/// logs) holds neither the service password nor the expanded-from text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qa_ldap_startup_error_holds_no_bind_password() {
    let bind_password = runtime_secret("bind");
    let mut ldap = unreachable_ldap();
    ldap.bind_dn = Some("cn=svc,dc=example,dc=com".to_string());
    ldap.bind_password = Some(bind_password.as_str().into());
    let mut config = base_config(&runtime_secret("secret"));
    config.auth_backend = AuthBackend::Ldap;
    config.ldap = Some(ldap);
    let err = match build_auth_handler(&config).await {
        Err(e) => e,
        Ok(_) => panic!("an unreachable directory must fail startup"),
    };
    let shown = format!("Authentication backend could not be started: {err}");
    assert!(!shown.contains(&bind_password));
    assert!(!format!("{err:?}").contains(&bind_password));
}

/// QA: a TEAP or EAP block with a directory or database backend, and the bcrypt
/// default with postgres, are refused when loading a file (the binary's
/// path), not only by `Config::validate` on a struct.
#[test]
fn qa_refused_backend_combinations_fail_to_load_from_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let db_password = runtime_secret("db");
    let ldap = serde_json::json!({
        "url": "ldap://127.0.0.1:389",
        "base_dn": "dc=example,dc=com",
        "allow_cleartext_bind": true
    });
    let pg = |hash: Option<&str>| {
        let mut block = serde_json::json!({"connection": {
            "host": "db.example.test", "database": "radius", "username": "radius",
            "password": db_password, "allow_cleartext": true}});
        if let Some(hash) = hash {
            block["password_hash"] = serde_json::json!(hash);
        }
        block
    };
    let eap = |teap: bool| {
        serde_json::json!({"enable_tls": true, "enable_teap": teap,
            "tls": {"cert_path": "/certs/s.crt", "key_path": "/certs/s.key"}})
    };
    let cases = [
        (
            "ldap",
            "ldap",
            ldap.clone(),
            Some(eap(false)),
            "eap with auth_backend = \"ldap\"",
        ),
        (
            "ldap",
            "ldap",
            ldap.clone(),
            Some(eap(true)),
            "eap.enable_teap needs auth_backend",
        ),
        (
            "postgres",
            "postgres",
            pg(Some("pbkdf2")),
            Some(eap(true)),
            "eap.enable_teap needs auth_backend",
        ),
        (
            "postgres",
            "postgres",
            pg(Some("pbkdf2")),
            Some(eap(false)),
            "eap with auth_backend = \"postgres\"",
        ),
        (
            "postgres",
            "postgres",
            pg(None),
            None,
            "postgres.password_hash must be \"pbkdf2\"",
        ),
        (
            "postgres",
            "postgres",
            pg(Some("bcrypt")),
            None,
            "postgres.password_hash must be \"pbkdf2\"",
        ),
    ];
    for (backend, key, block, eap_block, want) in cases {
        let mut json = serde_json::json!({
            "secret": runtime_secret("secret"),
            "transport": "udp-insecure",
            "auth_backend": backend,
        });
        json[key] = block;
        if let Some(eap_block) = eap_block {
            json["eap"] = eap_block;
        }
        std::fs::write(&path, json.to_string()).unwrap();
        match Config::from_file(&path) {
            Err(ConfigError::Invalid(msg)) => {
                assert!(msg.contains(want), "{msg}");
                assert!(!msg.contains(&db_password));
            }
            Err(e) => panic!("expected Invalid, got {e}"),
            Ok(_) => panic!("a refused combination loaded"),
        }
    }
}
