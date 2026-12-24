//! TLS 1.2 without Extended Master Secret (RFC 7627) is refused for EAP-TLS
//! and EAP-TEAP, because EAP keys must not be exported from it (§5.4).
//!
//! rustls clients always offer the extension, so the negative cases send a
//! genuine rustls ClientHello with the extension cut out ([`without_ems`]).
//! The server refuses it at once, so the peer never has to finish a handshake
//! over the altered message. A whole handshake with a client that really lacks
//! the extension (OpenSSL) runs in `tests/interop`.

use super::*;

const TLS12: &rustls::SupportedProtocolVersion = &rustls::version::TLS12;
/// The operator's log line.
const REFUSED: &str = "TLS handshake refused";
/// The `extended_master_secret` extension, RFC 7627 §5.1.
const EMS_EXTENSION: [u8; 4] = [0x00, 0x17, 0x00, 0x00];
/// Plaintext fatal handshake_failure(40): RFC 7627 §5.2, RFC 5246 §7.2.
const HANDSHAKE_FAILURE: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

/// `hello`, one record with a ClientHello (RFC 5246 §7.4.1.2), without its
/// `extended_master_secret` extension. Panics if it had none.
pub(super) fn without_ems(hello: &[u8]) -> Vec<u8> {
    let u16_at = |at: usize| usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    assert_eq!((hello[0], hello[5]), (22, 1), "one ClientHello record");
    assert_eq!(hello.len(), 5 + u16_at(3), "one record");
    // Record header 5, handshake header 4, version 2, random 32.
    let mut at = 43;
    at += 1 + usize::from(hello[at]); // session_id
    at += 2 + u16_at(at); // cipher_suites
    at += 1 + usize::from(hello[at]); // compression_methods
    let extensions = at + 2;
    assert_eq!(hello.len(), extensions + u16_at(at), "extensions come last");

    let mut kept = Vec::new();
    let mut next = extensions;
    while next < hello.len() {
        let end = next + 4 + u16_at(next + 2);
        if hello[next..end] != EMS_EXTENSION {
            kept.extend_from_slice(&hello[next..end]);
        }
        next = end;
    }
    let removed = hello.len() - extensions - kept.len();
    assert_eq!(removed, EMS_EXTENSION.len(), "the extension was offered");

    let len = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
    let mut out = hello[..at].to_vec();
    out.extend(len(kept.len()));
    out.extend(kept);
    let record = len(out.len() - 5);
    let handshake = len(out.len() - 9);
    out[3..5].copy_from_slice(&record);
    out[7..9].copy_from_slice(&handshake);
    out
}

/// Where the conversation's TLS configuration comes from.
#[derive(Debug, Clone, Copy)]
enum Source {
    Template,
    /// The `eap` block of the server's configuration.
    ConfigFile,
    /// A library caller's `ServerConfig` that does not require the extension.
    RawConfig,
}

impl Source {
    const ALL: [Self; 3] = [Self::Template, Self::ConfigFile, Self::RawConfig];

    fn handler(self, pki: &TestPki, teap: bool, user: &str) -> EapAuthHandler {
        let mut inner = SimpleAuthHandler::new();
        inner.add_user(user, teap_password());
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        let template = client_auth_template(pki);
        match self {
            Self::Template if teap => handler.configure_teap_with_template("", template, true),
            Self::Template => handler.configure_tls_with_template("", template, true),
            Self::ConfigFile => handler
                .configure_from_config(&crate::config::EapConfig {
                    enable_tls: !teap,
                    enable_teap: teap,
                    ..eap_config(pki, false, true)
                })
                .unwrap(),
            Self::RawConfig => {
                let raw = Arc::new(lax(template.base()));
                if teap {
                    handler.configure_teap_with_client_auth("", raw, true);
                } else {
                    handler.configure_tls_with_client_auth("", raw, true);
                }
            }
        }
        handler
    }
}

/// `config` as rustls builds it by default: the extension is optional.
fn lax(config: &rustls::ServerConfig) -> rustls::ServerConfig {
    let mut config = config.clone();
    config.require_ems = false;
    config
}

/// A TLS 1.2 peer configuration that itself insists on the extension, so a
/// completed handshake shows that the server's ServerHello carried it too.
fn strict_peer_config(pki: &TestPki, user: &str) -> Arc<ClientConfig> {
    let mut config = peer_config(pki, user, TLS12);
    Arc::make_mut(&mut config).require_ems = true;
    config
}

/// One line for the operator: what is missing and for which method, with no
/// User-Name; and nothing that shows a key.
fn assert_refusal_logged(log: &str, method: &str, user: &str, case: &str) {
    let refused = lines_with(log, REFUSED);
    assert_eq!(refused.len(), 1, "{case}");
    for expected in [
        "WARN",
        "Extended Master Secret",
        "extended_master_secret_missing",
        &format!("method=\"{method}\""),
    ] {
        assert!(refused[0].contains(expected), "{expected}: {case}");
    }
    assert!(!refused[0].contains(user), "User-Name logged: {case}");
    assert!(!log.contains("processing error"), "logged twice: {case}");
    assert!(!log.contains("MSK"), "{case}");
}

/// RFC 7627 §5.2, §5.4 for EAP-TLS: alert, EAP-Failure, no key; and the same
/// peer with the extension is accepted with the RFC 5216 §2.3 MSK.
#[test]
fn eap_tls12_requires_the_extension() {
    for source in Source::ALL {
        let case = format!("{source:?}");
        let pki = gen_pki();
        let user = user_identity("emstls");
        let handler = source.handler(&pki, false, &user);
        let config = strict_peer_config(&pki, &user);

        let mut peer = Supplicant::from_config(Arc::clone(&config));
        peer.omit_ems = true;
        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert_eq!(result, AuthResult::Reject, "{case}");
        assert_eq!(peer.last_tls_message, HANDSHAKE_FAILURE, "{case}");
        assert_eq!(
            peer.received_alert,
            Some(AlertDescription::HandshakeFailure),
            "{case}"
        );
        assert_eq!(lines_with(&log, ALERT_SENT).len(), 1, "{case}");
        assert_refusal_logged(&log, "EAP-TLS", &user, &case);
        assert_eq!(handler.active_session_count(), 0, "released: {case}");

        assert_eap_tls_accept(&handler, &config, &user, FULL, &case);
    }
}

/// The same for EAP-TEAP: Phase 1 is refused, so Phase 2 never starts.
#[test]
fn eap_teap_tls12_requires_the_extension() {
    for source in Source::ALL {
        let case = format!("{source:?}");
        let pki = gen_pki();
        let user = user_identity("emsteap");
        let handler = source.handler(&pki, true, &user);
        let config = strict_peer_config(&pki, &user);

        let mut peer = teap_peer(&config, &user);
        peer.omit_ems = true;
        let (result, log) = run_teap_logged(&handler, &mut peer, &user);
        assert_eq!(result, AuthResult::Reject, "{case}");
        assert_eq!(
            peer.received_alert,
            Some(AlertDescription::HandshakeFailure),
            "{case}"
        );
        assert_eq!(peer.server_result, None, "no Phase 2: {case}");
        assert_eq!(lines_with(&log, TEAP_ALERT_SENT).len(), 1, "{case}");
        assert_refusal_logged(&log, "EAP-TEAP", &user, &case);
        assert_eq!(handler.active_session_count(), 0, "released: {case}");

        let peer = assert_teap_accept(&handler, &config, &user, FULL, &case);
        assert_eq!(
            peer.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2),
            "{case}"
        );
    }
}

/// Control: the only thing wrong with the altered ClientHello is the missing
/// extension. A rustls server that does not require it answers with its
/// ServerHello.
#[test]
fn altered_hello_is_otherwise_valid() {
    let pki = gen_pki();
    let user = user_identity("emscontrol");
    let template = client_auth_template(&pki);
    let hello = Supplicant::from_config(peer_config(&pki, &user, TLS12)).pending_tls();
    let hello = without_ems(&hello);
    let answer = |config: rustls::ServerConfig| {
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        server.read_tls(&mut &hello[..]).unwrap();
        server.process_new_packets().map(|_| server.wants_write())
    };
    assert_eq!(answer(lax(template.base())), Ok(true));
    assert_eq!(
        answer((**template.base()).clone()),
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ExtendedMasterSecretExtensionRequired
        ))
    );
}

/// RFC 7627 §5.3: a session that used the extension is not resumed by a
/// ClientHello without it. The refusal comes before the session lookup, so
/// it does not cost the session's owner the session.
#[test]
fn eap_tls12_session_is_not_resumed_without_the_extension() {
    let pki = gen_pki();
    let user = user_identity("emsresume");
    let handler = Source::Template.handler(&pki, false, &user);
    let config = strict_peer_config(&pki, &user);
    assert_eap_tls_accept(&handler, &config, &user, FULL, "first");

    let offers_session = Supplicant::from_config(Arc::clone(&config)).pending_tls();
    assert_eq!(offers_session[43], 32, "the peer offers its session ID");
    let mut peer = Supplicant::from_config(Arc::clone(&config));
    peer.omit_ems = true;
    let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
    assert_eq!(result, AuthResult::Reject);
    assert_eq!(peer.last_tls_message, HANDSHAKE_FAILURE);
    assert_refusal_logged(&log, "EAP-TLS", &user, "resumption");

    assert_eap_tls_accept(&handler, &config, &user, RESUMED, "owner");
}

/// TLS 1.3 has no such extension: a peer that offers TLS 1.3 and 1.2 without
/// it gets the TLS 1.3 server flight, not an alert.
#[test]
fn tls13_does_not_need_the_extension() {
    let pki = gen_pki();
    let user = user_identity("emstls13");
    let handler = Source::Template.handler(&pki, false, &user);
    let auth = client_cert(&pki, "usg device", vec![email_san(&user)]);
    let config = Supplicant::client_config(&pki, Some(auth), &BOTH_TLS_VERSIONS);
    let hello = without_ems(&Supplicant::from_config(Arc::clone(&config)).pending_tls());
    let (_, flight) = open_with_hello(&handler, &user, |start| {
        Supplicant::tls_response(start.identifier, hello)
    });
    let flight = EapTlsPacket::from_eap_data(&flight.data).unwrap().tls_data;
    // A ServerHello whose supported_versions selects TLS 1.3 (RFC 8446
    // §4.2.1: type 43, length 2, 0x0304).
    assert_eq!((flight[0], flight[5]), (22, 2), "ServerHello");
    let record = &flight[..5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]))];
    let tls13 = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    assert!(record.windows(tls13.len()).any(|w| w == tls13), "TLS 1.3");

    assert_eap_tls_accept(&handler, &config, &user, FULL, "with the extension");
}
