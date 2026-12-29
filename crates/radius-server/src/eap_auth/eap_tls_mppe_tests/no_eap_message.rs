//! Requests without an EAP-Message on a server with an `eap` block: PAP is
//! rejected (RFC 2865 §2.2), CHAP is verified, and neither opens an EAP
//! conversation. Only an EAP-Message does, also an empty one (EAP-Start).

use super::*;
use radius_proto::auth::encrypt_user_password;
use radius_proto::chap::compute_chap_response;

const REFUSED: &str = "Access-Request without EAP-Message on an EAP server; rejecting";

fn wrong_password() -> String {
    format!("{}x", teap_password())
}

/// A signed Access-Request of `TEAP_USER` with what `credentials` makes for
/// its Request Authenticator.
fn login(credentials: impl Fn(&[u8; 16]) -> Vec<(AttributeType, Vec<u8>)>) -> Packet {
    let mut p = Packet::new(Code::AccessRequest, 1, generate_request_authenticator());
    let mut attributes = vec![
        (AttributeType::UserName, TEAP_USER.as_bytes().to_vec()),
        (AttributeType::NasIdentifier, b"test-nas".to_vec()),
    ];
    attributes.extend(credentials(&p.authenticator));
    attributes.push((AttributeType::MessageAuthenticator, vec![0; 16]));
    for (kind, value) in attributes {
        p.add_attribute(Attribute::new(kind as u8, value).unwrap());
    }
    resign(p)
}

fn pap(password: &str, state: Option<&[u8]>) -> Packet {
    login(|authenticator| {
        let hidden = encrypt_user_password(password.as_bytes(), secret(), authenticator).unwrap();
        let mut credentials = vec![(AttributeType::UserPassword, hidden)];
        credentials.extend(state.map(|s| (AttributeType::State, s.to_vec())));
        credentials
    })
}

fn chap(password: &str) -> Packet {
    login(|authenticator| {
        let mut value = vec![7];
        value.extend(compute_chap_response(7, password, authenticator));
        vec![(AttributeType::ChapPassword, value)]
    })
}

fn eap_start() -> Packet {
    login(|_| vec![(AttributeType::EapMessage, Vec::new())])
}

/// The server's reply to each request, the live EAP conversations after it,
/// and its log. One server for all, so that nothing can hide in the first.
fn exchange(requests: &[Packet]) -> Vec<(Packet, usize, String)> {
    let handler = Arc::new(teap_handler(&gen_pki()));
    let config = Config {
        strict_rfc_compliance: false,
        ..Config::default()
    };
    let config = Arc::new(ServerConfig::from_config(config, handler.clone()).unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let nas = "10.0.0.1:1812".parse().unwrap();
    let answer = |request: &Packet| {
        let bytes = request.encode().unwrap();
        let (reply, log) = capture_logs(|| {
            runtime.block_on(RadiusServer::process_request(
                &bytes,
                nas,
                secret(),
                PortRole::Auth,
                &config,
            ))
        });
        let reply = Packet::decode(&reply.unwrap().expect("a reply")).unwrap();
        (reply, handler.active_session_count(), log)
    };
    requests.iter().map(answer).collect()
}

/// The right and the wrong password get the same Access-Reject, never an EAP
/// challenge, and the log says why.
#[test]
fn pap_is_rejected_with_the_reason_in_the_log() {
    let wrong = wrong_password();
    let logins = [
        pap(teap_password(), None),
        pap(&wrong, None),
        // The answer of a NAS to an earlier challenge.
        pap(teap_password(), Some(&[7; 16])),
    ];
    for (n, (reply, sessions, log)) in exchange(&logins).into_iter().enumerate() {
        assert_eq!(reply.code, Code::AccessReject, "login {n}");
        for absent in [AttributeType::State, AttributeType::EapMessage] {
            assert!(reply.find_attribute(absent as u8).is_none(), "login {n}");
        }
        assert_eq!(sessions, 0, "login {n}");
        let lines = lines_with(&log, REFUSED);
        assert_eq!(lines.len(), 1, "login {n}");
        for part in [
            "WARN",
            "PAP (User-Password) is not accepted when an `eap` block is configured",
            "10.0.0.1",
            TEAP_USER,
        ] {
            assert!(lines[0].contains(part), "login {n}: no {part:?}");
        }
        assert!(!log.contains(teap_password()), "login {n}: password in log");
    }
}

/// CHAP is verified against the `users` list, as without an `eap` block.
#[test]
fn chap_is_verified_without_an_eap_conversation() {
    let logins = [chap(teap_password()), chap(&wrong_password())];
    let codes = [Code::AccessAccept, Code::AccessReject];
    for ((reply, sessions, log), code) in exchange(&logins).into_iter().zip(codes) {
        assert_eq!(reply.code, code);
        assert_eq!(sessions, 0);
        assert!(lines_with(&log, REFUSED).is_empty());
    }
}

/// RFC 3579 §2.1: an EAP-Message without data asks the server to begin.
#[test]
fn an_eap_start_begins_a_conversation() {
    let (reply, sessions, log) = exchange(&[eap_start()]).remove(0);
    assert_eq!(reply.code, Code::AccessChallenge);
    let request = eap_from_radius_packet(&reply).unwrap().unwrap();
    assert_eq!(request.eap_type, Some(EapType::Teap));
    assert_eq!(sessions, 1);
    assert!(lines_with(&log, REFUSED).is_empty());
}

/// The entry points of the handler itself, for requests that the server
/// refuses earlier or never makes: no conversation, new or live, is touched.
#[test]
fn the_handler_opens_no_conversation_without_an_eap_message() {
    let handler = eap_handler(&gen_pki());
    let live = start_conversation(&handler, 1);
    let state_only = login(|_| vec![(AttributeType::State, live.clone())]);
    let attempts: [(&str, &dyn Fn() -> AuthResult); 5] = [
        ("State only", &|| {
            handler.authenticate_request(&state_only, secret())
        }),
        ("no credentials", &|| {
            handler.authenticate_request(&login(|_| vec![]), secret())
        }),
        ("PAP", &|| {
            handler.authenticate_request(&pap(teap_password(), Some(&live)), secret())
        }),
        ("challenge entry point, password", &|| {
            handler.authenticate_with_challenge(TEAP_USER, Some(teap_password()), None)
        }),
        ("challenge entry point, no password", &|| {
            handler.authenticate_with_challenge(TEAP_USER, None, None)
        }),
    ];
    let before = session_snapshot(&handler, &live);
    for (what, attempt) in attempts {
        let (result, log) = capture_logs(attempt);
        assert_eq!(result, AuthResult::Reject, "{what}");
        assert_eq!(handler.active_session_count(), 1, "{what}");
        assert_eq!(session_snapshot(&handler, &live), before, "{what}");
        assert_eq!(lines_with(&log, REFUSED).len(), 1, "{what}");
    }
}
