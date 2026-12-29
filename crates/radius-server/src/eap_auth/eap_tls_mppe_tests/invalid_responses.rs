//! EAP-Responses of a Type the outstanding Request does not allow (RFC 3748
//! §2.1, §4.1), answered as RFC 3579 §2.2 describes: the last EAP-Request
//! again with Error-Cause 202, a few times, while the login goes on.

use super::framed_mtu::large_cert_pki;
use super::*;

/// EAP-Type 254, Expanded Types (RFC 3748 §5.7), unknown to `EapType`.
const UNKNOWN_TYPE: u8 = 254;

const WRONG_TYPE: &str = "of a Type the outstanding Request does not allow";

/// An Access-Request with an EAP-Response of the Type octet `eap_type`.
fn wrong_type(radius_id: u8, eap_id: u8, state: &[u8], eap_type: u8) -> Packet {
    // Data that means something for a Nak: the methods the peer wants.
    let data = [EapType::Tls.as_u8(), EapType::Teap.as_u8()];
    let mut request = access_request(radius_id, &Supplicant::ack(eap_id), Some(state));
    let eap = request
        .attributes
        .iter_mut()
        .find(|a| a.attr_type == AttributeType::EapMessage as u8)
        .unwrap();
    eap.value = vec![2, eap_id, 0, 7, eap_type, data[0], data[1]];
    resign(request)
}

/// The State, the EAP-Request and the other attributes of a Challenge.
fn split(result: AuthResult) -> (Vec<u8>, EapPacket, Vec<Attribute>) {
    let AuthResult::Challenge {
        state,
        attributes,
        message: None,
    } = result
    else {
        panic!("expected Challenge, got {result:?}");
    };
    let (eap, others): (Vec<_>, Vec<_>) = attributes
        .into_iter()
        .partition(|a| a.attr_type == AttributeType::EapMessage as u8);
    let eap = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 0, eap));
    (state, eap.unwrap().unwrap(), others)
}

/// RFC 3579 §2.2: "the most recently sent EAP-Request packet (including the
/// same Identifier value)" and Error-Cause 202, and nothing else.
fn assert_sent_again(result: AuthResult, state: &[u8], request: &EapPacket, case: &str) {
    let (again_state, again, others) = split(result);
    assert_eq!(again_state, state, "{case}");
    assert_eq!(&again, request, "{case}");
    let others: Vec<_> = others.iter().map(|a| (a.attr_type, &a.value[..])).collect();
    assert_eq!(others, [(101, &[0u8, 0, 0, 202][..])], "{case}");
}

/// A login in which an attacker's Response of the wrong Type arrives before
/// the peer's own answers from round `first_attack` on, five in all.
fn attacked_login(
    handler: &EapAuthHandler,
    peer: &mut dyn Peer,
    first_attack: usize,
) -> AuthResult {
    let wrong_types = [
        EapType::Nak.as_u8(),
        EapType::Md5Challenge.as_u8(),
        UNKNOWN_TYPE,
        EapType::Notification.as_u8(),
        EapType::Identity.as_u8(),
    ];
    let mut attacks = wrong_types.into_iter();
    let mut request = identity_request();
    for round in 0..64 {
        let result = handler.authenticate_request(&request, secret());
        if !matches!(result, AuthResult::Challenge { .. }) {
            assert_eq!(attacks.count(), 0, "every attack was made");
            return result;
        }
        let (state, eap, others) = split(result);
        assert!(others.is_empty(), "no Error-Cause in a valid round");
        let answer = peer.answer(&eap);
        // The peer's first answer must be processed before a Nak is invalid.
        if round >= first_attack
            && let Some(eap_type) = attacks.next()
        {
            let before = session_snapshot(handler, &state);
            let attack = wrong_type(200, eap.identifier, &state, eap_type);
            let result = handler.authenticate_request(&attack, secret());
            let case = format!("round {round}, Type {eap_type}");
            assert_sent_again(result, &state, &eap, &case);
            assert_eq!(session_snapshot(handler, &state), before, "{case}");
        }
        request = access_request(request.identifier + 1, &answer, Some(&state));
    }
    panic!("the conversation did not end");
}

/// RFC 3748 §4.1: a Response of the wrong Type is not processed, and the
/// login goes on with the peer's own Response: in the handshake, between
/// fragments, in EAP-TEAP Phase 2 and after the commitment message.
#[test]
fn an_injected_response_does_not_end_the_login() {
    let pki = large_cert_pki();
    for version in BOTH_TLS_VERSIONS {
        for (max_fragment, first_attack) in [(1015, 1), (400, 1), (400, 3)] {
            let mut handler = eap_handler(&pki);
            handler.set_max_fragment_size(max_fragment);
            let config = Supplicant::client_config(
                &pki,
                Some(client_cert(&pki, "alice", Vec::new())),
                &[version],
            );
            let mut peer = Supplicant::from_config(config);
            peer.fragment_size = 100;
            let result = attacked_login(&handler, &mut peer, first_attack);
            let AuthResult::Accept { msk, .. } = result else {
                panic!("expected Accept");
            };
            let expected = if version.version == rustls::ProtocolVersion::TLSv1_3 {
                peer.msk()
            } else {
                peer.msk_tls12()
            };
            assert!(msk.expect("MSK") == expected, "the MSKs differ");
        }
    }
    for first_attack in [1, 4] {
        let mut handler = teap_handler(&pki);
        handler.set_max_fragment_size(400);
        let mut peer = TeapPeer::new(&pki, 100);
        let result = attacked_login(&handler, &mut peer, first_attack);
        let AuthResult::Accept { msk, .. } = result else {
            panic!("expected Accept");
        };
        assert!(msk.expect("MSK") == peer.msk(), "the MSKs differ");
    }
}

/// The last round: an injected Response after the commitment message neither
/// completes nor ends the login.
#[test]
fn an_injected_response_after_the_commitment_gets_no_success() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let mut peer = Supplicant::alice(&pki);
    let mut request = identity_request();
    let (state, commitment) = loop {
        let (state, eap, _) = split(handler.authenticate_request(&request, secret()));
        let answer = peer.respond(&eap);
        if !peer.app_data.is_empty() {
            break (state, eap);
        }
        request = access_request(request.identifier + 1, &answer, Some(&state));
    };
    let id = commitment.identifier;
    for eap_type in [
        EapType::Nak.as_u8(),
        EapType::Teap.as_u8(),
        EapType::Identity.as_u8(),
        UNKNOWN_TYPE,
    ] {
        let attack = wrong_type(200, id, &state, eap_type);
        let result = handler.authenticate_request(&attack, secret());
        assert_eq!(result, AuthResult::Discard);
    }
    assert_eq!(handler.active_session_count(), 1);
    let ack = access_request(201, &Supplicant::ack(id), Some(&state));
    let result = handler.authenticate_request(&ack, secret());
    assert!(matches!(result, AuthResult::Accept { .. }));
    assert_eq!(
        handler.authenticate_request(&ack, secret()),
        AuthResult::Discard
    );
}

/// A handler for both methods, which proposes EAP-TEAP first.
fn both_methods(pki: &TestPki) -> EapAuthHandler {
    let mut handler = eap_handler(pki);
    let certificate = TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone());
    handler.configure_teap("", certificate).unwrap();
    handler
}

/// RFC 3748 §2.1: one fragment of the ClientHello is a Response of the
/// method's Type, so a Nak behind it must not switch the method. In
/// EAP-TLS, which the peer chose with a Nak, and in EAP-TEAP.
#[test]
fn a_nak_behind_the_first_fragment_does_not_switch_the_method() {
    let pki = gen_pki();
    for method in [EapType::Teap, EapType::Tls] {
        let handler = if method == EapType::Teap {
            both_methods(&pki)
        } else {
            eap_handler(&pki)
        };
        let (state, start, _) = split(handler.authenticate_request(&identity_request(), secret()));
        assert_eq!(start.eap_type, Some(method));
        // L and M, version 1 for EAP-TEAP only.
        let flags = if method == EapType::Teap { 0xC1 } else { 0xC0 };
        let data = vec![flags, 0, 0, 0, 64, 0x16, 3, 1];
        let first = EapPacket::new(EapCode::Response, start.identifier, Some(method), data);
        let request = access_request(2, &first, Some(&state));
        let (_, ack, _) = split(handler.authenticate_request(&request, secret()));
        assert_eq!(ack.eap_type, Some(method));

        let nak = wrong_type(3, ack.identifier, &state, EapType::Nak.as_u8());
        let result = handler.authenticate_request(&nak, secret());
        assert_sent_again(result, &state, &ack, &format!("{method:?}"));
    }
}

/// RFC 3579 §2.2: "a value of 5 invalid EAP packets is recommended". The
/// sixth ends the conversation, and the valid Response comes too late.
#[test]
fn the_sixth_invalid_response_ends_the_conversation() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let mut peer = Supplicant::alice(&pki);
    let (state, start, _) = split(handler.authenticate_request(&identity_request(), secret()));
    let ((), log) = capture_logs(|| {
        for n in 1..=5 {
            let request = wrong_type(100 + n, start.identifier, &state, UNKNOWN_TYPE);
            let result = handler.authenticate_request(&request, secret());
            assert_sent_again(result, &state, &start, &format!("number {n}"));
        }
        let sixth = wrong_type(106, start.identifier, &state, UNKNOWN_TYPE);
        let result = handler.authenticate_request(&sixth, secret());
        assert_eq!(result, AuthResult::Reject);
    });
    assert_eq!(lines_with(&log, "; ignored").len(), 5);
    assert_eq!(lines_with(&log, "too many EAP-Responses").len(), 1);
    assert_eq!(handler.active_session_count(), 0);
    assert!(handler.tls_sessions.read().unwrap().is_empty());
    let hello = access_request(107, &peer.respond(&start), Some(&state));
    let result = handler.authenticate_request(&hello, secret());
    assert_eq!(result, AuthResult::Reject);
}

/// Whoever does not know the State, is another NAS or misses the Identifier
/// cannot use up the invalid Responses of a conversation, keep it alive or
/// learn its last Request.
#[test]
fn strangers_cannot_count_against_a_conversation() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let mut peer = Supplicant::alice(&pki);
    let nas: IpAddr = "192.0.2.10".parse().unwrap();
    let stranger: IpAddr = "192.0.2.11".parse().unwrap();
    let (state, hello) = start_tls(&handler, &mut peer, nas);
    let before = session_snapshot(&handler, &state);
    let id = hello.identifier;
    let mut unknown_state = state.clone();
    unknown_state[0] ^= 1;
    for n in 0..20 {
        for (request, client, expected) in [
            (
                wrong_type(n, id, &unknown_state, 3),
                nas,
                AuthResult::Reject,
            ),
            (wrong_type(n, id, &state[..15], 3), nas, AuthResult::Reject),
            (wrong_type(n, id, &state, 3), stranger, AuthResult::Reject),
            (wrong_type(n, id ^ 1, &state, 4), nas, AuthResult::Discard),
        ] {
            let result = handler.authenticate_request_from(&request, secret(), client);
            assert_eq!(result, expected);
        }
    }
    assert_eq!(session_snapshot(&handler, &state), before);
    // All five are still there.
    for n in 0..5 {
        let request = wrong_type(100 + n, id, &state, 4);
        let result = handler.authenticate_request_from(&request, secret(), nas);
        assert!(matches!(result, AuthResult::Challenge { .. }));
    }
    let request = access_request(2, &hello, Some(&state));
    let msk = finish_tls(&handler, &mut peer, request, &state, nas);
    assert!(msk == peer.msk(), "the MSKs differ");
}

/// Injected Responses race the peer's own on many conversations at once:
/// nothing blocks for ever, and each login succeeds, because its few rounds
/// allow fewer than six invalid Responses.
#[test]
fn injected_responses_race_the_peer() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let (handler, pki) = (&handler, &pki);
            scope.spawn(move || {
                let mut peer = Supplicant::alice(pki);
                let mut request = identity_request();
                loop {
                    let result = handler.authenticate_request(&request, secret());
                    if matches!(result, AuthResult::Accept { .. }) {
                        return;
                    }
                    let (state, eap, _) = split(result);
                    let answer = access_request(2, &peer.respond(&eap), Some(&state));
                    scope.spawn(move || {
                        let attack = wrong_type(200, eap.identifier, &state, UNKNOWN_TYPE);
                        let result = handler.authenticate_request(&attack, secret());
                        assert!(!matches!(result, AuthResult::Accept { .. }));
                    });
                    request = answer;
                }
            });
        }
    });
    assert_eq!(handler.active_session_count(), 0);
}

// Generated by tests/vectors/eap_invalid_response_vector.py, an independent
// implementation.
const KAT_REQUEST: &str = "01230048c0c1c2c3c4c5c6c7c8c9cacbcccdcecf01036120056e61731812000102030405060708090a0b0c0d0e0f4f0802090006040050122f397092d5525a50c652fbd1d2ad1dc5";
const KAT_CHALLENGE: &str = "0b2300467ad40b5b2e96b83ed093f424d74254ac50129ade21502b4ea3ba79d4b17fb7ce238c1812000102030405060708090a0b0c0d0e0f4f08010900060d206506000000ca";

/// Octet for octet against packets computed outside this codebase, through
/// the server's request path.
#[tokio::test]
async fn the_challenge_matches_the_known_answer_vector() {
    use crate::radsec::RADSEC_SECRET;
    let handler = Arc::new(eap_handler(&gen_pki()));
    let source: std::net::SocketAddr = "192.0.2.10:1812".parse().unwrap();
    let request = hex::decode(KAT_REQUEST).unwrap();
    // The conversation of the vector: State 00 to 0f, EAP-TLS Start with
    // Identifier 9 outstanding.
    let session_id = hex::encode((0..16).collect::<Vec<u8>>());
    {
        let packet = Packet::decode(&request).unwrap();
        let mut manager = handler.session_manager.write().unwrap();
        let session = manager.create_session(session_id.clone());
        session.peer_binding = conversation_binding(&packet, Some(source.ip()));
        session.seed_identifier_after(8);
    }
    let start = handler.handle_identity("a", &session_id);
    assert!(matches!(start, AuthResult::Challenge { .. }));

    let cfg = server_config(handler);
    let reply =
        RadiusServer::process_request(&request, source, RADSEC_SECRET, PortRole::Auth, &cfg).await;
    assert_eq!(hex::encode(reply.unwrap().expect("a reply")), KAT_CHALLENGE);
}

/// The interop step (`retransmit-tests.sh`, scenario 15) with the same
/// octets, on a server with both methods like the interop home server.
#[tokio::test]
async fn the_interop_step_works() {
    let handler = Arc::new(both_methods(&gen_pki()));
    let cfg = server_config(Arc::clone(&handler));
    let nas: std::net::SocketAddr = "10.0.0.1:1812".parse().unwrap();
    let exchange = async |id: u8, eap: &str, state: Option<&[u8]>| {
        let eap = EapPacket::from_bytes(&hex::decode(eap).unwrap()).unwrap();
        let bytes = access_request(id, &eap, state).encode().unwrap();
        let reply = send(&cfg, nas, &bytes).await.unwrap().expect("a reply");
        let again = send(&cfg, nas, &bytes).await.unwrap().expect("a reply");
        assert_eq!(reply, again, "a retransmission gets the same reply");
        let reply = Packet::decode(&reply).unwrap();
        let find = |t: AttributeType| reply.find_attribute(t as u8).map(|a| a.value.clone());
        (
            reply.code,
            find(AttributeType::State),
            hex::encode(find(AttributeType::EapMessage).unwrap()),
            find(AttributeType::ErrorCause).map(hex::encode),
        )
    };
    let (_, state, start, _) = exchange(1, "020700060161", None).await;
    assert_eq!(start, "010800063721");
    let state = state.as_deref();
    // The first fragment of an EAP-TEAP message of 64 octets.
    let (code, _, ack, cause) = exchange(2, "0208000d37c10000004016030100", state).await;
    assert_eq!(
        (code, &ack[..], cause),
        (Code::AccessChallenge, "010900063701", None)
    );
    for n in 0..5 {
        let (code, again, eap, cause) = exchange(10 + n, "02090006030d", state).await;
        assert_eq!((code, &eap), (Code::AccessChallenge, &ack));
        assert_eq!(again.as_deref(), state);
        assert_eq!(cause.as_deref(), Some("000000ca"));
    }
    let (code, _, failure, cause) = exchange(20, "02090006030d", state).await;
    assert_eq!(
        (code, &failure[..], cause),
        (Code::AccessReject, "04090004", None)
    );
}

/// The log line of an injected Response quotes the peer's User-Name.
#[test]
fn the_log_escapes_the_username() {
    for (eap_type, count) in [(EapType::Md5Challenge, 1), (EapType::Peap, 6)] {
        let (result, log) = forged_conversation(&vec![(eap_type, 0); count]);
        assert_eq!(result == AuthResult::Reject, count == 6);
        let line = if count == 6 {
            "too many EAP"
        } else {
            WRONG_TYPE
        };
        assert_field_escaped_on(&log, line, USERNAME_FIELD);
    }
}

/// RFC 3748 §4.1: an Identity that answers the outstanding Request has the
/// wrong Type. It opens no conversation and counts like the others.
#[test]
fn an_identity_that_fits_the_conversation_does_not_replace_it() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let (state, start, _) = split(handler.authenticate_request(&identity_request(), secret()));
    let identity = EapPacket::identity_response(start.identifier, "alice");
    for n in 1..=5 {
        let request = access_request(100 + n, &identity, Some(&state));
        let result = handler.authenticate_request(&request, secret());
        assert_sent_again(result, &state, &start, &format!("number {n}"));
        assert_eq!(handler.active_session_count(), 1);
    }
    let sixth = access_request(106, &identity, Some(&state));
    let result = handler.authenticate_request(&sixth, secret());
    assert_eq!(result, AuthResult::Reject);
    assert_eq!(handler.active_session_count(), 0);

    // The conversation is gone: the same packet is a new login now.
    let again = access_request(107, &identity, Some(&state));
    let (new_state, ..) = split(handler.authenticate_request(&again, secret()));
    assert_ne!(new_state, state);
}

/// An Identity that does not fit in one respect is the answer to a Request
/// of the NAS: a new conversation, and the live one is not touched.
#[test]
fn an_identity_that_does_not_fit_starts_a_new_conversation() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let mut peer = Supplicant::alice(&pki);
    let nas: IpAddr = "192.0.2.10".parse().unwrap();
    let other_nas: IpAddr = "192.0.2.11".parse().unwrap();
    let (state, hello) = start_tls(&handler, &mut peer, nas);
    let before = session_snapshot(&handler, &state);
    let id = hello.identifier;
    let mut unknown_state = state.clone();
    unknown_state[0] ^= 1;
    // More often than a wrong Type is allowed.
    for n in 0..6 {
        for (what, eap_id, state, client) in [
            ("no State", id, None, nas),
            ("unknown State", id, Some(&unknown_state), nas),
            ("other NAS", id, Some(&state), other_nas),
            ("other Identifier", id ^ 1, Some(&state), nas),
        ] {
            let sessions = handler.active_session_count();
            let identity = EapPacket::identity_response(eap_id, "alice");
            let request = access_request(100 + n, &identity, state.map(Vec::as_slice));
            let result = handler.authenticate_request_from(&request, secret(), client);
            let (new_state, start, others) = split(result);
            assert!(others.is_empty(), "{what}");
            assert_ne!(Some(&new_state), state, "{what}");
            assert_eq!(start.identifier, eap_id.wrapping_add(1), "{what}");
            assert_eq!(handler.active_session_count(), sessions + 1, "{what}");
        }
    }
    assert_eq!(session_snapshot(&handler, &state), before);
    let request = access_request(2, &hello, Some(&state));
    let msk = finish_tls(&handler, &mut peer, request, &state, nas);
    assert!(msk == peer.msk(), "the MSKs differ");
}

/// RFC 9190 §2.5: after the server's TLS alert an Identity gets the
/// EAP-Failure like every other Response.
#[test]
fn an_identity_after_the_alert_is_rejected() {
    let pki = gen_pki();
    let handler = client_auth_handler(&pki);
    let user = user_identity("identityafteralert");
    let mut peer = mismatched_peer(&pki, &user);
    let point = drive_to_alert(&handler, &mut peer, &user);
    let identity = EapPacket::identity_response(point.eap_identifier, &user);
    let (result, log) = capture_logs(|| answer_alert(&handler, &point, &user, &identity));
    assert_eq!(result, AuthResult::Reject);
    assert_eq!(handler.active_session_count(), 0);
    let lines = lines_with(&log, "in a conversation that has failed; rejecting");
    assert_eq!(lines.len(), 1);
}
