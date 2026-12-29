//! What the peer may answer once it has nothing more to send: only the empty
//! EAP-TLS Response of RFC 5216 §2.1.5 and RFC 9190 §2.1.1. A TLS alert or
//! other data fails a handshake or is discarded after TLS 1.3 commitment.

use super::framed_mtu::{converse, large_cert_pki};
use super::*;

/// Where in the conversation the peer sends its answer.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    /// To the commitment message (TLS 1.3).
    Commitment,
    /// To the NewSessionTicket, before the commitment message (TLS 1.3).
    Ticket,
    /// To the server's Finished (TLS 1.2).
    ServerFinished,
}

impl Stage {
    fn version(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            Self::Commitment | Self::Ticket => &rustls::version::TLS13,
            Self::ServerFinished => &rustls::version::TLS12,
        }
    }

    /// Whether `peer` has just read the message that this stage answers.
    fn reached(self, peer: &Supplicant) -> bool {
        assert_eq!(peer.received_alert, None);
        !peer.conn.is_handshaking() && !peer.app_data.is_empty() == (self == Self::Commitment)
    }
}

/// What the peer puts in the place of its acknowledgement.
type Answer = fn(&mut Supplicant, u8) -> EapPacket;

fn raw(id: u8, flags: TlsFlags, length: Option<u32>, data: &[u8]) -> EapPacket {
    EapTlsPacket::new(flags, length, data.to_vec()).to_eap_response(id)
}

/// A fatal alert under the connection's keys: rustls sends one when it is
/// given a record that does not decrypt, as a peer does that cannot process
/// the server's message.
fn fatal_alert(peer: &mut Supplicant, id: u8) -> EapPacket {
    let mut record = vec![0x17, 3, 3, 0, 32];
    record.extend([0xAA; 32]);
    peer.conn.read_tls(&mut record.as_slice()).unwrap();
    assert!(peer.conn.process_new_packets().is_err());
    Supplicant::tls_response(id, non_empty(peer.pending_tls()))
}

fn close_notify(peer: &mut Supplicant, id: u8) -> EapPacket {
    peer.conn.send_close_notify();
    Supplicant::tls_response(id, non_empty(peer.pending_tls()))
}

fn application_data(peer: &mut Supplicant, id: u8) -> EapPacket {
    use std::io::Write as _;
    peer.conn.writer().write_all(&[0]).unwrap();
    Supplicant::tls_response(id, non_empty(peer.pending_tls()))
}

fn non_empty(tls: Vec<u8>) -> Vec<u8> {
    assert!(!tls.is_empty(), "the peer has something to send");
    tls
}

/// Every answer but the acknowledgement, with a part of the reason in the log.
const NOT_ACKNOWLEDGEMENTS: [(&str, Answer, &str); 9] = [
    ("fatal alert", fatal_alert, "BadRecordMac"),
    ("close_notify", close_notify, "close_notify"),
    (
        "application data",
        application_data,
        "after the end of the handshake",
    ),
    (
        "garbage",
        |_, id| raw(id, TlsFlags::new(false, false, false), None, &[0xFF; 9]),
        "TLS",
    ),
    (
        "M with data",
        |_, id| raw(id, TlsFlags::new(true, true, false), Some(64), &[0x15; 8]),
        "",
    ),
    (
        "M without data",
        |_, id| raw(id, TlsFlags::new(false, true, false), None, &[]),
        "",
    ),
    (
        "S",
        |_, id| raw(id, TlsFlags::new(false, false, true), None, &[]),
        "",
    ),
    (
        "announced data that is missing",
        |_, id| raw(id, TlsFlags::new(true, false, false), Some(5), &[]),
        "",
    ),
    (
        "no flags octet",
        |_, id| EapPacket::new(EapCode::Response, id, Some(EapType::Tls), Vec::new()),
        "",
    ),
];

/// A handler and a peer for `stage`. Only a session that can be resumed gets a
/// NewSessionTicket, and for that the peer needs a certificate.
fn setup(pki: &TestPki, stage: Stage) -> (EapAuthHandler, Supplicant) {
    let versions = [stage.version()];
    if stage != Stage::Ticket {
        let config =
            Supplicant::client_config(pki, Some(client_cert(pki, "alice", Vec::new())), &versions);
        return (eap_handler(pki), Supplicant::from_config(config));
    }
    let template = EapTlsConfigTemplate::new(
        &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
        Some(radius_proto::eap::eap_tls::build_client_cert_verifier(&pki.ca_path).unwrap()),
    )
    .unwrap()
    .with_session_resumption(true);
    let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
    handler.configure_tls_with_template("", Arc::new(template), true);
    let auth = client_cert(pki, "alice", Vec::new());
    let config = Supplicant::client_config(pki, Some(auth), &versions);
    (handler, Supplicant::from_config(config))
}

/// A login whose peer sends `answer` at `stage`; the answer is used once.
fn login(stage: Stage, answer: Answer) -> (AuthResult, Supplicant, String) {
    let pki = gen_pki();
    let (handler, mut peer) = setup(&pki, stage);
    let mut answered = false;
    let respond = |request: &EapPacket| {
        if answered {
            return Supplicant::ack(request.identifier);
        }
        let response = peer.respond(request);
        if response.data != [0x00] || !stage.reached(&peer) {
            return response;
        }
        answered = true;
        answer(&mut peer, request.identifier)
    };
    let ((result, _), log) = capture_logs(|| converse(&handler, respond, |_| vec![]));
    assert!(answered, "{stage:?} was not reached");
    if result == AuthResult::Discard {
        assert_eq!(handler.active_session_count(), 1);
        handler.reap_idle_at(EapAuthHandler::now_secs() + 3600);
    }
    assert_eq!(handler.active_session_count(), 0);
    assert!(handler.tls_sessions.read().unwrap().is_empty());
    (result, peer, log)
}

/// RFC 9190 §2.1.1, RFC 5216 §2.1.1: the empty Response completes the login,
/// also with L and the length 0 (RFC 9190 §2.1.9).
#[test]
fn an_empty_response_completes_the_login() {
    let acks: [Answer; 2] = [
        |_, id| Supplicant::ack(id),
        |_, id| raw(id, TlsFlags::new(true, false, false), Some(0), &[]),
    ];
    for stage in [Stage::Commitment, Stage::Ticket, Stage::ServerFinished] {
        for ack in acks {
            let (result, peer, _) = login(stage, ack);
            let AuthResult::Accept { msk, .. } = result else {
                panic!("{stage:?}: expected Accept");
            };
            let expected = match stage {
                Stage::ServerFinished => peer.msk_tls12(),
                Stage::Commitment | Stage::Ticket => peer.msk(),
            };
            assert!(msk.expect("MSK") == expected, "{stage:?}: the MSKs differ");
        }
    }
}

/// Before commitment these inputs fail the handshake. After commitment
/// they leave the outstanding acknowledgment intact and release no keys.
#[test]
fn anything_but_the_acknowledgement_releases_no_keys() {
    for stage in [Stage::Commitment, Stage::Ticket, Stage::ServerFinished] {
        for (what, answer, reason) in NOT_ACKNOWLEDGEMENTS {
            let (result, _, log) = login(stage, answer);
            if stage == Stage::Commitment {
                assert_eq!(result, AuthResult::Discard, "{what}");
            } else {
                assert_eq!(result, AuthResult::Reject, "{stage:?}, {what}");
                assert!(log.contains(reason), "{stage:?}, {what}");
                assert!(lines_with(&log, "sending RFC 9190 commitment message").is_empty());
            }
            assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        }
    }
}

/// rustls accepts a KeyUpdate and answers it, but EAP-TLS has no place for
/// one (RFC 9190 §2.5: "not useful and not expected in EAP-TLS").
#[test]
fn a_key_update_is_no_acknowledgement() {
    let key_update: Answer = |peer, id| {
        peer.conn.refresh_traffic_keys().unwrap();
        Supplicant::tls_response(id, non_empty(peer.pending_tls()))
    };
    for stage in [Stage::Commitment, Stage::Ticket] {
        let (result, _, log) = login(stage, key_update);
        if stage == Stage::Commitment {
            assert_eq!(result, AuthResult::Discard);
        } else {
            assert_eq!(result, AuthResult::Reject);
            assert!(log.contains("after the end of the handshake"));
        }
    }
}

/// A `close_notify` in the same message as the client's Finished: the
/// handshake completes and rustls reports no error.
#[test]
fn close_notify_behind_the_finished_ends_the_login() {
    for version in BOTH_TLS_VERSIONS {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let config = Supplicant::client_config(
            &pki,
            Some(client_cert(&pki, "alice", Vec::new())),
            &[version],
        );
        let mut peer = Supplicant::from_config(config);
        let mut responses = 0;
        let respond = |request: &EapPacket| {
            let response = peer.respond(request);
            responses += 1;
            // The first is the ClientHello, the second has the Finished.
            if responses != 2 {
                return response;
            }
            let packet = EapTlsPacket::from_eap_data(&response.data).unwrap();
            let mut flight = non_empty(packet.tls_data);
            peer.conn.send_close_notify();
            flight.extend(non_empty(peer.pending_tls()));
            Supplicant::tls_response(request.identifier, flight)
        };
        let ((result, _), log) = capture_logs(|| converse(&handler, respond, |_| vec![]));
        assert_eq!(result, AuthResult::Reject, "{:?}", version.version);
        assert_eq!(responses, 2, "{:?}", version.version);
        assert!(log.contains("close_notify"), "{:?}", version.version);
        assert_eq!(handler.active_session_count(), 0);
    }
}

/// RFC 5216 §2.1.5: while the server's message is on its way in fragments,
/// the peer acknowledges and sends nothing else. The rest of the message is
/// not sent to a peer that does.
#[test]
fn data_while_server_fragments_are_pending_ends_the_login() {
    let alert: Answer = |_, id| Supplicant::tls_response(id, vec![0x15, 3, 3, 0, 2, 2, 48]);
    let mut answers = vec![("plaintext alert", alert, "tls_content_type=Some(21)")];
    // The first three need the keys of a complete handshake.
    answers.extend(
        NOT_ACKNOWLEDGEMENTS
            .into_iter()
            .skip(3)
            .map(|(what, a, _)| (what, a, "")),
    );
    let pki = large_cert_pki();
    for (what, answer, reason) in answers {
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);
        let mut answered = false;
        let respond = |request: &EapPacket| {
            assert!(!answered, "{what}: the server went on");
            let response = peer.respond(request);
            let sent = EapTlsPacket::from_eap_data(&request.data).unwrap();
            if !sent.flags.more_fragments() {
                return response;
            }
            answered = true;
            answer(&mut peer, request.identifier)
        };
        let ((result, _), log) = capture_logs(|| converse(&handler, respond, |_| vec![]));
        assert_eq!(result, AuthResult::Reject, "{what}");
        assert!(answered, "{what}");
        let lines = lines_with(&log, "server fragment");
        assert_eq!(lines.len(), 1, "{what}");
        assert!(lines[0].contains("rejecting"), "{what}");
        assert!(lines[0].contains(reason), "{what}");
        assert_eq!(handler.active_session_count(), 0, "{what}");
    }
}

/// The exception: the server's own fatal alert goes out whole whatever the
/// peer answers to its first fragment, and the login still fails.
#[test]
fn a_fragmented_alert_is_sent_to_the_end() {
    let pki = gen_pki();
    let user = user_identity("alertdata");
    let answers: [Answer; 3] = [
        |_, id| Supplicant::tls_response(id, vec![0x15, 3, 3, 0, 2, 2, 48]),
        |_, id| raw(id, TlsFlags::new(false, true, false), None, &[]),
        |_, id| EapPacket::new(EapCode::Response, id, Some(EapType::Tls), Vec::new()),
    ];
    for answer in answers {
        let mut handler = client_auth_handler(&pki);
        // The alert record has 24 octets.
        handler.set_max_fragment_size(16);
        let mut peer = mismatched_peer(&pki, &user);
        let mut request = access_request_from_nas(
            1,
            &EapPacket::identity_response(1, &user),
            None,
            &user,
            "test-nas",
            None,
        );
        let mut alert_fragments = 0;
        let result = loop {
            assert!(request.identifier < u8::MAX, "the conversation did not end");
            let AuthResult::Challenge {
                state, attributes, ..
            } = handler.authenticate_request(&request, secret())
            else {
                break handler.active_session_count();
            };
            let challenge = packet_with(Code::AccessChallenge, 1, attributes);
            let eap = eap_from_radius_packet(&challenge).unwrap().unwrap();
            let failed = handler
                .tls_sessions
                .read()
                .unwrap()
                .values()
                .any(|server| server.is_aborted());
            let mut response = peer.respond(&eap);
            if failed {
                alert_fragments += 1;
                response = answer(&mut peer, eap.identifier);
            }
            let id = request.identifier + 1;
            request = access_request_from_nas(id, &response, Some(&state), &user, "test-nas", None);
        };
        assert_eq!(result, 0, "the login has ended");
        assert_eq!(alert_fragments, 2);
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
    }
}

/// What a peer adds behind its Finished, in the same message.
type Extra = fn(&mut rustls::ClientConnection);

/// The peer's second message is the one with the Finished; `extra` queues more
/// records behind it and `raw` follows those.
fn login_with_extra(
    handler: &EapAuthHandler,
    config: &Arc<ClientConfig>,
    extra: Extra,
    raw: &[u8],
) -> (AuthResult, usize, String) {
    let mut peer = Supplicant::from_config(Arc::clone(config));
    let mut responses = 0;
    let respond = |request: &EapPacket| {
        let response = peer.respond(request);
        responses += 1;
        if responses != 2 {
            return response;
        }
        let mut flight = EapTlsPacket::from_eap_data(&response.data)
            .unwrap()
            .tls_data;
        extra(&mut peer.conn);
        flight.extend(peer.pending_tls());
        flight.extend(raw);
        Supplicant::tls_response(request.identifier, flight)
    };
    let ((result, _), log) = capture_logs(|| converse(handler, respond, |_| vec![]));
    assert_eq!(handler.active_session_count(), 0);
    (result, responses, log)
}

fn queue_application_data(conn: &mut rustls::ClientConnection) {
    use std::io::Write as _;
    conn.writer().write_all(&[0]).unwrap();
}

/// RFC 9190 §2.1.1, §2.5: application data and a KeyUpdate have no place in
/// EAP-TLS, in the message with the Finished no more than in the next one. The
/// same goes for a record that is not whole, such as a truncated alert.
#[test]
fn data_behind_the_finished_ends_the_login() {
    let nothing: Extra = |_| ();
    let key_update: Extra = |conn| conn.refresh_traffic_keys().unwrap();
    let header: &[u8] = &[0x15, 3];
    let record: &[u8] = &[0x15, 3, 3, 0, 19, 0xAA];
    let partial = [
        ("part of a header", nothing, header),
        ("part of a record", nothing, record),
    ];
    let application_data = ("application data", queue_application_data as Extra, &[][..]);
    let pki = gen_pki();
    for (version, abbreviated) in [
        (&rustls::version::TLS13, false),
        (&rustls::version::TLS12, false),
        (&rustls::version::TLS12, true),
    ] {
        let mut cases = partial.to_vec();
        // In a full TLS 1.2 handshake rustls holds the peer's data back until
        // it has the server's Finished.
        if abbreviated || version.version == rustls::ProtocolVersion::TLSv1_3 {
            cases.push(application_data);
        }
        if version.version == rustls::ProtocolVersion::TLSv1_3 {
            cases.push(("KeyUpdate", key_update, &[]));
        }
        cases.insert(0, ("the control", nothing, &[]));
        for (what, extra, raw) in cases {
            let case = format!("{:?}, {abbreviated}, {what}", version.version);
            let auth = client_cert(&pki, "alice", Vec::new());
            let config = Supplicant::client_config(&pki, Some(auth), &[version]);
            let handler = eap_tls_handler(&client_auth_template(&pki));
            if abbreviated {
                // Here the peer's Finished is the last message, and the Accept
                // follows at once.
                assert_eap_tls_accept(&handler, &config, "alice", FULL, &case);
            }
            let (result, responses, log) = login_with_extra(&handler, &config, extra, raw);
            if what == "the control" {
                assert!(matches!(result, AuthResult::Accept { .. }), "{case}");
                assert_eq!(responses == 2, abbreviated, "{case}");
                continue;
            }
            assert_eq!(result, AuthResult::Reject, "{case}");
            assert_eq!(responses, 2, "{case}: the server went on");
            let lines = lines_with(&log, "TLS data behind the Finished of the peer");
            assert_eq!(lines.len(), 1, "{case}");
            assert!(lines[0].contains("alice"), "{case}");
        }
    }
}

/// EAP-TEAP is not EAP-TLS here: its peer has a use for the tunnel, so a
/// record behind the Finished does not end the login.
#[test]
fn eap_teap_allows_records_behind_the_finished() {
    let pki = gen_pki();
    let handler = teap_handler(&pki);
    let mut peer = TeapPeer::new(&pki, 4096);
    let mut responses = 0;
    let respond = |request: &EapPacket| {
        let response = peer.respond(request);
        responses += 1;
        if responses != 2 {
            return response;
        }
        let packet = TeapPacket::from_eap_data(&response.data).unwrap();
        let mut flight = packet.tls.tls_data;
        peer.conn.refresh_traffic_keys().unwrap();
        flight.extend(non_empty(peer.pending_tls()));
        peer.send_message(request.identifier, flight)
    };
    let (result, _) = converse(&handler, respond, |_| vec![]);
    let AuthResult::Accept { msk, .. } = result else {
        panic!("expected Accept, got {result:?}");
    };
    assert!(msk.expect("MSK") == peer.msk(), "the MSKs differ");
}

/// The result, the number of Responses and the log of a login whose peer
/// sends a plaintext alert in the place of its flight with the Finished.
fn login_with_alert(
    method: EapType,
    version: &'static rustls::SupportedProtocolVersion,
    level: u8,
    description: u8,
) -> (AuthResult, usize, String) {
    let pki = gen_pki();
    let config = Supplicant::client_config(
        &pki,
        Some(client_cert(&pki, "alice", Vec::new())),
        &[version],
    );
    let alert = vec![0x15, 3, 3, 0, 2, level, description];
    let mut responses = 0;
    let ((result, _), log) = if method == EapType::Teap {
        let handler = teap_handler(&pki);
        let mut peer = TeapPeer::from_config(config, 4096);
        let respond = |request: &EapPacket| {
            responses += 1;
            match responses {
                2 => peer.send_message(request.identifier, alert.clone()),
                _ => peer.respond(request),
            }
        };
        capture_logs(|| converse(&handler, respond, |_| vec![]))
    } else {
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::from_config(config);
        let respond = |request: &EapPacket| {
            responses += 1;
            match responses {
                2 => Supplicant::tls_response(request.identifier, alert.clone()),
                _ => peer.respond(request),
            }
        };
        capture_logs(|| converse(&handler, respond, |_| vec![]))
    };
    (result, responses, log)
}

/// RFC 9190 §2.5: after an error alert of the peer the server sends an
/// EAP-Failure and no other EAP-Request, also when the alert has the wrong
/// level (RFC 8446 §6) and rustls has an alert of its own for that.
#[test]
fn no_request_follows_an_error_alert() {
    const UNKNOWN_CA: u8 = 48;
    for method in [EapType::Tls, EapType::Teap] {
        for level in [1, 2, 3] {
            let case = format!("{method:?}, level {level}");
            let version = &rustls::version::TLS13;
            let (result, responses, log) = login_with_alert(method, version, level, UNKNOWN_CA);
            assert_eq!(result, AuthResult::Reject, "{case}");
            assert_eq!(responses, 2, "{case}: the server sent another Request");
            assert!(log.contains("UnknownCA"), "{case}");
        }
    }
}

/// rustls does not report these alerts (`rustls_hides_only_these_alerts` in
/// radius-proto). Alone in a message they end the login all the same.
#[test]
fn a_hidden_alert_alone_ends_the_login() {
    for (version, description) in [
        (&rustls::version::TLS13, 90),
        (&rustls::version::TLS12, 90),
        (&rustls::version::TLS12, 48),
        (&rustls::version::TLS12, 0),
    ] {
        let case = format!("{:?}, {description}", version.version);
        let (result, responses, log) = login_with_alert(EapType::Tls, version, 1, description);
        assert_eq!(result, AuthResult::Reject, "{case}");
        assert_eq!(responses, 2, "{case}");
        let lines = lines_with(&log, "no outbound TLS, handshake incomplete");
        assert_eq!(lines.len(), 1, "{case}");
    }
}
