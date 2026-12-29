//! A peer that closes the EAP-TEAP tunnel with a TLS `close_notify` is not
//! accepted, also when its final, valid Result=Success comes first in the same
//! message. EAP-TLS has the same rule, see `acknowledgements`.

use super::framed_mtu::converse;
use super::*;

/// The peer's messages: ClientHello, Finished, password, and the final
/// Result=Success with its Crypto-Binding.
const PASSWORD: usize = 3;
const FINAL_RESULT: usize = 4;

/// How the peer sends its `close_notify`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Close {
    /// Not at all.
    Never,
    /// Behind the TLVs of the message.
    Behind,
    /// Behind the TLVs, and the message is split into fragments.
    Fragmented,
    /// In the place of the message.
    Instead,
}

/// A login whose peer closes the tunnel in its message number `at`. Returns
/// the result, the number of messages the peer has sent, the peer and the log.
fn login(
    version: &'static rustls::SupportedProtocolVersion,
    at: usize,
    close: Close,
) -> (AuthResult, usize, TeapPeer, String) {
    let pki = gen_pki();
    let handler = teap_handler(&pki);
    let mut peer = TeapPeer::from_config(Supplicant::client_config(&pki, None, &[version]), 4096);
    let mut messages = 0;
    let respond = |request: &EapPacket| {
        if !peer.out_queue.is_empty() {
            return peer.respond(request);
        }
        messages += 1;
        if messages != at || close == Close::Never {
            return peer.respond(request);
        }
        let mut flight = Vec::new();
        if close != Close::Instead {
            let response = peer.respond(request);
            flight = TeapPacket::from_eap_data(&response.data)
                .unwrap()
                .tls
                .tls_data;
            assert!(!flight.is_empty(), "the peer has TLVs to send");
        }
        peer.conn.send_close_notify();
        let alert = peer.pending_tls();
        assert!(!alert.is_empty());
        flight.extend(alert);
        if close == Close::Fragmented {
            peer.fragment_size = 40;
        }
        let response = peer.send_message(request.identifier, flight);
        assert_eq!(peer.out_queue.is_empty(), close != Close::Fragmented);
        response
    };
    let ((result, _), log) = capture_logs(|| converse(&handler, respond, |_| vec![]));
    assert_eq!(handler.active_session_count(), 0);
    assert!(handler.teap_sessions.read().unwrap().is_empty());
    (result, messages, peer, log)
}

/// The control: without the alert the same login is accepted at the message
/// that the other tests add it to.
#[test]
fn the_login_succeeds_when_the_tunnel_stays_open() {
    for version in BOTH_TLS_VERSIONS {
        let (result, messages, peer, _) = login(version, FINAL_RESULT, Close::Never);
        let AuthResult::Accept { msk, .. } = result else {
            panic!("{:?}: expected Accept", version.version);
        };
        assert!(msk.expect("MSK") == peer.msk(), "the MSKs differ");
        assert_eq!(messages, FINAL_RESULT);
        assert!(peer.peer_result_sent);
    }
}

/// Access-Reject at the message with the alert, no keys, and one line in the
/// log that names the user and the reason.
#[test]
fn a_peer_that_closes_the_tunnel_is_rejected() {
    const ERROR: &str = "continue_eap_teap: TEAP processing error";
    for version in BOTH_TLS_VERSIONS {
        for at in [PASSWORD, FINAL_RESULT] {
            for close in [Close::Behind, Close::Fragmented, Close::Instead] {
                let case = format!("{:?}, message {at}, {close:?}", version.version);
                let (result, messages, peer, log) = login(version, at, close);
                assert_eq!(result, AuthResult::Reject, "{case}");
                assert_eq!(messages, at, "{case}: the server went on");
                let result_sent = at == FINAL_RESULT && close != Close::Instead;
                assert_eq!(peer.peer_result_sent, result_sent, "{case}");
                let lines = lines_with(&log, ERROR);
                assert_eq!(lines.len(), 1, "{case}");
                for part in ["close_notify", TEAP_USER] {
                    assert!(lines[0].contains(part), "{case}: no {part:?}");
                }
            }
        }
    }
}

/// The state machine itself is over after the alert: it has no keys and takes
/// nothing more, neither the final TLVs again nor an empty message.
#[test]
fn nothing_continues_a_closed_tunnel() {
    use std::io::Write as _;
    let pki = gen_pki();
    let (handler, mut peer, state, request) = teap_into_phase2(&pki, 4096);
    let opening = TeapTlv::parse_tlvs(&teap_read_tlvs(&mut peer, &request)).unwrap();
    let password = peer.answer_tlvs(&opening);
    let (request, state) =
        teap_send_tlvs(&handler, &mut peer, &state, &request, &password).unwrap();
    let results = TeapTlv::parse_tlvs(&teap_read_tlvs(&mut peer, &request)).unwrap();
    let answer = TeapTlv::encode_tlvs(&peer.answer_tlvs(&results));

    let id = EapAuthHandler::session_id_for_state(Some(&state)).unwrap();
    let mut server = handler.teap_sessions.write().unwrap().remove(&id).unwrap();
    let message = |data: Vec<u8>| {
        let flags = TlsFlags::new(false, false, false);
        TeapPacket::new(EapTlsPacket::new(flags, None, data))
    };
    peer.conn.writer().write_all(&answer).unwrap();
    peer.conn.send_close_notify();
    let last = message(peer.pending_tls());
    for packet in [&last, &last, &message(Vec::new())] {
        assert!(server.process_client_message(packet).is_err());
        assert!(server.is_aborted());
        assert!(!server.is_authenticated());
        assert!(server.get_msk().is_none());
        assert!(server.take_accepted_session().is_none());
    }
}
