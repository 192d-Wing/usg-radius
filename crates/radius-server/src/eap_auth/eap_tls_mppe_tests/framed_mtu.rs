//! The size of the server's EAP packets under Framed-MTU (RFC 3579 §2.4) and
//! the L bit of its messages (RFC 9190 §2.1.9, RFC 7170 §3.7), over whole
//! EAP-TLS and EAP-TEAP conversations.

use super::*;

/// Rounds after which a conversation counts as endless. At Framed-MTU 64 the
/// certificate flight alone takes about 60.
const MAX_ROUNDS: usize = 256;

/// The Framed-MTU attribute values of one request, well-formed or not.
type MtuValues = Vec<Vec<u8>>;

/// Makes a peer do something wrong.
type PreparePeer<'a> = &'a dyn Fn(&mut TeapPeer);

/// The Framed-MTU values of each request of a conversation, from 0.
type MtuPlan<'a> = &'a dyn Fn(usize) -> MtuValues;

/// A test PKI whose server certificate does not fit in one EAP packet of
/// 1020 octets, so that every conversation has a full-size fragment.
pub(super) fn large_cert_pki() -> TestPki {
    let pki = gen_pki();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut names = vec![SERVER_NAME.to_string()];
    names.extend((0..80).map(|i| format!("alternative-name-{i}.{SERVER_NAME}")));
    let cert = rcgen::CertificateParams::new(names)
        .unwrap()
        .signed_by(&key, &pki.ca_issuer)
        .unwrap();
    std::fs::write(&pki.cert_path, cert.pem()).unwrap();
    std::fs::write(&pki.key_path, key.serialize_pem()).unwrap();
    pki
}

/// `request` with a Framed-MTU attribute for each of `values`, signed again.
fn with_framed_mtu(mut request: Packet, values: &[Vec<u8>]) -> Packet {
    for value in values {
        let attr = Attribute::new(AttributeType::FramedMtu as u8, value.clone()).unwrap();
        // Before the Message-Authenticator, which `resign` expects last.
        request
            .attributes
            .insert(request.attributes.len() - 1, attr);
    }
    resign(request)
}

fn mtu(value: u32) -> MtuValues {
    vec![value.to_be_bytes().to_vec()]
}

/// Drive a conversation whose request number `n` (from 0) carries the
/// Framed-MTU values `framed_mtu(n)`. Returns the final result and every EAP
/// packet the server sent before it.
pub(super) fn converse(
    handler: &EapAuthHandler,
    mut respond: impl FnMut(&EapPacket) -> EapPacket,
    framed_mtu: impl Fn(usize) -> MtuValues,
) -> (AuthResult, Vec<EapPacket>) {
    let mut request = identity_request();
    let mut sent = Vec::new();
    for round in 0..MAX_ROUNDS {
        request = with_framed_mtu(request, &framed_mtu(round));
        match handler.authenticate_request(&request, secret()) {
            AuthResult::Challenge {
                state, attributes, ..
            } => {
                let challenge = packet_with(Code::AccessChallenge, request.identifier, attributes);
                let eap = eap_from_radius_packet(&challenge).unwrap().unwrap();
                let response = respond(&eap);
                sent.push(eap);
                request =
                    access_request(request.identifier.wrapping_add(1), &response, Some(&state));
            }
            terminal => return (terminal, sent),
        }
    }
    panic!("the conversation did not end");
}

/// One EAP-TLS and one EAP-TEAP login, both of which must succeed.
fn logins(
    pki: &TestPki,
    configure: impl Fn(&mut EapAuthHandler),
    framed_mtu: impl Fn(usize) -> MtuValues,
) -> [(&'static str, Vec<EapPacket>); 2] {
    let mut handler = eap_handler(pki);
    configure(&mut handler);
    let mut peer = Supplicant::alice(pki);
    let (result, tls) = converse(&handler, |eap| peer.respond(eap), &framed_mtu);
    let AuthResult::Accept { msk, .. } = result else {
        panic!("EAP-TLS: expected Accept");
    };
    assert!(msk.expect("MSK") == peer.msk(), "EAP-TLS: the MSKs differ");

    let mut handler = teap_handler(pki);
    configure(&mut handler);
    let mut peer = TeapPeer::new(pki, 4096);
    let (result, teap) = converse(&handler, |eap| peer.respond(eap), &framed_mtu);
    let AuthResult::Accept { msk, .. } = result else {
        panic!("EAP-TEAP: expected Accept");
    };
    assert!(msk.expect("MSK") == peer.msk(), "EAP-TEAP: the MSKs differ");
    [("EAP-TLS", tls), ("EAP-TEAP", teap)]
}

fn largest(sent: &[EapPacket]) -> usize {
    sent.iter().map(|eap| eap.to_bytes().len()).max().unwrap()
}

/// RFC 3579 §2.4: no EAP packet exceeds Framed-MTU less 4 octets, and none
/// exceeds the 1020 octets of RFC 3748 §3.1 however large Framed-MTU is.
/// Values that RFC 2865 §5.12 does not allow are ignored. The largest packet
/// is exactly the limit: the certificate flight fills at least one.
#[test]
fn eap_packets_stay_within_framed_mtu() {
    let pki = large_cert_pki();
    let cases: [(&str, MtuValues, usize); 16] = [
        ("absent", vec![], 1020),
        ("smallest", mtu(64), 60),
        ("small", mtu(1000), 996),
        ("just below the default", mtu(1023), 1019),
        ("the default", mtu(1024), 1020),
        ("Ethernet", mtu(1400), 1020),
        ("largest", mtu(65535), 1020),
        ("zero", mtu(0), 1020),
        ("below the header sizes", mtu(4), 1020),
        ("below the range", mtu(63), 1020),
        ("above the range", mtu(65536), 1020),
        ("u32::MAX", mtu(u32::MAX), 1020),
        ("empty", vec![vec![]], 1020),
        ("too short", vec![vec![3, 232]], 1020),
        ("too long", vec![vec![0, 0, 3, 232, 0]], 1020),
        (
            "several",
            [mtu(1000), mtu(500), vec![vec![1]], mtu(10), mtu(900)].concat(),
            496,
        ),
    ];
    for (case, values, limit) in cases {
        for (method, sent) in logins(&pki, |_| {}, |_| values.clone()) {
            assert_eq!(largest(&sent), limit, "{method}, Framed-MTU {case}");
        }
    }
}

/// The limit holds for the "subsequent packets" of the conversation: it stays
/// when later requests carry no, a larger or a malformed Framed-MTU, and a
/// smaller one lowers it.
#[test]
fn framed_mtu_only_lowers_the_limit_of_a_conversation() {
    let pki = large_cert_pki();
    let first_only = |round| if round == 0 { mtu(400) } else { vec![] };
    let then_larger = |round| mtu(if round == 0 { 400 } else { 1400 });
    let then_malformed = |round| if round == 0 { mtu(400) } else { vec![vec![0]] };
    // Round 1 brings the ClientHello, before any fragment is queued.
    let then_smaller = |round| mtu(if round == 0 { 1400 } else { 400 });
    let from_client_hello = |round| if round == 0 { vec![] } else { mtu(400) };
    let sequences: [(&str, MtuPlan); 5] = [
        ("first request only", &first_only),
        ("then larger", &then_larger),
        ("then malformed", &then_malformed),
        ("then smaller", &then_smaller),
        ("from the ClientHello on", &from_client_hello),
    ];
    for (case, framed_mtu) in sequences {
        for (method, sent) in logins(&pki, |_| {}, framed_mtu) {
            assert_eq!(largest(&sent), 396, "{method}, {case}");
        }
    }
}

/// `set_max_fragment_size` counts Type-Data, five octets less than the EAP
/// packet. The smaller of it and Framed-MTU applies.
#[test]
fn configured_fragment_size_and_framed_mtu_the_smaller_applies() {
    let pki = large_cert_pki();
    for (configured, framed_mtu, limit) in [
        (300, None, 305),
        (300, Some(1000), 305),
        (300, Some(200), 196),
        (1200, None, 1205),
        (1200, Some(1100), 1096),
    ] {
        let sent = logins(
            &pki,
            |handler| handler.set_max_fragment_size(configured),
            |_| framed_mtu.map(mtu).unwrap_or_default(),
        );
        for (method, sent) in sent {
            assert_eq!(
                largest(&sent),
                limit,
                "{method}, {configured} {framed_mtu:?}"
            );
        }
    }
}

/// The protected EAP-TEAP failures (RFC 9930 §3.9.3) at the smallest
/// Framed-MTU: the peer reads the server's Result=Failure inside the tunnel,
/// in one unfragmented packet without the L bit, and nothing exceeds the limit.
#[test]
fn teap_failures_reach_the_peer_at_the_smallest_framed_mtu() {
    let pki = large_cert_pki();
    let wrong_password = |peer: &mut TeapPeer| {
        peer.password = Some(format!("{}x", teap_password()));
    };
    let no_password = |peer: &mut TeapPeer| {
        peer.answer_password_request_with_identity_type = true;
    };
    let cases: [(&str, PreparePeer); 2] = [
        ("wrong password", &wrong_password),
        ("Identity-Type without a password", &no_password),
    ];
    for (case, prepare) in cases {
        let handler = teap_handler(&pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        prepare(&mut peer);
        let (result, sent) = converse(&handler, |eap| peer.respond(eap), |_| mtu(64));
        assert_eq!(result, AuthResult::Reject, "{case}");
        assert_eq!(peer.server_result, Some(TeapResult::Failure), "{case}");
        assert_eq!(largest(&sent), 60, "{case}");
        let failure = EapTlsPacket::from_eap_data(&sent.last().unwrap().data).unwrap();
        assert!(!failure.tls_data.is_empty(), "{case}");
        assert!(!failure.flags.length_included(), "{case}");
        assert!(!failure.flags.more_fragments(), "{case}");
        assert_eq!(handler.active_session_count(), 0, "{case}");
    }
}

/// Through the server's request path: a Framed-MTU that is not four octets
/// long is a malformed attribute, so the request is refused with EAP-Failure
/// (RFC 2865 §5, RFC 3579 §2.6.3) and never reaches the conversation, which a
/// corrected request can go on with. A well-formed value out of range is ignored.
#[tokio::test]
async fn a_malformed_framed_mtu_is_refused_before_the_conversation() {
    let pki = gen_pki();
    let handler = Arc::new(eap_handler(&pki));
    let config = Arc::new(ServerConfig::from_config(Config::default(), handler.clone()).unwrap());
    let send = async |request: &Packet| {
        let source = "10.0.0.1:1812".parse().unwrap();
        let data = request.encode().unwrap();
        let reply =
            RadiusServer::process_request(&data, source, secret(), PortRole::Auth, &config).await;
        Packet::decode(&reply.unwrap().expect("a reply")).unwrap()
    };
    let assert_refused = |reply: &Packet, eap_identifier: u8| {
        assert_eq!(reply.code, Code::AccessReject);
        let eap = eap_from_radius_packet(reply).unwrap().unwrap();
        assert_eq!(
            (eap.code, eap.identifier),
            (EapCode::Failure, eap_identifier)
        );
    };

    let malformed = with_framed_mtu(identity_request(), &[vec![3, 232]]);
    assert_refused(&send(&malformed).await, 1);
    assert_eq!(handler.active_session_count(), 0);

    let out_of_range = with_framed_mtu(identity_request(), &mtu(0));
    let challenge = send(&out_of_range).await;
    assert_eq!(challenge.code, Code::AccessChallenge);
    let state = challenge
        .find_attribute(AttributeType::State as u8)
        .unwrap()
        .value
        .clone();
    assert_eq!(limit_of(&handler, &state), 1020);

    let start = eap_from_radius_packet(&challenge).unwrap().unwrap();
    let hello = Supplicant::alice(&pki).respond(&start);
    let next = |id: u8, value: Vec<u8>| {
        with_framed_mtu(access_request(id, &hello, Some(&state)), &[value])
    };
    assert_refused(&send(&next(2, vec![0; 5])).await, hello.identifier);
    assert_eq!(limit_of(&handler, &state), 1020);
    let reply = send(&next(3, 1000u32.to_be_bytes().to_vec())).await;
    assert_eq!(reply.code, Code::AccessChallenge);
    assert_eq!(limit_of(&handler, &state), 996);
}

/// An EAP-Start (RFC 3579 §2.1: an EAP-Message without data) also opens a
/// conversation, and its Framed-MTU counts.
#[test]
fn framed_mtu_of_an_eap_start_counts() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let mut start = Packet::new(Code::AccessRequest, 1, generate_request_authenticator());
    for (kind, value) in [
        (AttributeType::EapMessage, vec![]),
        (AttributeType::MessageAuthenticator, vec![0; 16]),
    ] {
        start.add_attribute(Attribute::new(kind as u8, value).unwrap());
    }
    let start = with_framed_mtu(start, &mtu(1000));
    let AuthResult::Challenge { state, .. } = handler.authenticate_request(&start, secret()) else {
        panic!("expected Challenge");
    };
    assert_eq!(limit_of(&handler, &state), 996);
}

/// A request that may not continue the conversation (another NAS, or an
/// Identifier that answers nothing) cannot shrink its packets either.
#[test]
fn framed_mtu_of_a_refused_request_changes_nothing() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let AuthResult::Challenge { state, .. } =
        handler.authenticate_request(&identity_request(), secret())
    else {
        panic!("expected Challenge");
    };
    let id = outstanding(&handler, &state);

    let other_nas = access_request_from_nas(
        2,
        &Supplicant::ack(id),
        Some(&state),
        "alice",
        "other-nas",
        None,
    );
    let result = handler.authenticate_request(&with_framed_mtu(other_nas, &mtu(64)), secret());
    assert_eq!(result, AuthResult::Reject);
    assert_eq!(limit_of(&handler, &state), 1020);

    let stale = access_request(3, &Supplicant::ack(id.wrapping_add(1)), Some(&state));
    let result = handler.authenticate_request(&with_framed_mtu(stale, &mtu(64)), secret());
    assert_eq!(result, AuthResult::Discard);
    assert_eq!(limit_of(&handler, &state), 1020);
}

/// The EAP packet limit of the live conversation `state`.
fn limit_of(handler: &EapAuthHandler, state: &[u8]) -> usize {
    let id = EapAuthHandler::session_id_for_state(Some(state)).unwrap();
    let manager = handler.session_manager.read().unwrap();
    manager.get_session(&id).unwrap().max_eap_packet()
}

/// RFC 9190 §2.1.9: "Implementations MUST NOT set the L bit in unfragmented
/// messages"; RFC 5216 §2.1.5: L and the length on the first fragment. Both
/// kinds of message must occur, or the test shows nothing.
#[test]
fn l_bit_is_set_on_the_first_fragment_only() {
    let pki = large_cert_pki();
    for (method, sent) in logins(&pki, |_| {}, |_| vec![]) {
        let (mut whole, mut split, mut within) = (0, 0, false);
        for eap in &sent {
            // The TEAP version bits are masked; no server packet has outer TLVs.
            let packet = EapTlsPacket::from_eap_data(&eap.data).unwrap();
            let more = packet.flags.more_fragments();
            let first_of_several = more && !within;
            assert_eq!(packet.flags.length_included(), first_of_several, "{method}");
            split += usize::from(first_of_several);
            whole += usize::from(!more && !within && !packet.tls_data.is_empty());
            within = more;
        }
        assert!(whole > 0 && split > 0, "{method}: {whole} {split}");
    }
}

/// RFC 9190 §2.1.9: a peer that sets L, with length 0, on its empty ACK of
/// the TLS 1.2 server Finished is accepted.
#[test]
fn ack_with_l_bit_and_length_zero_completes_tls12() {
    let pki = gen_pki();
    let handler = eap_handler(&pki);
    let mut peer = Supplicant::from_config(Supplicant::client_config(
        &pki,
        Some(client_cert(&pki, "alice", Vec::new())),
        &[&rustls::version::TLS12],
    ));
    let mut acks = 0;
    let respond = |eap: &EapPacket| {
        let response = peer.respond(eap);
        if response.data != [0x00] {
            return response;
        }
        acks += 1;
        EapTlsPacket::new(TlsFlags::new(true, false, false), Some(0), Vec::new())
            .to_eap_response(response.identifier)
    };
    let (result, _) = converse(&handler, respond, |_| vec![]);
    let AuthResult::Accept { msk, .. } = result else {
        panic!("expected Accept");
    };
    assert!(acks > 0);
    assert!(msk.expect("MSK") == peer.msk_tls12(), "the MSKs differ");
}
