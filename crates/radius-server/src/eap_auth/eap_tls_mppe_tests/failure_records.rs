//! The `auth_failure` audit record of an EAP-TEAP login that failed in Phase 2:
//! exactly one, whether or not the peer answers the protected failure. The
//! requests go through the whole server, with a real audit file.

use super::*;

const NAS: &str = "10.0.0.1:1812";

/// A server with one TEAP user and an audit file, and a peer of it.
struct Login {
    handler: Arc<EapAuthHandler>,
    cfg: Arc<ServerConfig>,
    audit: tempfile::NamedTempFile,
    peer: TeapPeer,
    /// RADIUS Identifier of the next request.
    next_id: u8,
    _pki: TestPki,
}

impl Login {
    /// A login with a wrong password; the server's fragments have at most
    /// `fragment_size` octets.
    fn new(fragment_size: usize) -> Self {
        let pki = gen_pki();
        let mut handler = teap_handler(&pki);
        handler.set_max_fragment_size(fragment_size);
        let handler = Arc::new(handler);
        let audit = tempfile::NamedTempFile::new().unwrap();
        let config = Config {
            strict_rfc_compliance: false,
            audit_log_path: Some(audit.path().to_str().unwrap().to_string()),
            ..Config::default()
        };
        let cfg = ServerConfig::from_config(config, handler.clone()).unwrap();
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.password = Some(wrong_password());
        Login {
            handler,
            cfg: Arc::new(cfg),
            audit,
            peer,
            next_id: 1,
            _pki: pki,
        }
    }

    async fn send(&self, request: &Packet) -> Packet {
        let bytes = request.encode().unwrap();
        let reply = send(&self.cfg, NAS.parse().unwrap(), &bytes).await;
        Packet::decode(&reply.unwrap().expect("a reply")).unwrap()
    }

    fn request(&mut self, eap: &EapPacket, state: Option<&[u8]>) -> Packet {
        self.next_id += 1;
        access_request(self.next_id, eap, state)
    }

    /// The peer's answer to `challenge`.
    fn answer(&mut self, challenge: &Packet) -> Packet {
        assert_eq!(challenge.code, Code::AccessChallenge);
        let ask = eap_from_radius_packet(challenge).unwrap().unwrap();
        let eap = self.peer.respond(&ask);
        self.request(&eap, Some(&state_of(challenge)))
    }

    /// Log in until the server has sent the first packet of the protected
    /// failure. Returns the request with the password and that packet.
    async fn fail(&mut self) -> (Packet, Packet) {
        let mut request = self.request(&EapPacket::identity_response(1, TEAP_USER), None);
        for _ in 0..512 {
            let reply = self.send(&request).await;
            assert_eq!(reply.code, Code::AccessChallenge);
            if !self.handler.failed_logins.lock().unwrap().is_empty() {
                return (request, reply);
            }
            assert_eq!(self.failures(), 0, "no record before the failure");
            request = self.answer(&reply);
        }
        panic!("the login did not fail");
    }

    fn audit_text(&self) -> String {
        std::fs::read_to_string(self.audit.path()).unwrap()
    }

    fn records(&self) -> Vec<serde_json::Value> {
        let text = self.audit_text();
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["event_type"] == "auth_failure")
            .collect()
    }

    fn failures(&self) -> usize {
        self.records().len()
    }

    /// Evict the conversation, but not what outlives it.
    fn evict(&self) {
        let (idle_timeout, _) = self.handler.session_limits();
        let later = EapAuthHandler::now_secs() + idle_timeout + 1;
        assert_eq!(self.handler.reap_idle_at(later), 1);
        assert_eq!(self.handler.active_session_count(), 0);
    }
}

fn wrong_password() -> String {
    format!("{}x", teap_password())
}

fn state_of(challenge: &Packet) -> Vec<u8> {
    let state = challenge.find_attribute(AttributeType::State as u8);
    state.expect("State").value.clone()
}

#[tokio::test]
async fn a_silent_peer_leaves_one_record() {
    let mut login = Login::new(1400);
    let (request, _) = login.fail().await;

    let records = login.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["username"], TEAP_USER);
    assert_eq!(records[0]["client_ip"], "10.0.0.1");
    assert_eq!(records[0]["request_id"], request.identifier);
    let details = records[0]["details"].as_str().unwrap();
    assert!(details.starts_with("authentication failed"), "{details}");
    // `teap_password` is a prefix of the wrong one.
    assert!(!login.audit_text().contains(teap_password()));
}

/// Also when the failure takes several fragments: the record comes with the
/// first one, so a peer that stops in between has it too.
#[tokio::test]
async fn an_answering_peer_adds_no_second_record() {
    for fragment_size in [1400, 16] {
        let mut login = Login::new(fragment_size);
        let (_, mut reply) = login.fail().await;
        let mut challenges = 0;
        while reply.code == Code::AccessChallenge {
            assert_eq!(login.failures(), 1, "fragments of {fragment_size}");
            challenges += 1;
            let request = login.answer(&reply);
            reply = login.send(&request).await;
        }
        assert_eq!(challenges > 1, fragment_size == 16);
        assert_eq!(reply.code, Code::AccessReject);
        assert_eq!(login.peer.server_result, Some(TeapResult::Failure));
        assert_eq!(login.failures(), 1, "fragments of {fragment_size}");
    }
}

/// Of the request with the password and of the last one, each replayed from
/// the duplicate cache and sent again as a new request.
#[tokio::test]
async fn retransmissions_add_no_record() {
    let mut login = Login::new(1400);
    let (password, failure) = login.fail().await;
    let again = login.send(&password).await;
    assert_eq!(again.encode().unwrap(), failure.encode().unwrap());
    let state = state_of(&failure);
    let eap = eap_from_radius_packet(&password).unwrap().unwrap();
    let copy = login.request(&eap, Some(&state)).encode().unwrap();
    let discarded = send(&login.cfg, NAS.parse().unwrap(), &copy).await;
    assert!(matches!(discarded, Ok(None)));
    assert_eq!(login.failures(), 1);

    // An invalid Response gets the failure once more (RFC 3579 §2.2).
    let ask = eap_from_radius_packet(&failure).unwrap().unwrap();
    let nak = EapPacket::new(
        EapCode::Response,
        ask.identifier,
        Some(EapType::Nak),
        vec![EapType::Tls.as_u8()],
    );
    let request = login.request(&nak, Some(&state));
    assert_eq!(login.send(&request).await.code, Code::AccessChallenge);
    assert_eq!(login.failures(), 1);

    let last = login.answer(&failure);
    let eap = eap_from_radius_packet(&last).unwrap().unwrap();
    let copy = login.request(&eap, Some(&state));
    for request in [&last, &last, &copy] {
        assert_eq!(login.send(request).await.code, Code::AccessReject);
        assert_eq!(login.failures(), 1);
    }
}

#[tokio::test]
async fn an_evicted_login_keeps_its_one_record() {
    let mut login = Login::new(1400);
    let (_, failure) = login.fail().await;
    login.evict();
    assert_eq!(login.failures(), 1, "the eviction adds none");

    let late = login.answer(&failure);
    assert_eq!(login.send(&late).await.code, Code::AccessReject);
    assert_eq!(login.failures(), 1, "nor does an answer after it");
}

/// The State of a failed login hides no other failure: not a request of
/// another NAS or user, and not a password login that carries it.
#[tokio::test]
async fn other_failures_with_the_same_state_are_recorded() {
    let mut login = Login::new(1400);
    let (_, failure) = login.fail().await;
    let state = state_of(&failure);
    let ask = eap_from_radius_packet(&failure).unwrap().unwrap();
    let ack = TeapPeer::ack(ask.identifier);

    let other_nas = access_request_from_nas(100, &ack, Some(&state), TEAP_USER, "other", None);
    let other_user = access_request_from_nas(101, &ack, Some(&state), "bob", "test-nas", None);
    let mut chap = access_request(102, &ack, Some(&state));
    chap.attributes
        .retain(|a| a.attr_type != AttributeType::EapMessage as u8);
    let chap_password = Attribute::new(AttributeType::ChapPassword as u8, vec![0; 17]).unwrap();
    chap.attributes.insert(0, chap_password);
    for (before, request) in [other_nas, other_user, resign(chap)].iter().enumerate() {
        assert_eq!(login.send(request).await.code, Code::AccessReject);
        assert_eq!(login.failures(), before + 2);
    }

    // They leave the login itself as it is.
    let last = login.answer(&failure);
    assert_eq!(login.send(&last).await.code, Code::AccessReject);
    assert_eq!(login.failures(), 4);
}

/// Memory is bounded: by the session limit, and by two idle timeouts. A login
/// that finds no room still gets its record.
#[test]
fn failed_logins_are_bounded() {
    let pki = gen_pki();
    let mut handler = teap_handler(&pki);
    handler.set_session_limits(120, 2);
    let client = "10.0.0.1".parse().unwrap();
    for id in 1..=5 {
        let eap = EapPacket::identity_response(1, TEAP_USER);
        let request = access_request(id, &eap, None);
        let binding = conversation_binding(&request, Some(client));
        let session_id = handler.start_session(binding).unwrap();
        handler.remember_failed_login(&session_id);
        let state = EapAuthHandler::state_for(&session_id);
        assert!(handler.failure_record_due(&request, client, Some(&state)));
        assert!(!handler.failure_record_due(&request, client, Some(&state)));
        assert!(handler.failed_logins.lock().unwrap().len() <= 2);
    }
    let now = EapAuthHandler::now_secs();
    handler.reap_idle_at(now + 200);
    assert_eq!(handler.failed_logins.lock().unwrap().len(), 2);
    handler.reap_idle_at(now + 300);
    assert!(handler.failed_logins.lock().unwrap().is_empty());
}

/// Making room drops a login that has its record before one that waits for it.
#[test]
fn a_login_without_its_record_is_kept() {
    let pki = gen_pki();
    let mut handler = teap_handler(&pki);
    handler.set_session_limits(120, 2);
    let client = "10.0.0.1".parse().unwrap();
    let eap = EapPacket::identity_response(1, TEAP_USER);
    let request = access_request(1, &eap, None);
    let fail = || {
        let binding = conversation_binding(&request, Some(client));
        let session_id = handler.start_session(binding).unwrap();
        handler.remember_failed_login(&session_id);
        EapAuthHandler::state_for(&session_id)
    };
    let waiting = fail();
    let session_id = EapAuthHandler::session_id_for_state(Some(&waiting)).unwrap();
    let mut logins = handler.failed_logins.lock().unwrap();
    logins.get_mut(&session_id).unwrap().last_used -= 10;
    drop(logins);

    assert!(handler.failure_record_due(&request, client, Some(&fail())));
    fail();
    assert!(handler.failure_record_due(&request, client, Some(&waiting)));
}
