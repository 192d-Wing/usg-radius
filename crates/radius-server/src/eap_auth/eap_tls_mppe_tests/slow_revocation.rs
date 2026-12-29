//! A slow certificate check (an OCSP responder or CRL server that does not
//! answer) delays only the EAP conversation that waits for it.
//!
//! The check is held by a gate the test opens, not by a sleep: a test waits
//! for events, and its time limits only turn a hang into a failure.
//!
//! [`GatedVerifier`] waits inside the production `RevocationGate`, so the
//! tests that use it cover the handler and the gate, not whether the real
//! verifier sends its network requests through the gate. That is what
//! `slow_responder_end_to_end` covers, and the tests with a [`CrlLogins`],
//! where many logins need one CRL at the same time.

use super::*;
use crate::server::ServerError;
use crate::test_pki::{GatedVerifier, OpenOnDrop, PROMPT};
use rustls::server::danger::ClientCertVerifier;
use std::sync::mpsc;

/// PAP requests go to `pap`, everything else to the EAP handler.
struct PapOrEap {
    pap: SimpleAuthHandler,
    eap: Arc<EapAuthHandler>,
}

impl AuthHandler for PapOrEap {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        self.pap.authenticate(username, password)
    }

    fn authenticate_request_from(
        &self,
        request: &Packet,
        secret: &[u8],
        client: IpAddr,
    ) -> AuthResult {
        if request
            .find_attribute(AttributeType::UserPassword as u8)
            .is_some()
        {
            return self.pap.authenticate_request(request, secret);
        }
        self.eap.authenticate_request_from(request, secret, client)
    }

    fn accept_decided(&self, request: &Packet, accepted: bool) {
        self.eap.accept_decided(request, accepted);
    }

    fn failure_record_due(
        &self,
        request: &Packet,
        client: IpAddr,
        challenge: Option<&[u8]>,
    ) -> bool {
        self.eap.failure_record_due(request, client, challenge)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Login {
    EapTls,
    EapTeap,
    Pap,
}

/// A user and the TLS configuration of its device.
type User = (String, Arc<ClientConfig>);

/// The NAS side of a server: sends it requests, each as a task of its own on
/// the server's runtime, like a UDP datagram.
#[derive(Clone)]
struct Nas {
    cfg: Arc<ServerConfig>,
    runtime: tokio::runtime::Handle,
}

impl Nas {
    /// What the server made of `request` arrives on the returned channel;
    /// nothing does if its task panicked.
    fn send(&self, request: &Packet) -> mpsc::Receiver<Result<Option<Vec<u8>>, ServerError>> {
        let (tx, rx) = mpsc::channel();
        let (cfg, bytes) = (Arc::clone(&self.cfg), request.encode().unwrap());
        self.runtime.spawn(async move {
            let nas = "10.0.0.1:1812".parse().unwrap();
            let _ = tx.send(send(&cfg, nas, &bytes).await);
        });
        rx
    }
}

/// A server with both EAP methods, one user whose certificate check hangs
/// and one whose check does not.
struct Server {
    handler: Arc<EapAuthHandler>,
    nas: Nas,
    slow: User,
    fast: User,
    /// Every request [`Self::log_in`] sent.
    sent: Arc<Mutex<Vec<Packet>>>,
    _runtime: tokio::runtime::Runtime,
    _pki: TestPki,
}

fn slow_user() -> String {
    user_identity("slow")
}

/// A server on a runtime with `workers` threads whose [`GatedVerifier`] holds
/// the check of the slow user's certificate.
fn gated_server(workers: usize) -> (Server, Arc<GatedVerifier>) {
    let pki = gen_pki();
    let slow_auth = client_cert(&pki, "usg slow device", vec![email_san(&slow_user())]);
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let verifier = GatedVerifier::new(
        radius_proto::eap::eap_tls::build_client_cert_verifier(&pki.ca_path).unwrap(),
        slow_auth.0.clone(),
    );
    let server = Server::new(workers, pki, slow_auth, verifier.clone());
    (server, verifier)
}

impl Server {
    /// The server on a runtime with `workers` threads. `slow_auth` is the
    /// slow user's certificate and key.
    fn new(
        workers: usize,
        pki: TestPki,
        slow_auth: (
            CertificateDer<'static>,
            rustls::pki_types::PrivateKeyDer<'static>,
        ),
        verifier: Arc<dyn ClientCertVerifier>,
    ) -> Self {
        let (slow_user, fast_user) = (slow_user(), user_identity("fast"));
        let slow = Supplicant::client_config(&pki, Some(slow_auth), rustls::DEFAULT_VERSIONS);
        let fast = peer_config(&pki, &fast_user, &rustls::version::TLS13);

        let mut inner = SimpleAuthHandler::new();
        let mut pap = SimpleAuthHandler::new();
        for user in [&slow_user, &fast_user] {
            inner.add_user(user, teap_password());
            pap.add_user(user, teap_password());
        }
        let template = Arc::new(
            EapTlsConfigTemplate::new(
                &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
                Some(verifier),
            )
            .unwrap(),
        );
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler.configure_tls_with_template("", Arc::clone(&template), true);
        handler.configure_teap_with_template("", template, true);
        let handler = Arc::new(handler);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .unwrap();
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        let router = PapOrEap {
            pap,
            eap: Arc::clone(&handler),
        };
        let cfg = {
            let _in_runtime = runtime.enter();
            Arc::new(ServerConfig::from_config(config, Arc::new(router)).unwrap())
        };
        Self {
            handler,
            nas: Nas {
                cfg,
                runtime: runtime.handle().clone(),
            },
            slow: (slow_user, slow),
            fast: (fast_user, fast),
            sent: Arc::default(),
            _runtime: runtime,
            _pki: pki,
        }
    }

    /// Run a whole login of `who` in the background. The code of the final
    /// reply arrives on the returned channel; the channel closes without one
    /// when a request gets no reply.
    fn log_in(&self, who: &User, login: Login) -> mpsc::Receiver<Code> {
        let (tx, rx) = mpsc::channel();
        let (user, config) = who.clone();
        let (nas, sent) = (self.nas.clone(), Arc::clone(&self.sent));
        std::thread::spawn(move || {
            let exchange = |request: Packet| {
                sent.lock().unwrap().push(request.clone());
                nas.send(&request).recv().ok()?.ok().flatten()
            };
            if let Some(code) = run_login(&user, &config, login, exchange) {
                let _ = tx.send(code);
            }
        });
        rx
    }

    /// No conversation, no method state and no TLS session awaiting its
    /// Accept is left.
    fn assert_nothing_left(&self, case: &str) {
        let handler = &self.handler;
        assert_eq!(handler.active_session_count(), 0, "{case}");
        assert_eq!(handler.tls_sessions.read().unwrap().len(), 0, "{case}");
        assert_eq!(handler.teap_sessions.read().unwrap().len(), 0, "{case}");
        assert_eq!(handler.undecided_accepts.lock().unwrap().len(), 0, "{case}");
    }
}

/// A supplicant of `user` for `login`.
fn supplicant(user: &str, config: &Arc<ClientConfig>, login: Login) -> Box<dyn Peer> {
    match login {
        Login::EapTeap => Box::new(teap_peer(config, user)),
        _ => Box::new(Supplicant::from_config(Arc::clone(config))),
    }
}

/// The answer of `peer` to `ask`. The server proposes EAP-TEAP first, which
/// an EAP-TLS supplicant declines (RFC 3748 §5.3.1).
fn answer(peer: &mut dyn Peer, login: Login, ask: &EapPacket) -> EapPacket {
    if login == Login::EapTls && ask.eap_type == Some(EapType::Teap) {
        let tls = vec![EapType::Tls.as_u8()];
        return EapPacket::new(EapCode::Response, ask.identifier, Some(EapType::Nak), tls);
    }
    peer.answer(ask)
}

/// The final reply of a conversation of `peer`, which sees the server's
/// messages in Access-Challenges only; `None` when a request got no reply.
fn converse(
    peer: &mut dyn Peer,
    user: &str,
    login: Login,
    exchange: impl Fn(Packet) -> Option<Vec<u8>>,
) -> Option<Packet> {
    let (mut eap, mut state) = (EapPacket::identity_response(1, user), None::<Vec<u8>>);
    for id in 1..64 {
        let request = access_request_from_nas(id, &eap, state.as_deref(), user, "test-nas", None);
        let reply = Packet::decode(&exchange(request)?).unwrap();
        if reply.code != Code::AccessChallenge {
            return Some(reply);
        }
        state = reply
            .find_attribute(AttributeType::State as u8)
            .map(|a| a.value.clone());
        let ask = eap_from_radius_packet(&reply).unwrap().unwrap();
        eap = answer(peer, login, &ask);
    }
    panic!("the conversation did not converge");
}

/// The final reply's code of one login; `None` when a request got no reply.
fn run_login(
    user: &str,
    config: &Arc<ClientConfig>,
    login: Login,
    exchange: impl Fn(Packet) -> Option<Vec<u8>>,
) -> Option<Code> {
    if login == Login::Pap {
        return Some(Packet::decode(&exchange(pap_request(user))?).unwrap().code);
    }
    let mut peer = supplicant(user, config, login);
    converse(peer.as_mut(), user, login, exchange).map(|reply| reply.code)
}

/// A PAP Access-Request with the right password.
fn pap_request(user: &str) -> Packet {
    let mut p = Packet::new(Code::AccessRequest, 200, generate_request_authenticator());
    p.add_attribute(Attribute::string(AttributeType::UserName as u8, user).unwrap());
    p.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "test-nas").unwrap());
    let hidden =
        radius_proto::encrypt_user_password(teap_password(), secret(), &p.authenticator).unwrap();
    p.add_attribute(Attribute::new(AttributeType::UserPassword as u8, hidden).unwrap());
    p
}

/// While the certificate check of a `slow` login hangs, a login by `other`
/// finishes, on a server with `workers` async worker threads; the slow login
/// then succeeds as well.
fn others_finish_while_one_check_hangs(workers: usize, slow: Login, other: Login) {
    let (server, verifier) = gated_server(workers);
    let _gate = OpenOnDrop(Arc::clone(&verifier));
    let waiting = server.log_in(&server.slow, slow);
    verifier.wait_started(1, PROMPT);

    let done = server.log_in(&server.fast, other);
    assert_eq!(
        done.recv_timeout(PROMPT),
        Ok(Code::AccessAccept),
        "{other:?} login while a {slow:?} check hangs"
    );
    assert!(waiting.try_recv().is_err(), "the check is still held");

    verifier.open(false);
    assert_eq!(waiting.recv_timeout(PROMPT), Ok(Code::AccessAccept));
    assert_eq!(verifier.started(), 1);
    assert_eq!(server.handler.active_session_count(), 0);
}

/// [`others_finish_while_one_check_hangs`] for every pair of a slow EAP login
/// and another one, each on its own server, at the same time.
fn every_pair_finishes(workers: usize) {
    std::thread::scope(|scope| {
        for slow in [Login::EapTls, Login::EapTeap] {
            for other in [Login::EapTls, Login::EapTeap, Login::Pap] {
                scope.spawn(move || others_finish_while_one_check_hangs(workers, slow, other));
            }
        }
    });
}

/// Several workers: only a shared lock could make the others wait.
#[test]
fn hanging_check_holds_no_lock_other_conversations_need() {
    every_pair_finishes(4);
}

/// One worker: a check that ran on it would stop everything else.
#[test]
fn hanging_check_does_not_occupy_an_async_worker() {
    every_pair_finishes(1);
}

/// Run `test` for a slow EAP-TLS and a slow EAP-TEAP login at the same time.
fn for_both_methods(test: impl Fn(Login) + Sync) {
    std::thread::scope(|scope| {
        for login in [Login::EapTls, Login::EapTeap] {
            let test = &test;
            scope.spawn(move || test(login));
        }
    });
}

/// While a conversation waits for its check, no other packet of it is
/// processed or answered (RFC 3748 §4.1, RFC 5080 §2.2.2): not the
/// retransmitted request, not the same Response in a new request, and not a
/// Response to the Request that will follow, whose Identifier a peer can
/// guess. None of them harms the login.
#[test]
fn packets_of_a_waiting_conversation_are_not_processed() {
    for_both_methods(|login| {
        let (server, verifier) = gated_server(4);
        let _gate = OpenOnDrop(Arc::clone(&verifier));
        let waiting = server.log_in(&server.slow, login);
        verifier.wait_started(1, PROMPT);
        let request = server.sent.lock().unwrap().last().unwrap().clone();

        let outcome = |packet: &Packet| {
            let outcome = server.nas.send(packet).recv_timeout(PROMPT);
            outcome.unwrap_or_else(|_| panic!("{login:?}: the packet waits for the check"))
        };
        assert!(
            matches!(outcome(&request), Err(ServerError::DuplicateRequest)),
            "{login:?}: retransmission"
        );
        let response = eap_from_radius_packet(&request).unwrap().unwrap();
        let mut guess = response.clone();
        guess.identifier = response.identifier.wrapping_add(1);
        let state = request.find_attribute(AttributeType::State as u8).unwrap();
        for (id, eap) in [(200, &response), (201, &guess)] {
            let copy = access_request_from_nas(
                id,
                eap,
                Some(&state.value),
                &server.slow.0,
                "test-nas",
                None,
            );
            assert!(
                matches!(outcome(&copy), Ok(None)),
                "{login:?}: EAP Identifier {} is discarded",
                eap.identifier
            );
        }
        assert_eq!(verifier.started(), 1, "{login:?}: one check");
        assert_eq!(server.handler.active_session_count(), 1, "{login:?}");
        assert!(waiting.try_recv().is_err(), "the check is still held");

        verifier.open(false);
        assert_eq!(waiting.recv_timeout(PROMPT), Ok(Code::AccessAccept));
        assert_eq!(verifier.started(), 1, "{login:?}: one check");
    });
}

/// A conversation evicted while its check runs is not revived by the check's
/// result: the waiting request itself gets the Access-Reject, and nothing of
/// the conversation is left.
#[test]
fn conversation_evicted_during_its_check_is_rejected() {
    for_both_methods(|login| {
        let case = format!("{login:?}");
        let (server, verifier) = gated_server(4);
        let _gate = OpenOnDrop(Arc::clone(&verifier));
        let waiting = server.log_in(&server.slow, login);
        verifier.wait_started(1, PROMPT);
        let requests = server.sent.lock().unwrap().len();

        let much_later = EapAuthHandler::now_secs() + 1_000_000;
        assert_eq!(server.handler.reap_at(much_later), 1, "{case}");
        verifier.open(false);

        assert_eq!(waiting.recv_timeout(PROMPT), Ok(Code::AccessReject));
        assert_eq!(
            server.sent.lock().unwrap().len(),
            requests,
            "{case}: the waiting request was answered with a Challenge"
        );
        server.assert_nothing_left(&case);
    });
}

/// Run a login of `user` until its last EAP-Response is due, the one the
/// handler answers with an Accept. Returns the request that carries it.
fn last_request(handler: &EapAuthHandler, user: &User, login: Login) -> Packet {
    let (user, config) = user;
    let mut peer = supplicant(user, config, login);
    let (mut eap, mut state) = (EapPacket::identity_response(1, user), None::<Vec<u8>>);
    for id in 1..64 {
        let request = access_request_from_nas(id, &eap, state.as_deref(), user, "test-nas", None);
        if let Some(session_id) = EapAuthHandler::session_id_for_state(state.as_deref())
            && awaits_last_response(handler, &session_id)
        {
            return request;
        }
        let AuthResult::Challenge {
            state: next,
            attributes,
            ..
        } = handler.authenticate_request(&request, secret())
        else {
            panic!("{login:?}: the conversation ended early");
        };
        let challenge = packet_with(Code::AccessChallenge, id, attributes);
        let ask = eap_from_radius_packet(&challenge).unwrap().unwrap();
        eap = answer(peer.as_mut(), login, &ask);
        state = Some(next);
    }
    panic!("the conversation did not converge");
}

/// The server has sent all of its last message: the commitment message of
/// EAP-TLS (RFC 9190 §2.5) or the Result TLV of EAP-TEAP.
fn awaits_last_response(handler: &EapAuthHandler, session_id: &str) -> bool {
    use radius_proto::eap::eap_teap::TeapPhase;

    let tls = handler.tls_sessions.read().unwrap();
    let teap = handler.teap_sessions.read().unwrap();
    tls.get(session_id)
        .is_some_and(|s| s.commitment_sent() && !s.has_pending_fragments())
        || teap.get(session_id).is_some_and(|s| {
            s.get_phase() == TeapPhase::Phase2ResultSent && !s.has_pending_fragments()
        })
}

/// The last Response of a login gets no Accept, and leaves no TLS session to
/// be stored, when the conversation is evicted after that Response was
/// claimed. The same Response without the eviction is accepted.
#[test]
fn evicted_conversation_is_not_accepted() {
    for_both_methods(|login| {
        for evicted in [false, true] {
            let case = format!("{login:?}, evicted: {evicted}");
            let (server, _verifier) = gated_server(1);
            let handler = &server.handler;
            let request = last_request(handler, &server.fast, login);
            let state = request.find_attribute(AttributeType::State as u8).unwrap();
            let session_id = EapAuthHandler::session_id_for_state(Some(&state.value)).unwrap();
            if evicted {
                let mut manager = handler.session_manager.write().unwrap();
                assert!(manager.remove_session(&session_id).is_some(), "{case}");
            }

            // Past the claim, which would refuse the Response already.
            let response = eap_from_radius_packet(&request).unwrap().unwrap();
            let (user, authenticator) = (&server.fast.0, &request.authenticator);
            let result = if login == Login::EapTls {
                handler.continue_eap_tls(user, &session_id, &response, authenticator, None)
            } else {
                handler.continue_eap_teap(user, &session_id, &response, authenticator, None)
            };
            if evicted {
                assert!(matches!(result, AuthResult::Reject), "{case}");
                server.assert_nothing_left(&case);
            } else {
                assert!(matches!(result, AuthResult::Accept { .. }), "{case}");
                assert_eq!(handler.undecided_accepts.lock().unwrap().len(), 1, "{case}");
            }
        }
    });
}

/// A check that panics ends its own conversation without a reply. Later
/// logins by either method work, also the same user's.
#[test]
fn panicking_check_ends_only_its_conversation() {
    for_both_methods(|login| {
        let case = format!("{login:?}");
        let (server, verifier) = gated_server(4);
        let _gate = OpenOnDrop(Arc::clone(&verifier));
        let waiting = server.log_in(&server.slow, login);
        verifier.wait_started(1, PROMPT);

        verifier.open(true);
        assert_eq!(
            waiting.recv_timeout(PROMPT),
            Err(mpsc::RecvTimeoutError::Disconnected),
            "{case}: no reply"
        );
        server.assert_nothing_left(&case);

        verifier.open(false);
        for (user, other) in [
            (&server.fast, Login::EapTls),
            (&server.fast, Login::EapTeap),
            (&server.slow, login),
        ] {
            let done = server.log_in(user, other).recv_timeout(PROMPT);
            assert_eq!(done, Ok(Code::AccessAccept), "{case}, then {other:?}");
        }
        assert_eq!(verifier.started(), 2, "{case}");
        server.assert_nothing_left(&case);
    });
}

/// A server on one worker, and the OCSP responder its slow user's certificate
/// names, which takes the connection and does not answer. `verifier` makes the
/// verifier from the path of the CA file.
#[cfg(feature = "revocation")]
fn server_with_held_responder(
    verifier: impl FnOnce(&str) -> Arc<dyn ClientCertVerifier>,
) -> (Server, crate::test_pki::HeldResponder) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pki = gen_pki();
    let responder = crate::test_pki::HeldResponder::start();
    let slow_auth = client_cert_with(
        &pki,
        "usg slow device",
        vec![email_san(&slow_user())],
        vec![responder.extension()],
    );
    let verifier = verifier(&pki.ca_path);
    (Server::new(1, pki, slow_auth, verifier), responder)
}

/// The verifier the `eap` block builds, with an OCSP responder that takes the
/// connection and does not answer: a PAP login finishes on the only async
/// worker meanwhile. When the responder hangs up, the fail policy decides.
///
/// In a debug build this also shows that the fetch left the async context,
/// where `reqwest::blocking` would panic.
#[cfg(feature = "revocation")]
#[test]
fn slow_responder_end_to_end() {
    use crate::config::RevocationFailurePolicy::{FailClosed, FailOpen};
    use crate::test_pki::HeldResponder;

    let start = |on_error| {
        server_with_held_responder(|ca_path| {
            crate::client_verifier::build_client_verifier(
                ca_path,
                None,
                Some(&HeldResponder::config(on_error)),
            )
            .unwrap()
            .into_arc()
        })
    };
    let run = |login: Login, on_error, verdict: Code| {
        // The responder is dropped first, also by a failed assertion, so that
        // the server's runtime does not wait for the request.
        let (server, responder) = start(on_error);
        let waiting = server.log_in(&server.slow, login);
        responder.wait_asked();
        let done = server.log_in(&server.fast, Login::Pap);
        assert_eq!(
            done.recv_timeout(PROMPT),
            Ok(Code::AccessAccept),
            "PAP login while a {login:?} check waits for its responder"
        );
        assert!(waiting.try_recv().is_err(), "the check still waits");

        drop(responder);
        assert_eq!(
            waiting.recv_timeout(PROMPT),
            Ok(verdict),
            "{login:?}, {on_error:?}"
        );
        server.assert_nothing_left(&format!("{login:?}, {on_error:?}"));
    };
    std::thread::scope(|scope| {
        for login in [Login::EapTls, Login::EapTeap] {
            scope.spawn(move || run(login, FailClosed, Code::AccessReject));
            scope.spawn(move || run(login, FailOpen, Code::AccessAccept));
        }
    });
}

/// The verifier the `eap` block builds from `config`, with a gate the test
/// can fill and look into.
#[cfg(feature = "revocation")]
fn verifier_with_gate(
    ca_path: &str,
    config: &crate::config::RevocationConfig,
    gate: &Arc<crate::revocation_gate::RevocationGate>,
) -> Arc<dyn ClientCertVerifier> {
    let issuers = crate::tls_certs::load_cert_chain(ca_path).unwrap();
    let verifier = radius_proto::revocation::RevocationCheckingVerifier::with_webpki_verifier(
        config.to_proto(),
        radius_proto::eap::eap_tls::build_client_cert_verifier(ca_path).unwrap(),
    )
    .unwrap()
    .with_issuer_certificates(issuers.iter().map(|c| c.to_vec()).collect())
    .with_network_gate(gate.clone());
    Arc::new(verifier)
}

/// A login whose check finds the gate full is refused like one with a bad
/// certificate, also with `fail_open`: an Access-Challenge with the TLS alert
/// (RFC 9190 §2.1.4, RFC 9930 §3.9.2), then Access-Reject with EAP-Failure.
/// Once there is room, the same user's login succeeds.
///
/// The real verifier, with a gate the test can fill.
#[cfg(feature = "revocation")]
#[test]
fn login_at_the_bound_gets_an_alert_then_failure() {
    use crate::config::RevocationFailurePolicy::FailOpen;
    use crate::revocation_gate::RevocationGate;
    use crate::test_pki::HeldResponder;

    for_both_methods(|login| {
        let case = format!("{login:?}");
        let gate = Arc::new(RevocationGate::new("test"));
        let (server, responder) = server_with_held_responder(|ca_path| {
            verifier_with_gate(ca_path, &HeldResponder::config(FailOpen), &gate)
        });
        let (user, config) = &server.slow;

        let full = gate.fill();
        let mut peer = supplicant(user, config, login);
        let reply = converse(peer.as_mut(), user, login, |request| {
            let outcome = server.nas.send(&request).recv_timeout(PROMPT);
            outcome.expect("a reply at once").unwrap()
        })
        .expect("a reply to every request");
        assert_eq!(
            peer.received_alert(),
            Some(AlertDescription::CertificateUnknown),
            "{case}"
        );
        assert_eq!(reply.code, Code::AccessReject, "{case}");
        let eap = eap_from_radius_packet(&reply).unwrap().unwrap();
        assert_eq!(eap.code, EapCode::Failure, "{case}");
        server.assert_nothing_left(&case);

        drop(full);
        let waiting = server.log_in(&server.slow, login);
        responder.wait_asked();
        drop(responder);
        assert_eq!(
            waiting.recv_timeout(PROMPT),
            Ok(Code::AccessAccept),
            "{case}: login after the gate has room"
        );
        server.assert_nothing_left(&case);
    });
}

/// A server on one worker, and users whose certificates name one CRL, on a
/// server that does not answer before the test says so.
#[cfg(feature = "revocation")]
struct CrlLogins {
    // Dropped first, also by a failed assertion, so that the runtime does not
    // wait for the download.
    crl_server: crate::test_pki::HeldCrlServer,
    gate: Arc<crate::revocation_gate::RevocationGate>,
    users: Vec<User>,
    /// The certificates of `users`, then the slow user's.
    certificates: Vec<CertificateDer<'static>>,
    server: Server,
}

#[cfg(feature = "revocation")]
impl CrlLogins {
    /// `users` users, each with a certificate of its own.
    fn start(users: usize, on_error: crate::config::RevocationFailurePolicy) -> Self {
        use crate::test_pki::HeldCrlServer;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pki = gen_pki();
        let crl_server = HeldCrlServer::start();
        let certificate = |user: &str| {
            let names = vec![email_san(user)];
            client_cert_with(&pki, "usg device", names, vec![crl_server.extension()])
        };
        let mut certificates = Vec::new();
        let users = (0..users)
            .map(|n| {
                let user = user_identity(&format!("crl-{n}"));
                let auth = certificate(&user);
                certificates.push(auth.0.clone());
                let config = Supplicant::client_config(&pki, Some(auth), rustls::DEFAULT_VERSIONS);
                (user, config)
            })
            .collect();
        let gate = Arc::new(crate::revocation_gate::RevocationGate::new("test"));
        let verifier = verifier_with_gate(&pki.ca_path, &HeldCrlServer::config(on_error), &gate);
        let slow_auth = certificate(&slow_user());
        certificates.push(slow_auth.0.clone());
        Self {
            crl_server,
            gate,
            users,
            certificates,
            server: Server::new(1, pki, slow_auth, verifier),
        }
    }

    fn log_in(&self, user: usize) -> mpsc::Receiver<Code> {
        self.server.log_in(&self.users[user], Login::EapTls)
    }

    /// Wait until the gate has this many (requests, waiting checks).
    fn wait_taken(&self, taken: (usize, usize)) {
        let start = std::time::Instant::now();
        while self.gate.taken() != taken {
            assert!(
                start.elapsed() < PROMPT,
                "{:?} places are taken, not {taken:?}",
                self.gate.taken()
            );
            std::thread::yield_now();
        }
    }

    /// Answer the download, and later ones, with a CRL that revokes nothing.
    fn publish(&self) {
        self.publish_revoking(None);
    }

    /// [`Self::publish`], but the CRL lists this one of `certificates`.
    fn publish_revoking(&self, revoked: Option<usize>) {
        use rcgen::{
            CertificateRevocationListParams, KeyIdMethod, RevokedCertParams, SerialNumber,
            date_time_ymd,
        };

        let revoked = revoked.map(|n| {
            let (_, cert) = x509_parser::parse_x509_certificate(&self.certificates[n]).unwrap();
            RevokedCertParams {
                serial_number: SerialNumber::from(cert.serial.to_bytes_be()),
                revocation_time: date_time_ymd(2026, 1, 2),
                reason_code: None,
                invalidity_date: None,
            }
        });

        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2026, 1, 1),
            next_update: date_time_ymd(2099, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked.into_iter().collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.server._pki.ca_issuer)
        .unwrap();
        self.crl_server.answer(Some(crl.der().to_vec()));
    }

    /// Every one of `logins` ends with `code`, and leaves nothing behind.
    fn assert_all_end(&self, logins: Vec<mpsc::Receiver<Code>>, code: Code) {
        for login in logins {
            assert_eq!(login.recv_timeout(PROMPT), Ok(code));
        }
        assert_eq!(self.gate.taken(), (0, 0));
        self.server.assert_nothing_left("after the logins");
    }
}

/// More logins than may send requests, each with a certificate of its own,
/// need one CRL that is not cached: it is downloaded once, and all succeed.
/// They wait together on a server with one async worker, which meanwhile
/// finishes a PAP login.
#[cfg(feature = "revocation")]
#[test]
fn burst_of_logins_shares_one_crl_download() {
    use crate::config::RevocationFailurePolicy::FailClosed;

    const LOGINS: usize = 60;
    let test = CrlLogins::start(LOGINS, FailClosed);
    let logins: Vec<_> = (0..LOGINS).map(|user| test.log_in(user)).collect();
    test.wait_taken((1, LOGINS - 1));

    let pap = test.server.log_in(&test.server.fast, Login::Pap);
    assert_eq!(
        pap.recv_timeout(PROMPT),
        Ok(Code::AccessAccept),
        "PAP login while the others wait"
    );
    assert!(
        logins.iter().all(|login| login.try_recv().is_err()),
        "the checks still wait"
    );

    test.publish();
    test.assert_all_end(logins, Code::AccessAccept);
    assert_eq!(test.crl_server.requests(), 1);
}

/// EAP-TLS and EAP-TEAP logins wait for the same download. Each is judged by
/// its own certificate: the CRL revokes that of one EAP-TLS user, or of the
/// user of the EAP-TEAP logins, and only those are rejected, also with
/// `fail_open`.
#[cfg(feature = "revocation")]
#[test]
fn both_methods_share_a_download_and_not_its_verdict() {
    use crate::config::RevocationFailurePolicy::FailOpen;

    const TLS: usize = 4;
    const TEAP: usize = 4;
    // The slow user's certificate is the last one.
    for revoked in [0, TLS] {
        let test = CrlLogins::start(TLS, FailOpen);
        let tls: Vec<_> = (0..TLS).map(|user| test.log_in(user)).collect();
        let slow = &test.server.slow;
        let teap: Vec<_> = (0..TEAP)
            .map(|_| test.server.log_in(slow, Login::EapTeap))
            .collect();
        test.wait_taken((1, TLS + TEAP - 1));

        test.publish_revoking(Some(revoked));
        let expected = |certificate| {
            if certificate == revoked {
                Code::AccessReject
            } else {
                Code::AccessAccept
            }
        };
        for (user, login) in tls.into_iter().enumerate() {
            assert_eq!(login.recv_timeout(PROMPT), Ok(expected(user)), "EAP-TLS");
        }
        for login in teap {
            assert_eq!(login.recv_timeout(PROMPT), Ok(expected(TLS)), "EAP-TEAP");
        }
        assert_eq!(test.crl_server.requests(), 1);
        assert_eq!(test.gate.taken(), (0, 0));
        test.server.assert_nothing_left("after the logins");
    }
}

/// A download that fails ends every login that waits for it, as the fail
/// policy says. The next login downloads the CRL again and succeeds.
#[cfg(feature = "revocation")]
#[test]
fn failed_crl_download_ends_every_waiting_login() {
    use crate::config::RevocationFailurePolicy::{FailClosed, FailOpen};

    const LOGINS: usize = 10;
    for (on_error, code) in [
        (FailClosed, Code::AccessReject),
        (FailOpen, Code::AccessAccept),
    ] {
        let test = CrlLogins::start(LOGINS + 1, on_error);
        let logins = (0..LOGINS).map(|user| test.log_in(user)).collect();
        test.wait_taken((1, LOGINS - 1));
        test.crl_server.answer(None);
        test.assert_all_end(logins, code);
        assert_eq!(test.crl_server.requests(), 1, "{on_error:?}");

        test.publish();
        test.assert_all_end(vec![test.log_in(LOGINS)], Code::AccessAccept);
        assert_eq!(test.crl_server.requests(), 2, "{on_error:?}");
    }
}

/// One certificate takes its 8 places and no more: its next login is rejected
/// at once, also with `fail_open`, while another certificate's still waits for
/// the CRL. Its owner can log in again afterwards.
#[cfg(feature = "revocation")]
#[test]
fn one_certificate_takes_a_bounded_share_of_the_places() {
    use crate::config::RevocationFailurePolicy::FailOpen;
    use crate::revocation_gate::MAX_PER_CERTIFICATE;

    const COPIED: usize = 0;
    const ANOTHER: usize = 1;
    let test = CrlLogins::start(2, FailOpen);
    let mut logins: Vec<_> = (0..MAX_PER_CERTIFICATE)
        .map(|_| test.log_in(COPIED))
        .collect();
    test.wait_taken((1, MAX_PER_CERTIFICATE - 1));

    let refused = test.log_in(COPIED);
    assert_eq!(refused.recv_timeout(PROMPT), Ok(Code::AccessReject));
    logins.push(test.log_in(ANOTHER));
    test.wait_taken((1, MAX_PER_CERTIFICATE));

    test.publish();
    test.assert_all_end(logins, Code::AccessAccept);
    test.assert_all_end(vec![test.log_in(COPIED)], Code::AccessAccept);
    assert_eq!(test.crl_server.requests(), 1);
}

/// All 65 places that one CRL can take, one for the download and 64 for those
/// who wait, taken by 9 certificates: a login with another certificate is
/// rejected, also with `fail_open`, and succeeds once the CRL is there.
#[cfg(feature = "revocation")]
#[test]
fn login_beyond_the_waiting_places_is_rejected() {
    use crate::config::RevocationFailurePolicy::FailOpen;
    use crate::revocation_gate::{MAX_PER_CERTIFICATE, MAX_WAITING};

    const PLACES: usize = 1 + MAX_WAITING;
    const CERTIFICATES: usize = PLACES.div_ceil(MAX_PER_CERTIFICATE);
    assert_eq!(CERTIFICATES, 9);
    let test = CrlLogins::start(CERTIFICATES + 1, FailOpen);
    let logins = (0..PLACES)
        .map(|n| test.log_in(n / MAX_PER_CERTIFICATE))
        .collect();
    test.wait_taken((1, MAX_WAITING));

    let refused = test.log_in(CERTIFICATES);
    assert_eq!(refused.recv_timeout(PROMPT), Ok(Code::AccessReject));
    assert_eq!(test.gate.taken(), (1, MAX_WAITING));

    test.publish();
    test.assert_all_end(logins, Code::AccessAccept);
    test.assert_all_end(vec![test.log_in(CERTIFICATES)], Code::AccessAccept);
    assert_eq!(test.crl_server.requests(), 1);
}
