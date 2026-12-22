//! Re-checked TLS session resumption for EAP-TLS and EAP-TEAP.
//!
//! rustls resumes any session its store returns: it calls no certificate
//! verifier and checks no age. RFC 9190 §5.7 wants the authorization decision
//! made again on resumption, so the store itself makes it here:
//!
//! * **Check out.** [`ConversationSessions`] is one conversation's
//!   `StoresServerSessions`. A lookup *removes* the session from the shared
//!   [`EapSessionCache`], then checks its TLS version, its age, the outer
//!   identity (EAP-TLS) and the client chain with the configured verifier
//!   (path, validity, revocation). Any failure or doubt means "no session":
//!   the handshake is then a full one, whose verifier refuses the certificate
//!   with its TLS alert.
//! * **Hold.** A new session stays with the conversation. The shared cache
//!   never sees one that has not led to an Access-Accept (RFC 9427 §3).
//! * **Commit.** [`ConversationSessions::take_accepted`] yields what may be
//!   stored, and [`AcceptedSession::commit`] stores it, once the caller has
//!   decided to send the Access-Accept.
//!
//! There is one cache per EAP type (RFC 9427 §4, RFC 9190 §5.11). Secrets are
//! `Zeroizing`, in memory only, and never printed; neither are session IDs.
//! rustls's own copies of a value (its encoder's buffers, and the `Vec` it is
//! given back) are outside this module's control and are freed unwiped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::HandshakeKind;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::StoresServerSessions;
use rustls::server::danger::ClientCertVerifier;
use rustls::time_provider::TimeProvider;
use zeroize::Zeroizing;

use super::tls_identity_verifier::{PeerIdentityCheck, TlsIdentityRule};

/// Longest time a session may be resumed, counted from the original *full*
/// handshake; a resumption does not renew it. It bounds how long possession
/// of a session secret stands in for possession of the certificate's private
/// key (RFC 8446 §4.6.1), and lies below the 24 hours rustls advertises.
const MAX_SESSION_AGE: Duration = Duration::from_secs(8 * 3600);
/// Sessions per cache; the oldest is evicted first.
const MAX_SESSIONS: usize = 4096;
/// Sessions per [`Owner`].
const MAX_SESSIONS_PER_OWNER: usize = 4;
/// Largest encoded rustls session, which holds the client chain: room for
/// three ML-DSA-87 certificates.
const MAX_VALUE_LEN: usize = 32 * 1024;
/// Master secret of TLS 1.2 (RFC 5246 §8.1).
const TLS12_MASTER_SECRET_LEN: usize = 48;

/// Whether EAP-TEAP stores TLS 1.2 sessions. RFC 9930 §3.5 says that a server
/// which resumes one bypasses Phase 2 entirely, and this server always runs
/// Phase 2, so it does not agree to resume them. Over TLS 1.3 RFC 9427 §4 and
/// §5.1 allow Phase 2 after a resumption.
pub(crate) const TEAP_RESUMES_TLS12: bool = false;

/// Refusal codes for the log.
const VERSION_MISMATCH: &str = "version_mismatch";
const CLOCK_UNAVAILABLE: &str = "clock_unavailable";
const SESSION_EXPIRED: &str = "session_expired";
const NO_PEER_CERTIFICATE: &str = "no_peer_certificate";
const IDENTITY_MISMATCH: &str = "identity_mismatch";
const CERTIFICATE_REFUSED: &str = "certificate_refused";
const TOO_LARGE_TO_STORE: &str = "too_large_to_store";

/// A point in time on both clocks.
#[derive(Clone, Copy)]
struct Stamp {
    mono: Instant,
    wall: UnixTime,
}

impl Stamp {
    /// `None` without a wall clock.
    fn now(time: &dyn TimeProvider) -> Option<Self> {
        Some(Self {
            mono: Instant::now(),
            wall: time.current_time()?,
        })
    }

    /// Whether a session whose full handshake was at `self` may still be used
    /// at `now`. Both clocks must agree: the monotonic one defeats a wall
    /// clock set back, the wall clock covers a suspended host. A time before
    /// `self` on either clock refuses.
    fn is_fresh(&self, now: &Self) -> bool {
        let mono = now.mono.checked_duration_since(self.mono);
        let wall = now
            .wall
            .as_secs()
            .checked_sub(self.wall.as_secs())
            .map(Duration::from_secs);
        matches!((mono, wall), (Some(m), Some(w)) if m <= MAX_SESSION_AGE && w <= MAX_SESSION_AGE)
    }
}

/// Whom the per-owner limit counts a session against. Used for eviction only,
/// never for authorization.
#[derive(PartialEq, Eq)]
enum Owner {
    /// The end-entity certificate, DER.
    Certificate(CertificateDer<'static>),
    /// EAP-TEAP without a client certificate: the inner identity that
    /// authenticated.
    InnerIdentity(String),
}

/// One session that may be resumed.
struct StoredSession {
    /// rustls's encoding, which contains the master secret or PSK.
    value: Zeroizing<Vec<u8>>,
    tls13: bool,
    /// The verified client chain, end-entity first.
    chain: Option<Vec<CertificateDer<'static>>>,
    owner: Owner,
    /// The original full handshake.
    origin: Stamp,
}

/// The sessions of one EAP type, shared by the conversations of one
/// configuration. A poisoned lock counts as an empty cache.
pub(crate) struct EapSessionCache {
    entries: Mutex<HashMap<Vec<u8>, StoredSession>>,
}

impl std::fmt::Debug for EapSessionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EapSessionCache { .. }")
    }
}

impl EapSessionCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Check a session out: whatever happens to it next, no other
    /// conversation can use it.
    fn remove(&self, id: &[u8]) -> Option<StoredSession> {
        self.entries.lock().ok()?.remove(id)
    }

    /// Store `session`, dropping expired ones and, at a limit, the one with
    /// the oldest full handshake.
    fn insert(&self, id: Vec<u8>, session: StoredSession, now: &Stamp) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        entries.retain(|_, s| s.origin.is_fresh(now));
        entries.remove(&id);
        let same_owner = |s: &StoredSession| s.owner == session.owner;
        if entries.values().filter(|s| same_owner(s)).count() >= MAX_SESSIONS_PER_OWNER {
            Self::evict_oldest(&mut entries, same_owner);
        }
        if entries.len() >= MAX_SESSIONS {
            Self::evict_oldest(&mut entries, |_| true);
        }
        entries.insert(id, session);
    }

    fn evict_oldest(
        entries: &mut HashMap<Vec<u8>, StoredSession>,
        candidate: impl Fn(&StoredSession) -> bool,
    ) {
        let oldest = entries
            .iter()
            .filter(|(_, s)| candidate(s))
            .min_by_key(|(_, s)| s.origin.mono)
            .map(|(id, _)| id.clone());
        if let Some(id) = oldest {
            entries.remove(&id);
        }
    }

    /// Wipe the sessions past the age limit. Without a clock nothing is
    /// dropped, and nothing can be resumed either.
    pub(crate) fn purge_expired(&self, time: &dyn TimeProvider) {
        if let (Some(now), Ok(mut entries)) = (Stamp::now(time), self.entries.lock()) {
            entries.retain(|_, s| s.origin.is_fresh(&now));
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

/// What a conversation demands of a session before it resumes it.
pub(crate) struct ResumptionChecks {
    /// The configured verifier, not the identity-binding wrapper: the wrapper
    /// would record a reject reason for a handshake that goes on.
    pub(crate) verifier: Option<Arc<dyn ClientCertVerifier>>,
    /// EAP-TLS: the outer identity the certificate must name. `None` for
    /// EAP-TEAP, which binds the certificate to the inner identity in Phase 2.
    pub(crate) rule: Option<TlsIdentityRule>,
    /// A session without a client certificate may be stored and resumed.
    pub(crate) certless_ok: bool,
    /// TLS 1.2 sessions may be stored.
    pub(crate) tls12_ok: bool,
}

/// The session store of one conversation's `ServerConfig`. No lock is held
/// while the verifier runs, which may take a network timeout.
pub(crate) struct ConversationSessions {
    cache: Arc<EapSessionCache>,
    checks: ResumptionChecks,
    time: Arc<dyn TimeProvider>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// A known session has been examined: one re-check per conversation,
    /// however many the peer offers.
    checked: bool,
    /// The session rustls was allowed to resume.
    resumable: Option<Resumable>,
    /// The session this handshake created.
    pending: Option<Pending>,
    /// Static code of the last refusal, until read.
    refusal: Option<&'static str>,
}

/// What must be kept of a checked-out session.
enum Resumable {
    /// The PSK is spent (RFC 8446 Appendix C.4) and gone; a new ticket
    /// inherits this origin.
    Tls13 { origin: Stamp },
    /// The session itself, which goes back under the same ID.
    Tls12 { id: Vec<u8>, session: StoredSession },
}

struct Pending {
    id: Vec<u8>,
    value: Zeroizing<Vec<u8>>,
    header: ValueHeader,
    stored_at: Stamp,
}

impl std::fmt::Debug for ConversationSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // rustls prints the session store with the `ServerConfig`.
        f.write_str("ConversationSessions { .. }")
    }
}

impl ConversationSessions {
    pub(crate) fn new(
        cache: Arc<EapSessionCache>,
        checks: ResumptionChecks,
        time: Arc<dyn TimeProvider>,
    ) -> Self {
        Self {
            cache,
            checks,
            time,
            state: Mutex::new(State::default()),
        }
    }

    /// Check out session `id` and return its value if it may be resumed now.
    fn lookup(&self, id: &[u8], tls13: bool) -> Option<Vec<u8>> {
        if self.state.lock().ok()?.checked {
            return None;
        }
        // An unknown ID costs one map lookup and does not use up the check.
        let mut session = self.cache.remove(id)?;
        self.state.lock().ok()?.checked = true;

        if let Err(code) = self.recheck(&session, tls13) {
            self.refuse(code);
            return None;
        }
        let mut state = self.state.lock().ok()?;
        if tls13 {
            let value = std::mem::take(&mut *session.value);
            state.resumable = Some(Resumable::Tls13 {
                origin: session.origin,
            });
            Some(value)
        } else {
            let value = session.value.to_vec();
            state.resumable = Some(Resumable::Tls12 {
                id: id.to_vec(),
                session,
            });
            Some(value)
        }
    }

    /// The decision a full handshake would make about this peer, plus the age
    /// limit. `Ok` only if every check passed.
    fn recheck(&self, session: &StoredSession, tls13: bool) -> Result<(), &'static str> {
        if session.tls13 != tls13 {
            return Err(VERSION_MISMATCH);
        }
        let now = Stamp::now(&*self.time).ok_or(CLOCK_UNAVAILABLE)?;
        if !session.origin.is_fresh(&now) {
            return Err(SESSION_EXPIRED);
        }
        let Some(chain) = &session.chain else {
            return if self.checks.certless_ok {
                Ok(())
            } else {
                Err(NO_PEER_CERTIFICATE)
            };
        };
        let (end_entity, intermediates) = chain.split_first().ok_or(NO_PEER_CERTIFICATE)?;
        // RFC 9190 §5.7: the certificate must match the identity of THIS
        // conversation. Before the verifier, which may use the network; the
        // chain was verified when the session was made.
        if let Some(rule) = &self.checks.rule
            && !matches!(
                rule.check(end_entity.as_ref(), tls13),
                Ok(PeerIdentityCheck::Matched { .. })
            )
        {
            return Err(IDENTITY_MISMATCH);
        }
        let verifier = self.checks.verifier.as_ref().ok_or(CERTIFICATE_REFUSED)?;
        // Every error refuses, "inconclusive" ones included.
        verifier
            .verify_client_cert(end_entity, intermediates, now.wall)
            .map_err(|_| CERTIFICATE_REFUSED)?;
        Ok(())
    }

    fn refuse(&self, code: &'static str) {
        if let Ok(mut state) = self.state.lock() {
            state.refusal = Some(code);
        }
    }

    /// Hold a new session until the conversation is accepted. `false` (no
    /// TLS 1.3 ticket is sent) if it could never be resumed.
    fn hold(&self, id: Vec<u8>, value: Zeroizing<Vec<u8>>) -> bool {
        // rustls stores no session on a resumed TLS 1.2 handshake, so this
        // one is full and a checked-out TLS 1.2 session is of no more use.
        if let Ok(mut state) = self.state.lock()
            && matches!(state.resumable, Some(Resumable::Tls12 { .. }))
        {
            state.resumable = None;
        }
        let Some(header) = ValueHeader::parse(&value) else {
            return false;
        };
        if (!header.tls13 && !self.checks.tls12_ok)
            || (!header.has_client_chain && !self.checks.certless_ok)
        {
            return false;
        }
        if value.len() > MAX_VALUE_LEN {
            self.refuse(TOO_LARGE_TO_STORE);
            return false;
        }
        let Some(stored_at) = Stamp::now(&*self.time) else {
            self.refuse(CLOCK_UNAVAILABLE);
            return false;
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.pending = Some(Pending {
            id,
            value,
            header,
            stored_at,
        });
        true
    }

    /// The session to store for a completed handshake of `kind`, whose peer
    /// presented `chain`; `inner_identity` is the authenticated EAP-TEAP
    /// inner identity. Empties the conversation's slots, so a second call
    /// yields nothing. `None` on any inconsistency.
    ///
    /// | Kind | Version | Session | Age counted from |
    /// |---|---|---|---|
    /// | full | both | the new one | now |
    /// | resumed | 1.3 | the new one, never the spent PSK | the resumed one's origin |
    /// | resumed | 1.2 | the resumed one, same ID | its origin |
    pub(crate) fn take_accepted(
        &self,
        kind: Option<HandshakeKind>,
        tls13: bool,
        chain: Option<&[CertificateDer<'static>]>,
        inner_identity: Option<String>,
    ) -> Option<AcceptedSession> {
        let (resumable, pending) = {
            let mut state = self.state.lock().ok()?;
            (state.resumable.take(), state.pending.take())
        };
        let origin = match (kind?, resumable) {
            (HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest, _) => {
                pending.as_ref()?.stored_at
            }
            (HandshakeKind::Resumed, Some(Resumable::Tls13 { origin })) if tls13 => origin,
            (HandshakeKind::Resumed, Some(Resumable::Tls12 { id, session })) if !tls13 => {
                return Some(self.accepted(id, session));
            }
            (HandshakeKind::Resumed, _) => return None,
        };
        let pending = pending?;
        if pending.header.tls13 != tls13 || pending.header.has_client_chain != chain.is_some() {
            return None;
        }
        let owner = match chain {
            Some(chain) => Owner::Certificate(chain.first()?.clone()),
            None if self.checks.certless_ok => Owner::InnerIdentity(inner_identity?),
            None => return None,
        };
        let session = StoredSession {
            value: pending.value,
            tls13,
            chain: chain.map(<[_]>::to_vec),
            owner,
            origin,
        };
        Some(self.accepted(pending.id, session))
    }

    fn accepted(&self, id: Vec<u8>, session: StoredSession) -> AcceptedSession {
        AcceptedSession {
            cache: Arc::clone(&self.cache),
            time: Arc::clone(&self.time),
            id,
            session,
        }
    }

    /// Drop what the conversation holds: it failed.
    pub(crate) fn discard(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.resumable = None;
            state.pending = None;
        }
    }

    /// Why a session was not resumed, or not stored; once per refusal.
    pub(crate) fn take_refusal(&self) -> Option<&'static str> {
        self.state.lock().ok()?.refusal.take()
    }
}

impl StoresServerSessions for ConversationSessions {
    fn put(&self, id: Vec<u8>, value: Vec<u8>) -> bool {
        self.hold(id, Zeroizing::new(value))
    }

    /// rustls 0.23 calls `get` for a TLS 1.2 session ID only. The session is
    /// removed as in `take`: RFC 5246 §7.2 invalidates the session of a
    /// connection that fails, and a successful one stores it again.
    fn get(&self, id: &[u8]) -> Option<Vec<u8>> {
        self.lookup(id, false)
    }

    /// rustls 0.23 calls `take` for a TLS 1.3 PSK identity only, before it
    /// checks the binder.
    fn take(&self, id: &[u8]) -> Option<Vec<u8>> {
        self.lookup(id, true)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// The session of an authenticated conversation, not yet in the cache. The
/// caller [commits](Self::commit) it once it has decided to send the
/// Access-Accept, and drops it (which wipes it) in every other case, so that
/// no session of a conversation that ends in EAP-Failure can be resumed
/// (RFC 9427 §3).
pub struct AcceptedSession {
    cache: Arc<EapSessionCache>,
    time: Arc<dyn TimeProvider>,
    id: Vec<u8>,
    session: StoredSession,
}

impl std::fmt::Debug for AcceptedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AcceptedSession { .. }")
    }
}

impl AcceptedSession {
    /// Make the session resumable.
    pub fn commit(self) {
        if let Some(now) = Stamp::now(&*self.time) {
            self.cache.insert(self.id, self.session, &now);
        }
    }
}

/// The part of rustls's session encoding (`ServerSessionValue`) this module
/// depends on, because no API exposes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValueHeader {
    tls13: bool,
    has_client_chain: bool,
}

impl ValueHeader {
    /// Parse: SNI flag (1: u8 length and name follow), u16 version, u16
    /// cipher suite, u8 length and secret, Extended Master Secret flag,
    /// client-chain flag. `None`, which means "do not store", for anything
    /// but TLS 1.3, or TLS 1.2 with a 48-octet master secret and Extended
    /// Master Secret (RFC 7627 §5.3, §5.4: a session without it should not be
    /// resumed, nor its exporter used, which is where EAP keys come from).
    fn parse(value: &[u8]) -> Option<Self> {
        let rest = match value.split_first()? {
            (0, rest) => rest,
            (1, rest) => {
                let (len, rest) = rest.split_first()?;
                rest.get(usize::from(*len)..)?
            }
            _ => return None,
        };
        let (version, rest) = rest.split_first_chunk::<2>()?;
        let (_suite, rest) = rest.split_first_chunk::<2>()?;
        let (secret_len, rest) = rest.split_first()?;
        let secret_len = usize::from(*secret_len);
        let flags = rest.get(secret_len..)?;
        let (extended_ms, client_chain) = (*flags.first()?, *flags.get(1)?);
        let tls13 = match (version, secret_len, extended_ms) {
            ([0x03, 0x04], 1.., 0 | 1) => true,
            ([0x03, 0x03], TLS12_MASTER_SECRET_LEN, 1) => false,
            _ => return None,
        };
        let has_client_chain = match client_chain {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Self {
            tls13,
            has_client_chain,
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tls_identity_verifier::tests as tls;
    use super::*;
    use rustls::client::danger::HandshakeSignatureValid;
    use rustls::server::danger::ClientCertVerified;
    use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const TLS13: bool = true;
    const TLS12: bool = false;
    /// Offset of the client-chain flag in [`encoded`].
    const CHAIN_FLAG: usize = 1 + 2 + 2 + 1 + 48 + 1;
    const EMS_FLAG: usize = CHAIN_FLAG - 1;

    /// A wall clock a test sets; `None` when it is broken.
    #[derive(Debug)]
    pub(in crate::eap) struct TestClock(AtomicU64);

    impl TestClock {
        pub(in crate::eap) fn new() -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(UnixTime::now().as_secs())))
        }
        pub(in crate::eap) fn advance(&self, secs: u64) {
            self.0.fetch_add(secs, Ordering::SeqCst);
        }
        fn fail(&self) {
            self.0.store(0, Ordering::SeqCst);
        }
    }

    impl TimeProvider for TestClock {
        fn current_time(&self) -> Option<UnixTime> {
            let secs = self.0.load(Ordering::SeqCst);
            (secs != 0).then(|| UnixTime::since_unix_epoch(Duration::from_secs(secs)))
        }
    }

    type OnVerify = Box<dyn Fn(usize) -> Result<(), Error> + Send + Sync>;

    /// Counts its calls and answers with the closure, which gets the number
    /// of intermediates.
    struct FakeVerifier {
        calls: AtomicUsize,
        on_verify: OnVerify,
    }

    impl FakeVerifier {
        fn new(on_verify: OnVerify) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                on_verify,
            })
        }
        fn accepting() -> Arc<Self> {
            Self::new(Box::new(|_| Ok(())))
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl std::fmt::Debug for FakeVerifier {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FakeVerifier")
        }
    }

    impl ClientCertVerifier for FakeVerifier {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            (self.on_verify)(intermediates.len()).map(|()| ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(CertificateError::BadSignature.into())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(CertificateError::BadSignature.into())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            Vec::new()
        }
    }

    /// A value with rustls's header, a random secret and no SNI.
    fn encoded(tls13: bool, has_chain: bool) -> Vec<u8> {
        let mut value = vec![0, 3, if tls13 { 4 } else { 3 }, 0x13, 0x02, 48];
        value.extend((0..48).map(|_| rand::random::<u8>()));
        value.extend([1, u8::from(has_chain), 0, 0, 0]);
        value
    }

    fn chain(names: &[&str]) -> Vec<CertificateDer<'static>> {
        let der = |n: &&str| CertificateDer::from(n.as_bytes().to_vec());
        names.iter().map(der).collect()
    }

    /// One cache and what its conversations are built from.
    struct Fixture {
        cache: Arc<EapSessionCache>,
        clock: Arc<TestClock>,
        verifier: Arc<FakeVerifier>,
        certless_ok: bool,
    }

    impl Fixture {
        fn new(verifier: Arc<FakeVerifier>) -> Self {
            Self {
                cache: Arc::new(EapSessionCache::new()),
                clock: TestClock::new(),
                verifier,
                certless_ok: false,
            }
        }

        fn conversation_with(&self, rule: Option<TlsIdentityRule>) -> ConversationSessions {
            let checks = ResumptionChecks {
                verifier: Some(self.verifier.clone()),
                rule,
                certless_ok: self.certless_ok,
                tls12_ok: true,
            };
            ConversationSessions::new(self.cache.clone(), checks, self.clock.clone())
        }

        fn conversation(&self) -> ConversationSessions {
            self.conversation_with(None)
        }

        /// An accepted full handshake that stores session `id`.
        fn store(&self, id: &[u8], tls13: bool, chain: &[CertificateDer<'static>]) {
            let conversation = self.conversation();
            assert!(conversation.put(id.to_vec(), encoded(tls13, true)));
            conversation
                .take_accepted(Some(HandshakeKind::Full), tls13, Some(chain), None)
                .expect("a session to store")
                .commit();
            assert!(self.holds(id));
        }

        /// An accepted EAP-TEAP conversation without a client certificate.
        fn store_certless(&self, id: &[u8], inner: &str) {
            let conversation = self.conversation();
            assert!(conversation.put(id.to_vec(), encoded(TLS13, false)));
            conversation
                .take_accepted(
                    Some(HandshakeKind::Full),
                    TLS13,
                    None,
                    Some(inner.to_owned()),
                )
                .expect("a session to store")
                .commit();
        }

        fn holds(&self, id: &[u8]) -> bool {
            self.cache.entries.lock().unwrap().contains_key(id)
        }
    }

    fn look_up(conversation: &ConversationSessions, id: &[u8], tls13: bool) -> Option<Vec<u8>> {
        if tls13 {
            conversation.take(id)
        } else {
            conversation.get(id)
        }
    }

    #[test]
    fn age_limit_uses_monotonic_and_wall_clock() {
        let origin = Stamp {
            mono: Instant::now(),
            wall: UnixTime::now(),
        };
        let after = |mono: u64, wall: u64| Stamp {
            mono: origin.mono + Duration::from_secs(mono),
            wall: UnixTime::since_unix_epoch(Duration::from_secs(origin.wall.as_secs() + wall)),
        };
        let limit = 8 * 3600;
        for (mono, wall, fresh) in [
            (0, 0, true),
            (limit, limit, true),
            (limit + 1, 0, false),
            (0, limit + 1, false),
            (limit + 1, limit + 1, false),
        ] {
            assert_eq!(origin.is_fresh(&after(mono, wall)), fresh, "{mono} {wall}");
        }
    }

    #[test]
    fn clock_set_back_refuses() {
        let later = Stamp {
            mono: Instant::now(),
            wall: UnixTime::now(),
        };
        let wall_back = Stamp {
            mono: later.mono,
            wall: UnixTime::since_unix_epoch(Duration::from_secs(later.wall.as_secs() - 1)),
        };
        assert!(!later.is_fresh(&wall_back));
        let mono_ahead = Stamp {
            mono: later.mono + Duration::from_secs(1),
            wall: later.wall,
        };
        assert!(!mono_ahead.is_fresh(&later));
    }

    /// Checked out is gone, whether the session was resumed or refused.
    #[test]
    fn lookup_removes_entry_whatever_the_outcome() {
        for tls13 in [TLS13, TLS12] {
            for revoked in [false, true] {
                let fixture = Fixture::new(FakeVerifier::new(Box::new(move |_| {
                    if revoked {
                        Err(CertificateError::Revoked.into())
                    } else {
                        Ok(())
                    }
                })));
                fixture.store(b"id", tls13, &chain(&["leaf"]));
                let conversation = fixture.conversation();
                let found = look_up(&conversation, b"id", tls13);
                assert_eq!(found.is_some(), !revoked);
                let refusal = revoked.then_some(CERTIFICATE_REFUSED);
                assert_eq!(conversation.take_refusal(), refusal);
                assert_eq!(fixture.cache.len(), 0);
            }
        }
    }

    #[test]
    fn concurrent_lookup_has_one_winner() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"id", TLS13, &chain(&["leaf"]));
        let start = std::sync::Barrier::new(8);
        let winners = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let conversation = fixture.conversation();
                        start.wait();
                        conversation.take(b"id").is_some()
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum::<usize>()
        });
        assert_eq!(winners, 1);
        assert_eq!(fixture.verifier.calls(), 1);
    }

    #[test]
    fn only_first_known_session_is_checked() {
        let revoked = FakeVerifier::new(Box::new(|_| Err(CertificateError::Revoked.into())));
        let fixture = Fixture::new(revoked);
        fixture.store(b"one", TLS13, &chain(&["leaf"]));
        fixture.store(b"two", TLS13, &chain(&["leaf"]));
        let conversation = fixture.conversation();
        for unknown in [&b"x"[..], b"y", b""] {
            assert!(conversation.take(unknown).is_none());
        }
        assert_eq!(fixture.verifier.calls(), 0);
        assert_eq!(conversation.take_refusal(), None);
        assert!(conversation.take(b"one").is_none());
        assert!(conversation.take(b"two").is_none());
        assert_eq!(fixture.verifier.calls(), 1);
        assert!(fixture.holds(b"two"), "not even checked out");
    }

    #[test]
    fn identity_mismatch_skips_verifier() {
        let pki = tls::pki();
        let (cert, _) = tls::client_cert(&pki, "d", vec![tls::email_san(&tls::mailbox("owner"))]);
        for (local, matches) in [("owner", true), ("other", false)] {
            let fixture = Fixture::new(FakeVerifier::accepting());
            fixture.store(b"id", TLS13, std::slice::from_ref(&cert));
            let conversation = fixture.conversation_with(Some(tls::named(local)));
            assert_eq!(conversation.take(b"id").is_some(), matches);
            let refusal = (!matches).then_some(IDENTITY_MISMATCH);
            assert_eq!(conversation.take_refusal(), refusal);
            assert_eq!(fixture.verifier.calls(), usize::from(matches));
        }
    }

    /// The verifier may take a network timeout; both locks are free then.
    #[test]
    fn no_lock_held_during_verifier() {
        type Shared = (Arc<EapSessionCache>, Arc<ConversationSessions>);
        let shared: Arc<std::sync::OnceLock<Shared>> = Arc::default();
        let seen = shared.clone();
        let fixture = Fixture::new(FakeVerifier::new(Box::new(move |intermediates| {
            assert_eq!(intermediates, 1, "the rest of the chain is passed on");
            let (cache, conversation) = seen.get().unwrap();
            assert!(cache.entries.try_lock().is_ok());
            assert!(conversation.state.try_lock().is_ok());
            Ok(())
        })));
        fixture.store(b"id", TLS13, &chain(&["leaf", "issuer"]));
        let conversation = Arc::new(fixture.conversation());
        let both = (fixture.cache.clone(), conversation.clone());
        assert!(shared.set(both).is_ok());
        assert!(conversation.take(b"id").is_some());
        assert_eq!(fixture.verifier.calls(), 1);
    }

    #[test]
    fn missing_or_empty_chain_and_missing_verifier_refuse() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        let accept = |chain: Option<Vec<CertificateDer<'static>>>| {
            fixture.store(b"id", TLS13, &self::chain(&["leaf"]));
            let mut entries = fixture.cache.entries.lock().unwrap();
            entries.get_mut(&b"id"[..]).unwrap().chain = chain;
        };
        for bad in [None, Some(Vec::new())] {
            accept(bad);
            let conversation = fixture.conversation();
            assert!(conversation.take(b"id").is_none());
            assert_eq!(conversation.take_refusal(), Some(NO_PEER_CERTIFICATE));
        }
        accept(Some(chain(&["leaf"])));
        let checks = ResumptionChecks {
            verifier: None,
            rule: None,
            certless_ok: true,
            tls12_ok: true,
        };
        let conversation =
            ConversationSessions::new(fixture.cache.clone(), checks, fixture.clock.clone());
        assert!(conversation.take(b"id").is_none(), "no verifier");
    }

    #[test]
    fn missing_clock_refuses_and_does_not_store() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"id", TLS13, &chain(&["leaf"]));
        fixture.clock.fail();
        let conversation = fixture.conversation();
        assert!(conversation.take(b"id").is_none());
        assert_eq!(conversation.take_refusal(), Some(CLOCK_UNAVAILABLE));
        assert!(!conversation.put(b"new".to_vec(), encoded(TLS13, true)));
        assert_eq!(fixture.verifier.calls(), 0);
    }

    #[test]
    fn poisoned_locks_mean_no_session() {
        fn poison<T: Send>(lock: &Mutex<T>) {
            std::thread::scope(|scope| {
                let thread = scope.spawn(|| {
                    let _guard = lock.lock().unwrap();
                    panic!("poison the lock");
                });
                assert!(thread.join().is_err());
            });
        }
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"id", TLS13, &chain(&["leaf"]));
        let conversation = fixture.conversation();
        poison(&conversation.state);
        assert!(conversation.take(b"id").is_none());
        assert!(!conversation.put(b"new".to_vec(), encoded(TLS13, true)));

        poison(&fixture.cache.entries);
        let conversation = fixture.conversation();
        assert!(conversation.take(b"id").is_none());
        assert!(conversation.put(b"new".to_vec(), encoded(TLS13, true)));
        conversation
            .take_accepted(
                Some(HandshakeKind::Full),
                TLS13,
                Some(&chain(&["leaf"])),
                None,
            )
            .unwrap()
            .commit();
        fixture.cache.purge_expired(&*fixture.clock);
    }

    #[test]
    fn version_mismatch_refuses() {
        for stored in [TLS13, TLS12] {
            let fixture = Fixture::new(FakeVerifier::accepting());
            fixture.store(b"id", stored, &chain(&["leaf"]));
            let conversation = fixture.conversation();
            assert!(look_up(&conversation, b"id", !stored).is_none());
            assert_eq!(conversation.take_refusal(), Some(VERSION_MISMATCH));
            assert_eq!(fixture.cache.len(), 0);
        }
    }

    #[test]
    fn put_does_not_reach_shared_cache() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        let leaf = chain(&["leaf"]);
        let accepted = |c: &ConversationSessions| {
            c.take_accepted(Some(HandshakeKind::Full), TLS13, Some(&leaf), None)
        };
        let conversation = fixture.conversation();
        assert!(conversation.put(b"id".to_vec(), encoded(TLS13, true)));
        assert_eq!(fixture.cache.len(), 0);
        let session = accepted(&conversation).unwrap();
        assert!(accepted(&conversation).is_none(), "taken once");
        drop(session);
        assert_eq!(fixture.cache.len(), 0, "dropped, not stored");

        assert!(conversation.put(b"id".to_vec(), encoded(TLS13, true)));
        conversation.discard();
        assert!(accepted(&conversation).is_none(), "a failed conversation");
    }

    /// The commit table: what is stored for each kind of handshake, and that
    /// a spent TLS 1.3 PSK never is.
    #[test]
    fn commit_rule_per_handshake_kind() {
        let leaf = chain(&["leaf"]);
        let resumed = Some(HandshakeKind::Resumed);
        for tls13 in [TLS13, TLS12] {
            let fixture = Fixture::new(FakeVerifier::accepting());
            fixture.store(b"old", tls13, &leaf);
            let origin = fixture.cache.entries.lock().unwrap()[&b"old"[..]].origin;
            fixture.clock.advance(3600);
            let conversation = fixture.conversation();
            assert!(look_up(&conversation, b"old", tls13).is_some());
            if tls13 {
                assert!(conversation.put(b"new".to_vec(), encoded(TLS13, true)));
            }
            conversation
                .take_accepted(resumed, tls13, Some(&leaf), None)
                .unwrap()
                .commit();
            let id: &[u8] = if tls13 { b"new" } else { b"old" };
            let entries = fixture.cache.entries.lock().unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[id].origin.mono == origin.mono);
            assert_eq!(entries[id].origin.wall, origin.wall);
        }

        // Resumed over TLS 1.3, and the new ticket was refused.
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"old", TLS13, &leaf);
        let conversation = fixture.conversation();
        assert!(conversation.take(b"old").is_some());
        assert!(!conversation.put(b"new".to_vec(), vec![9]));
        let nothing = conversation.take_accepted(resumed, TLS13, Some(&leaf), None);
        assert!(nothing.is_none());
        assert_eq!(fixture.cache.len(), 0);

        // Inconsistent reports store nothing.
        let full = Some(HandshakeKind::Full);
        for (kind, tls13, chain) in [
            (resumed, TLS13, Some(&leaf[..])),
            (None, TLS13, Some(&leaf[..])),
            (full, TLS12, Some(&leaf[..])),
            (full, TLS13, None),
            (full, TLS13, Some(&[][..])),
        ] {
            let conversation = fixture.conversation();
            assert!(conversation.put(b"new".to_vec(), encoded(TLS13, true)));
            let nothing = conversation.take_accepted(kind, tls13, chain, None);
            assert!(nothing.is_none(), "{kind:?} {tls13}");
        }
    }

    /// A full TLS 1.2 handshake after a passed re-check drops the
    /// checked-out master secret at once.
    #[test]
    fn full_tls12_handshake_drops_checked_out_session() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"old", TLS12, &chain(&["leaf"]));
        let conversation = fixture.conversation();
        assert!(conversation.get(b"old").is_some());
        assert!(conversation.state.lock().unwrap().resumable.is_some());
        assert!(conversation.put(b"new".to_vec(), encoded(TLS12, true)));
        assert!(conversation.state.lock().unwrap().resumable.is_none());
    }

    #[test]
    fn oversized_value_not_stored() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        let conversation = fixture.conversation();
        let mut value = encoded(TLS13, true);
        value.resize(MAX_VALUE_LEN, 0);
        assert!(conversation.put(b"id".to_vec(), value.clone()));
        conversation.discard();
        value.push(0);
        assert!(!conversation.put(b"id".to_vec(), value));
        assert_eq!(conversation.take_refusal(), Some(TOO_LARGE_TO_STORE));
        assert!(conversation.state.lock().unwrap().pending.is_none());
    }

    fn session(owner: &str, mono: Instant) -> StoredSession {
        StoredSession {
            value: Zeroizing::new(encoded(TLS13, false)),
            tls13: true,
            chain: None,
            owner: Owner::InnerIdentity(owner.to_owned()),
            origin: Stamp {
                mono,
                wall: UnixTime::now(),
            },
        }
    }

    #[test]
    fn eviction_drops_oldest_origin() {
        let cache = EapSessionCache::new();
        let start = Instant::now();
        let at = |ms: usize| start + Duration::from_millis(ms as u64);
        let now = Stamp {
            mono: at(MAX_SESSIONS + 1),
            wall: UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 1)),
        };
        // Inserted out of order: the oldest origin is not the first insert.
        for i in (0..MAX_SESSIONS).rev() {
            let id = i.to_be_bytes().to_vec();
            cache.insert(id, session(&i.to_string(), at(i)), &now);
        }
        assert_eq!(cache.len(), MAX_SESSIONS);
        cache.insert(b"new".to_vec(), session("new", at(MAX_SESSIONS)), &now);
        assert_eq!(cache.len(), MAX_SESSIONS);
        assert!(cache.remove(&0usize.to_be_bytes()).is_none());
        assert!(cache.remove(&1usize.to_be_bytes()).is_some());
        assert!(cache.remove(b"new").is_some());
    }

    #[test]
    fn per_certificate_limit() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"other", TLS13, &chain(&["another leaf", "issuer"]));
        for i in 0..6u8 {
            fixture.store(&[i], TLS13, &chain(&["leaf", "issuer"]));
        }
        assert_eq!(fixture.cache.len(), 1 + MAX_SESSIONS_PER_OWNER);
        assert!(!fixture.holds(&[0]) && !fixture.holds(&[1]));
        assert!(fixture.holds(&[5]) && fixture.holds(b"other"));
    }

    #[test]
    fn teap_owner_limit_uses_inner_identity() {
        let mut fixture = Fixture::new(FakeVerifier::accepting());
        fixture.certless_ok = true;
        fixture.store_certless(b"other", "other");
        for i in 0..6u8 {
            fixture.store_certless(&[i], "busy");
        }
        assert_eq!(fixture.cache.len(), 1 + MAX_SESSIONS_PER_OWNER);
        assert!(fixture.holds(b"other"));
        assert!(fixture.conversation().take(b"other").is_some());
        assert_eq!(fixture.verifier.calls(), 0, "no certificate to verify");

        // Without an identity there is no owner, so nothing to store.
        let conversation = fixture.conversation();
        assert!(conversation.put(b"id".to_vec(), encoded(TLS13, false)));
        let full = Some(HandshakeKind::Full);
        assert!(
            conversation
                .take_accepted(full, TLS13, None, None)
                .is_none()
        );
    }

    #[test]
    fn purge_drops_expired() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"old", TLS13, &chain(&["leaf"]));
        fixture.clock.advance(8 * 3600);
        fixture.store(b"young", TLS13, &chain(&["leaf"]));
        fixture.cache.purge_expired(&*fixture.clock);
        assert_eq!(fixture.cache.len(), 2);
        fixture.clock.advance(1);
        fixture.cache.purge_expired(&*fixture.clock);
        assert!(!fixture.holds(b"old") && fixture.holds(b"young"));
    }

    #[test]
    fn debug_hides_ids_and_secrets() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        fixture.store(b"id", TLS13, &chain(&["leaf"]));
        let conversation = fixture.conversation();
        assert_eq!(format!("{conversation:?}"), "ConversationSessions { .. }");
        assert_eq!(format!("{:?}", fixture.cache), "EapSessionCache { .. }");
        assert!(conversation.put(b"id".to_vec(), encoded(TLS13, true)));
        let session = conversation.take_accepted(
            Some(HandshakeKind::Full),
            TLS13,
            Some(&chain(&["leaf"])),
            None,
        );
        assert_eq!(format!("{session:?}"), "Some(AcceptedSession { .. })");
    }

    /// Keeps what rustls stores.
    #[derive(Debug, Default)]
    struct Recorder(Mutex<Vec<Vec<u8>>>);

    impl StoresServerSessions for Recorder {
        fn put(&self, _: Vec<u8>, value: Vec<u8>) -> bool {
            self.0.lock().unwrap().push(value);
            true
        }
        fn get(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn take(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn can_cache(&self) -> bool {
            true
        }
    }

    /// Pins [`ValueHeader`] to the encoding of the rustls in use, from real
    /// handshakes: TLS 1.3 and 1.2, with a client certificate.
    #[test]
    fn value_header_layout_matches_rustls() {
        let pki = tls::pki();
        let user = tls::mailbox("layout");
        for (version, tls13) in [
            (&rustls::version::TLS13, true),
            (&rustls::version::TLS12, false),
        ] {
            let recorder = Arc::new(Recorder::default());
            let mut config = (**tls::template(&pki).base()).clone();
            config.session_storage = recorder.clone();
            config.send_tls13_tickets = 1;
            let cert = tls::client_cert(&pki, "device", vec![tls::email_san(&user)]);
            let auth = (cert.0.clone(), cert.1.clone_key());
            let client = tls::client_config(&pki, auth, &[version], &[]);
            tls::raw_handshake(&Arc::new(config), &client);

            let values = recorder.0.lock().unwrap();
            let [value] = &values[..] else {
                panic!("one session expected");
            };
            let header = ValueHeader {
                tls13,
                has_client_chain: true,
            };
            assert_eq!(ValueHeader::parse(value), Some(header));
            // The flag is followed by the chain: u24 length of the list, u24
            // length of the first certificate, the certificate.
            let at = value
                .windows(cert.0.len())
                .position(|w| w == cert.0.as_ref())
                .expect("the client certificate");
            let chain_flag = at - 7;
            assert_eq!(value[chain_flag], 1);
            let suite_secret_len = value[1] as usize + 6;
            let secret_end = suite_secret_len + 1 + value[suite_secret_len] as usize;
            assert_eq!(secret_end + 1, chain_flag, "EMS flag, then chain flag");
        }
    }

    #[test]
    fn tls12_without_ems_not_stored() {
        let fixture = Fixture::new(FakeVerifier::accepting());
        let conversation = fixture.conversation();
        let mut value = encoded(TLS12, true);
        assert!(conversation.put(b"id".to_vec(), value.clone()));
        conversation.discard();
        value[EMS_FLAG] = 0;
        assert!(!conversation.put(b"id".to_vec(), value));
        assert!(conversation.state.lock().unwrap().pending.is_none());
    }

    #[test]
    fn unknown_header_not_stored() {
        for tls13 in [TLS13, TLS12] {
            let good = encoded(tls13, true);
            assert!(ValueHeader::parse(&good).is_some());
            for len in 0..=CHAIN_FLAG {
                assert_eq!(ValueHeader::parse(&good[..len]), None, "{len}");
            }
            for (at, octet) in [
                (0, 2),
                (1, 2),
                (2, 2),
                (2, 5),
                (EMS_FLAG, 2),
                (CHAIN_FLAG, 2),
            ] {
                let mut bad = good.clone();
                bad[at] = octet;
                assert_eq!(ValueHeader::parse(&bad), None, "{at} {octet}");
            }
        }
        // A TLS 1.2 master secret has 48 octets.
        let mut short = encoded(TLS12, true);
        short[5] = 47;
        short.remove(6);
        assert_eq!(ValueHeader::parse(&short), None);
        // A name that runs past the end.
        assert_eq!(ValueHeader::parse(&[1, 200, 3, 4]), None);
    }
}
