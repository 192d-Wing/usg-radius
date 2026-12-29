//! EAP Authentication Handler
//!
//! This module provides authentication handlers for various EAP methods including
//! EAP-TLS, EAP-MD5, and potentially other methods in the future.
//!
//! The EAP handler integrates with the RADIUS server's AuthHandler trait and manages
//! multi-round EAP authentication sessions.

use radius_proto::eap::{
    EapCode, EapPacket, EapSession, EapSessionManager, EapState, EapType, EvictionReason,
    ResponseClaim,
};
use radius_proto::{Attribute, AttributeType, ErrorCause, Packet};
#[cfg(feature = "tls")]
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(feature = "tls")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use tracing::{debug, error, warn};
#[cfg(feature = "tls")]
use zeroize::Zeroizing;

use crate::server::{AuthHandler, AuthResult, EapReplyAuthorizer, PreparedEapReply};

#[cfg(feature = "tls")]
use radius_proto::eap::eap_teap::{
    BasicPasswordAuthHandler, EapTeapServer, PasswordLookup, TeapPacket,
};
#[cfg(feature = "tls")]
use radius_proto::eap::eap_tls::{
    AcceptedSession, EapTlsConfigTemplate, EapTlsPacket, EapTlsServer, NoMatchReason,
    OuterIdentity, PeerIdentity, TlsCertificateConfig, TlsFlags, TlsIdentityRule,
    classify_outer_identity, mailbox_realm,
};

use crate::log_escape::LogEscaped;
#[cfg(feature = "tls")]
use std::sync::Arc as StdArc;

/// Process-wide count of EAP sessions evicted for idling past the timeout
/// (exported as `radius_eap_sessions_evicted_total{reason="idle"}`).
pub static EAP_SESSIONS_EVICTED_IDLE: AtomicU64 = AtomicU64::new(0);
/// Process-wide count of EAP sessions evicted because the store was full
/// (exported as `radius_eap_sessions_evicted_total{reason="capacity"}`).
pub static EAP_SESSIONS_EVICTED_CAPACITY: AtomicU64 = AtomicU64::new(0);

/// Length in octets of the RADIUS State attribute that names an EAP
/// conversation: 128 bits from the operating system's CSPRNG, never derived
/// from the User-Name or the time, and far below the 253-octet attribute
/// limit (RFC 2865 §5.24, §5).
pub const STATE_LEN: usize = 16;

/// Marks State issued after EAP-TLS commitment so a late acknowledgment
/// can be discarded even after the conversation has been removed.
#[cfg(feature = "tls")]
const COMMITMENT_STATE_SUFFIX: u8 = 1;

/// Largest EAP-TLS / EAP-TEAP fragment the server sends, in bytes of
/// EAP-TLS Type-Data (RFC 5216 §2.1.5 / RFC 9930 §3.10), unless the NAS asks
/// for less with Framed-MTU. With the EAP header a full fragment is an EAP
/// packet of 1020 octets, the EAP MTU of RFC 3748 §3.1.
pub const DEFAULT_MAX_FRAGMENT_SIZE: usize =
    EapSession::DEFAULT_MAX_EAP_PACKET - EapSession::REQUEST_HEADER_LEN;

/// Smallest and largest Framed-MTU (RFC 2865 §5.12).
const FRAMED_MTU_RANGE: std::ops::RangeInclusive<u32> = 64..=65535;

/// What the IEEE 802.1X header takes of the Framed-MTU on IEEE 802.11 (RFC
/// 3580 §3.10): the EAP packet may be "as large as Framed-MTU minus four (4)
/// octets" (RFC 3579 §2.4). Subtracted for every NAS-Port-Type; that only
/// makes a packet smaller than it has to be.
const FRAMED_MTU_LINK_OVERHEAD: usize = 4;

/// A registered EAP-TLS / EAP-TEAP TLS configuration.
#[cfg(feature = "tls")]
struct TlsRealmConfig {
    server_config: StdArc<rustls::ServerConfig>,
    /// Entries registered with a template, whose base `server_config` then
    /// is: conversations may resume TLS sessions, re-checked by the
    /// template's client verifier. Each EAP-TLS conversation also gets a
    /// configuration whose verifier binds the certificate to its User-Name,
    /// so a mismatch ends the handshake with a TLS alert (RFC 5216 §2.1.3,
    /// RFC 9190 §2.1.4). `None` for raw `ServerConfig` registrations, which
    /// never resume.
    template: Option<StdArc<EapTlsConfigTemplate>>,
    /// The configuration requires a client certificate (`require_client_cert`).
    /// EAP-TLS, and EAP-TEAP for its Phase 1 certificate, then reject a
    /// completed handshake that carries none instead of skipping the identity
    /// binding.
    client_cert_required: bool,
    /// The method accepts an anonymous outer identity. EAP-TLS entries
    /// (RFC 9190 §2.1.8) authorize the certificate Peer-Id; only settable
    /// through [`EapAuthHandler::set_tls_allow_anonymous_identity`], which
    /// requires `client_cert_required`. `teap_` entries (RFC 9930 §2)
    /// authorize the inner method's identity; only settable through
    /// [`EapAuthHandler::set_teap_allow_anonymous_identity`].
    allow_anonymous_identity: bool,
}

/// Key prefix of EAP-TEAP entries in `tls_configs`; EAP-TLS entries are keyed
/// by the bare realm.
#[cfg(feature = "tls")]
const TEAP_KEY_PREFIX: &str = "teap_";

/// Interval between two purges of expired TLS sessions, which run on incoming
/// EAP packets.
#[cfg(feature = "tls")]
const TLS_SESSION_PURGE_INTERVAL_SECS: u64 = 60;

/// How long an accepted conversation's TLS session waits for
/// [`AuthHandler::accept_decided`], which `server.rs` calls while it answers
/// the same request. Only a caller that never reports its decision lets it
/// run out; the session is then dropped.
#[cfg(feature = "tls")]
const ACCEPT_DECISION_SECS: u64 = 60;

/// Most conversations that may wait for [`AuthHandler::accept_decided`]; the
/// session of a further one is not stored.
#[cfg(feature = "tls")]
const MAX_UNDECIDED_ACCEPTS: usize = 1024;

/// TLS sessions of accepted conversations by session ID.
#[cfg(feature = "tls")]
type UndecidedAccepts = HashMap<String, UndecidedAccept>;

#[cfg(feature = "tls")]
struct UndecidedAccept {
    /// Unix time it was added.
    added: u64,
    /// Request Authenticator of the request this handler accepted. The server
    /// reports CHAP and PAP Accepts too, and those may carry any State.
    authenticator: [u8; 16],
    session: AcceptedSession,
}

/// EAP-TEAP logins that failed in Phase 2, by session ID.
#[cfg(feature = "tls")]
type FailedLogins = HashMap<String, FailedLogin>;

/// A login that failed in EAP-TEAP Phase 2, see
/// [`AuthHandler::failure_record_due`]. It outlives the conversation, so that
/// an answer of the peer after an eviction is not recorded as another login.
#[cfg(feature = "tls")]
struct FailedLogin {
    /// Unix time of the last request that belonged to it.
    last_used: u64,
    /// Who the conversation belongs to ([`conversation_binding`]).
    binding: Vec<u8>,
    /// The server has been told to write the `auth_failure` record.
    recorded: bool,
}

/// Method state of the conversations that wait for their peer, by session ID.
///
/// A server is boxed before it can hold any key, so moving it out of the map
/// and back moves a pointer and leaves no unwiped copy of the MSK or EMSK.
#[cfg(feature = "tls")]
type MethodSessions<S> = RwLock<HashMap<String, Box<S>>>;

/// Most desired types of an EAP-Nak written to the log; the peer chooses how
/// many it sends, up to the size of the EAP packet.
#[cfg(feature = "tls")]
const NAK_TYPES_LOGGED: usize = 16;

/// Pick the registration a new conversation uses from `configs`: the entry
/// at `default_key` when present, otherwise the only entry for which
/// `of_kind` holds. With no default and several candidates the choice would
/// depend on `HashMap` iteration order (and carry another realm's
/// `client_cert_required` / `allow_anonymous_identity`), so it fails closed
/// instead. The User-Name realm is not consulted.
///
/// # Errors
///
/// A static reason for the log: no entry of the kind, or no default and
/// more than one candidate.
#[cfg(feature = "tls")]
fn select_realm_config<'a, V>(
    configs: &'a HashMap<String, V>,
    default_key: &str,
    of_kind: impl Fn(&str) -> bool,
) -> Result<&'a V, &'static str> {
    if let Some(config) = configs.get(default_key) {
        return Ok(config);
    }
    let mut candidates = configs.iter().filter(|(k, _)| of_kind(k));
    match (candidates.next(), candidates.next()) {
        (Some((_, config)), None) => Ok(config),
        (None, _) => Err("not_registered"),
        (Some(_), Some(_)) => Err("ambiguous_without_default"),
    }
}

/// EAP Authentication Handler
///
/// Manages EAP authentication sessions and delegates to method-specific handlers.
///
/// # Example
///
/// ```no_run
/// use radius_server::eap_auth::EapAuthHandler;
/// use radius_server::server::SimpleAuthHandler;
/// use std::sync::Arc;
///
/// // Create inner handler for credential verification
/// let mut inner = SimpleAuthHandler::new();
/// inner.add_user("alice", "password123");
///
/// // Create EAP handler
/// let eap_handler = EapAuthHandler::new(Arc::new(inner));
///
/// // EAP handler can now be used as AuthHandler for RADIUS server
/// ```
// Lock order: `session_manager`, then `tls_sessions` or `teap_sessions`
// (never both). `tls_configs` and `undecided_accepts` are held alone, except
// that the purge of expired TLS sessions locks the TLS session cache under
// `tls_configs`; nothing is locked under the cache.
//
// No lock is held while a TLS or TEAP server processes a message, because
// that can run the certificate verifier (which may wait for an OCSP responder
// or CRL server) and the password lookup. The request that claimed the
// Response takes the server out of its map and owns it meanwhile; `publish`
// puts it back.
pub struct EapAuthHandler {
    /// Session manager for tracking EAP authentication sessions. It alone
    /// decides whether a conversation is alive.
    session_manager: Arc<RwLock<EapSessionManager>>,

    /// Inner authentication handler for credential verification
    /// Used by EAP methods that require password validation (e.g., EAP-MD5)
    inner_handler: Arc<dyn AuthHandler>,

    /// EAP-TLS server configurations (if TLS feature is enabled)
    #[cfg(feature = "tls")]
    tls_configs: Arc<RwLock<HashMap<String, TlsRealmConfig>>>,

    /// Active EAP-TLS sessions (if TLS feature is enabled), except those a
    /// request is processing
    #[cfg(feature = "tls")]
    tls_sessions: Arc<MethodSessions<EapTlsServer>>,

    /// Active EAP-TEAP sessions (if TLS feature is enabled), except those a
    /// request is processing
    #[cfg(feature = "tls")]
    teap_sessions: Arc<MethodSessions<EapTeapServer>>,

    /// TLS sessions of conversations this handler accepted, until the server
    /// reports whether the Access-Accept is sent
    /// ([`AuthHandler::accept_decided`]). They outlive the conversation's
    /// other state, which [`ActiveConversation`] releases at once. A poisoned lock
    /// means no session is stored.
    #[cfg(feature = "tls")]
    undecided_accepts: Mutex<UndecidedAccepts>,
    #[cfg(feature = "tls")]
    prepared_replies: Mutex<HashMap<String, PreparedEapReply>>,

    /// Logins that failed in EAP-TEAP Phase 2: at most as many as there may be
    /// conversations, each for two idle timeouts after its last request.
    #[cfg(feature = "tls")]
    failed_logins: Mutex<FailedLogins>,

    /// Unix time of the last purge of expired TLS sessions.
    #[cfg(feature = "tls")]
    last_tls_session_purge: AtomicU64,

    /// Largest outbound EAP-TLS/TEAP fragment (see [`DEFAULT_MAX_FRAGMENT_SIZE`]).
    max_fragment_size: usize,

    /// Sessions this handler evicted for idling / for capacity.
    evicted_idle: AtomicU64,
    evicted_capacity: AtomicU64,

    /// Override of the per-conversation EAP-TEAP Phase 2 round bound
    /// (`None` = `EapTeapServer::MAX_PHASE2_ROUNDS`).
    #[cfg(feature = "tls")]
    teap_max_phase2_rounds: Option<u32>,
}

/// The conversation a request is working on. Dropping it ends the
/// conversation, also when a panic unwinds, unless [`Self::conclude`] was
/// given a Challenge: whatever stops the request, no conversation is left
/// behind that nobody can continue.
struct ActiveConversation<'a> {
    handler: &'a EapAuthHandler,
    session_id: String,
    ends: bool,
}

impl<'a> ActiveConversation<'a> {
    fn new(handler: &'a EapAuthHandler, session_id: String) -> Self {
        Self {
            handler,
            session_id,
            ends: true,
        }
    }

    /// Release the conversation's state unless `result` continues it.
    fn conclude(mut self, result: AuthResult) -> AuthResult {
        self.ends = !matches!(result, AuthResult::Challenge { .. });
        result
    }
}

impl Drop for ActiveConversation<'_> {
    fn drop(&mut self) {
        if self.ends {
            self.handler.end_session(&self.session_id);
        }
    }
}

impl EapAuthHandler {
    /// Create a new EAP authentication handler
    ///
    /// # Arguments
    ///
    /// * `inner_handler` - Handler for credential verification (used by password-based EAP methods)
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use radius_server::eap_auth::EapAuthHandler;
    /// # use radius_server::server::SimpleAuthHandler;
    /// # use std::sync::Arc;
    /// let inner = SimpleAuthHandler::new();
    /// let eap_handler = EapAuthHandler::new(Arc::new(inner));
    /// ```
    pub fn new(inner_handler: Arc<dyn AuthHandler>) -> Self {
        let mut manager = EapSessionManager::new();
        manager.set_idle_timeout_secs(EapSessionManager::DEFAULT_IDLE_TIMEOUT_SECS);
        manager.set_max_sessions(EapSessionManager::DEFAULT_MAX_SESSIONS);
        EapAuthHandler {
            session_manager: Arc::new(RwLock::new(manager)),
            inner_handler,
            #[cfg(feature = "tls")]
            tls_configs: Arc::new(RwLock::new(HashMap::new())),
            #[cfg(feature = "tls")]
            tls_sessions: Arc::new(RwLock::new(HashMap::new())),
            #[cfg(feature = "tls")]
            teap_sessions: Arc::new(RwLock::new(HashMap::new())),
            #[cfg(feature = "tls")]
            undecided_accepts: Mutex::new(HashMap::new()),
            #[cfg(feature = "tls")]
            prepared_replies: Mutex::new(HashMap::new()),
            #[cfg(feature = "tls")]
            failed_logins: Mutex::new(HashMap::new()),
            #[cfg(feature = "tls")]
            last_tls_session_purge: AtomicU64::new(0),
            max_fragment_size: DEFAULT_MAX_FRAGMENT_SIZE,
            evicted_idle: AtomicU64::new(0),
            evicted_capacity: AtomicU64::new(0),
            #[cfg(feature = "tls")]
            teap_max_phase2_rounds: None,
        }
    }

    /// Bound the number of Phase 2 messages a TEAP peer may send per
    /// conversation (default `EapTeapServer::MAX_PHASE2_ROUNDS`).
    #[cfg(feature = "tls")]
    pub fn set_teap_max_phase2_rounds(&mut self, rounds: u32) {
        self.teap_max_phase2_rounds = Some(rounds);
    }

    /// Bound the session store: evict a conversation after
    /// `idle_timeout_secs` without a packet from its peer, and keep at most
    /// `max_sessions` live conversations (least recently used evicted first).
    /// Zero values are raised to one.
    pub fn set_session_limits(&mut self, idle_timeout_secs: u64, max_sessions: usize) {
        let mut manager = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        manager.set_idle_timeout_secs(idle_timeout_secs.max(1));
        manager.set_max_sessions(max_sessions.max(1));
    }

    /// `(idle_timeout_secs, max_sessions)` currently enforced.
    pub fn session_limits(&self) -> (u64, usize) {
        let manager = self
            .session_manager
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        (manager.idle_timeout_secs(), manager.max_sessions())
    }

    /// Largest outbound EAP-TLS / EAP-TEAP fragment in bytes of Type-Data.
    /// Values below 16 are raised to 16 so a fragment can carry at least the
    /// flags, the TLS Message Length and some data. Applies to conversations
    /// that start later; a Framed-MTU from the NAS can only lower it.
    pub fn set_max_fragment_size(&mut self, size: usize) {
        self.max_fragment_size = size.max(16);
    }

    /// Number of live EAP conversations.
    pub fn active_session_count(&self) -> usize {
        self.session_manager
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .session_count()
    }

    /// `(idle, capacity)` eviction counts for this handler since start.
    pub fn eviction_counts(&self) -> (u64, u64) {
        (
            self.evicted_idle.load(Ordering::Relaxed),
            self.evicted_capacity.load(Ordering::Relaxed),
        )
    }

    /// Run the session reaper as of `now_secs` (Unix seconds): evicts every
    /// conversation idle past the timeout and, if the store is full, the
    /// least recently used ones, and drops their TLS/TEAP state. Called
    /// before every new conversation is created; exposed so operators'
    /// tooling and tests can trigger it. Returns the number of evicted
    /// conversations.
    pub fn reap_at(&self, now_secs: u64) -> usize {
        let evicted = {
            let mut manager = self
                .session_manager
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            manager.evict_at(now_secs)
        }; // session-manager lock released before touching the method maps
        self.drop_evicted(evicted)
    }

    /// Evict every conversation idle past the timeout as of `now_secs` and
    /// drop its TLS/TEAP state, without displacing any live conversation for
    /// capacity. Runs on every incoming EAP packet, before the packet's State
    /// is resolved, so the idle timeout is enforced even when no new
    /// conversation ever starts and an idle session can never be revived by
    /// a late packet. Returns the number of evicted conversations.
    ///
    /// Also wipes expired TLS sessions, at most once a minute.
    pub fn reap_idle_at(&self, now_secs: u64) -> usize {
        #[cfg(feature = "tls")]
        {
            self.purge_tls_sessions_at(now_secs);
            self.purge_failed_logins_at(now_secs);
        }
        let evicted = {
            let mut manager = self
                .session_manager
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            manager.evict_idle_at(now_secs)
        }; // session-manager lock released before touching the method maps
        self.drop_evicted(evicted)
    }

    /// Wipe TLS sessions that can no longer be used: those past the age limit
    /// (at most once per [`TLS_SESSION_PURGE_INTERVAL_SECS`]) and those whose
    /// Access-Accept was never decided.
    #[cfg(feature = "tls")]
    fn purge_tls_sessions_at(&self, now_secs: u64) {
        if let Ok(mut undecided) = self.undecided_accepts.lock() {
            Self::drop_overdue(&mut undecided, now_secs);
        }
        let last = self.last_tls_session_purge.load(Ordering::Relaxed);
        if now_secs.abs_diff(last) < TLS_SESSION_PURGE_INTERVAL_SECS
            || self
                .last_tls_session_purge
                .compare_exchange(last, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        if let Ok(configs) = self.tls_configs.read() {
            for template in configs.values().filter_map(|c| c.template.as_ref()) {
                template.purge_expired_sessions();
            }
        }
    }

    #[cfg(feature = "tls")]
    fn drop_overdue(undecided: &mut UndecidedAccepts, now_secs: u64) {
        undecided.retain(|_, a| now_secs.abs_diff(a.added) <= ACCEPT_DECISION_SECS);
    }

    /// Forget the failed logins that no request has named for two idle
    /// timeouts. A live conversation ends after one, so its login stays.
    #[cfg(feature = "tls")]
    fn purge_failed_logins_at(&self, now_secs: u64) {
        let keep_secs = self.session_limits().0.saturating_mul(2);
        self.failed_logins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, login| now_secs.abs_diff(login.last_used) <= keep_secs);
    }

    /// Log and remember the login if `teap_server` has failed it in Phase 2.
    #[cfg(feature = "tls")]
    fn note_phase2_failure(&self, teap_server: &EapTeapServer, username: &str, session_id: &str) {
        if teap_server.has_sent_failure() {
            self.prepared_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(session_id);
            log_teap_phase2_error(teap_server, username, session_id);
            self.remember_failed_login(session_id);
        }
    }

    /// Remember that the login of `session_id` failed in the protected exchange. Call
    /// it before the failure is published. If there is no room, the oldest
    /// entry goes, one that has its audit record if possible: should that peer
    /// still answer, its login gets a second record, which is better than none.
    #[cfg(feature = "tls")]
    fn remember_failed_login(&self, session_id: &str) {
        let (binding, max_logins) = {
            let manager = self
                .session_manager
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(session) = manager.get_session(session_id) else {
                // Evicted meanwhile: this request itself gets the reject.
                return;
            };
            (session.peer_binding.clone(), manager.max_sessions())
        };
        let mut logins = self
            .failed_logins
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if logins.len() >= max_logins {
            let oldest = logins
                .iter()
                .min_by_key(|(_, login)| (!login.recorded, login.last_used));
            if let Some(id) = oldest.map(|(id, _)| id.clone()) {
                logins.remove(&id);
            }
        }
        let login = FailedLogin {
            last_used: Self::now_secs(),
            binding,
            recorded: false,
        };
        logins.insert(session_id.to_owned(), login);
    }

    /// Whether the login that `state` names failed in Phase 2 and has no audit
    /// record yet; it counts as recorded from now on. `None` if there is no
    /// such login or it is not the sender's.
    #[cfg(feature = "tls")]
    fn claim_failure_record(&self, state: Option<&[u8]>, binding: &[u8]) -> Option<bool> {
        let session_id = Self::session_id_for_state(state)?;
        let mut logins = self
            .failed_logins
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let login = logins
            .get_mut(&session_id)
            .filter(|login| login.binding == binding)?;
        login.last_used = Self::now_secs();
        Some(!std::mem::replace(&mut login.recorded, true))
    }

    /// Keep the TLS session of the conversation `session_id`, which the
    /// request with `authenticator` completed with an Accept, until
    /// [`AuthHandler::accept_decided`]: the server may still reject it
    /// (policy, attribute lookup), and RFC 9427 §3 forbids resuming a session
    /// that ended in EAP-Failure. Call only after [`Self::complete_session`]
    /// allowed the Accept.
    #[cfg(feature = "tls")]
    fn hold_accepted_session(
        &self,
        session_id: &str,
        session: Option<AcceptedSession>,
        authenticator: &[u8; 16],
    ) {
        let (Some(session), Ok(mut undecided)) = (session, self.undecided_accepts.lock()) else {
            return;
        };
        let now_secs = Self::now_secs();
        Self::drop_overdue(&mut undecided, now_secs);
        if undecided.len() < MAX_UNDECIDED_ACCEPTS {
            let accept = UndecidedAccept {
                added: now_secs,
                authenticator: *authenticator,
                session,
            };
            undecided.insert(session_id.to_owned(), accept);
        }
    }

    /// Log why a TLS session was not resumed or not stored, if it was not:
    /// a static code, never the session ID or certificate data.
    #[cfg(feature = "tls")]
    fn log_resumption_refusal(session_id: &str, reason: Option<&'static str>) {
        if let Some(reason) = reason {
            debug!(session_id, reason, "EAP session not resumed or not stored");
        }
    }

    /// Tell the operator why a TLS 1.2 client was refused and what to change
    /// (RFC 7627 §5.4). The User-Name is left out: at this point the peer has
    /// proved nothing, and the client software is at fault, not the user.
    #[cfg(feature = "tls")]
    fn log_missing_ems(session_id: &str, method: &'static str) {
        warn!(
            session_id,
            method,
            reason = "extended_master_secret_missing",
            "TLS handshake refused: the client negotiates TLS 1.2 without the \
             Extended Master Secret extension (RFC 7627), which EAP key derivation \
             requires; update the client's TLS library or enable TLS 1.3 on it"
        );
    }

    /// Drop the method state of `evicted` sessions, count and log them.
    fn drop_evicted(&self, evicted: Vec<(String, EvictionReason)>) -> usize {
        if evicted.is_empty() {
            return 0;
        }
        let mut idle = 0u64;
        let mut capacity = 0u64;
        for (session_id, reason) in &evicted {
            match reason {
                EvictionReason::Idle => idle += 1,
                EvictionReason::Capacity => capacity += 1,
            }
            debug!(session_id, reason = ?reason, "EAP session evicted");
        }
        self.drop_method_state(evicted.iter().map(|(id, _)| id.as_str()));
        self.evicted_idle.fetch_add(idle, Ordering::Relaxed);
        self.evicted_capacity.fetch_add(capacity, Ordering::Relaxed);
        EAP_SESSIONS_EVICTED_IDLE.fetch_add(idle, Ordering::Relaxed);
        EAP_SESSIONS_EVICTED_CAPACITY.fetch_add(capacity, Ordering::Relaxed);
        debug!(
            idle,
            capacity,
            remaining = self.active_session_count(),
            "EAP session reaper ran"
        );
        evicted.len()
    }

    /// Drop the per-method (TLS / TEAP) state of the given sessions.
    ///
    /// Runs while a panic unwinds ([`ActiveConversation`]), where a second
    /// panic would abort the process, so a poisoned lock is recovered;
    /// removing entries is safe whatever the panic left.
    #[allow(unused_variables)]
    fn drop_method_state<'a>(&self, session_ids: impl Iterator<Item = &'a str>) {
        #[cfg(feature = "tls")]
        {
            let ids: Vec<&str> = session_ids.collect();
            {
                let mut prepared = self
                    .prepared_replies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for id in &ids {
                    prepared.remove(*id);
                }
            }
            {
                let mut tls_sessions = self
                    .tls_sessions
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                for id in &ids {
                    tls_sessions.remove(*id);
                }
            }
            let mut teap_sessions = self
                .teap_sessions
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            for id in &ids {
                teap_sessions.remove(*id);
            }
        }
    }

    /// Forget a conversation that reached a terminal outcome (Access-Accept
    /// or Access-Reject): its EAP session and TLS/TEAP state are released at
    /// once instead of lingering until the idle timeout. Recovers poisoned
    /// locks, see [`Self::drop_method_state`].
    fn end_session(&self, session_id: &str) {
        {
            let mut manager = self
                .session_manager
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            manager.remove_session(session_id);
        }
        self.drop_method_state(std::iter::once(session_id));
    }

    /// Let the conversation continue: put its method `server` into
    /// `sessions` and return the next EAP-Request, of Type `eap_type` with
    /// `data`. Marks the session as recently used. `None` (the caller
    /// rejects) when the conversation ended while the request was processed,
    /// by eviction for example: it is never revived. If its handshake failed
    /// meanwhile, the peer gets the EAP-Failure without the TLS alert that
    /// RFC 9190 §2.1.4 and RFC 9930 §3.9.2 ask for: an ended conversation
    /// gets no further EAP-Request.
    ///
    /// Both happen under the manager's write lock. Eviction takes the same
    /// lock to end a session and drops the method state afterwards, so no
    /// server stays in the map without its session. And a Response to the
    /// new Identifier (RFC 3748 §4.1), even a guessed one, can be claimed
    /// only once the server is there to process it, and the Request to send
    /// again if that Response is invalid.
    #[cfg(feature = "tls")]
    fn publish<S>(
        &self,
        sessions: &MethodSessions<S>,
        session_id: &str,
        server: Box<S>,
        eap_type: EapType,
        data: Vec<u8>,
    ) -> Option<EapPacket> {
        let mut manager = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(session) = manager.get_session_mut(session_id) else {
            debug!(
                session_id,
                "EAP conversation ended while its packet was processed; rejecting"
            );
            return None;
        };
        let mut sessions = sessions.write().unwrap_or_else(PoisonError::into_inner);
        sessions.insert(session_id.to_owned(), server);
        Some(session.next_request(eap_type, data))
    }

    /// End a conversation that authenticated its peer. Only `true` allows an
    /// Accept: `false` means that it had already ended (evicted while the
    /// request was processed), so the caller rejects.
    #[cfg(feature = "tls")]
    fn complete_session(&self, session_id: &str) -> bool {
        let completed = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_session(session_id)
            .is_some();
        if !completed {
            debug!(
                session_id,
                "EAP conversation ended before its Accept; rejecting"
            );
        }
        completed
    }

    /// Current Unix time in seconds.
    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Configure EAP-TLS for a specific realm or default
    ///
    /// # Arguments
    ///
    /// * `realm` - Realm identifier (use "" for default)
    /// * `cert_config` - TLS certificate configuration
    ///
    /// # Returns
    ///
    /// Result indicating success or error
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tls")]
    /// # {
    /// # use radius_server::eap_auth::EapAuthHandler;
    /// # use radius_server::server::SimpleAuthHandler;
    /// # use radius_proto::eap::eap_tls::TlsCertificateConfig;
    /// # use std::sync::Arc;
    /// # let inner = SimpleAuthHandler::new();
    /// let mut eap_handler = EapAuthHandler::new(Arc::new(inner));
    ///
    /// let tls_config = TlsCertificateConfig::simple(
    ///     "certs/server.pem".to_string(),
    ///     "certs/server-key.pem".to_string(),
    /// );
    ///
    /// eap_handler.configure_tls("", tls_config).unwrap();
    /// # }
    /// ```
    #[cfg(feature = "tls")]
    pub fn configure_tls(
        &mut self,
        realm: &str,
        cert_config: TlsCertificateConfig,
    ) -> Result<(), String> {
        if !cert_config.require_client_cert {
            return Err("EAP-TLS requires verified client certificates".into());
        }
        let ca_path = cert_config
            .ca_cert_path
            .as_deref()
            .ok_or("EAP-TLS requires a client CA")?;
        let verifier = radius_proto::eap::eap_tls::build_client_cert_verifier(ca_path)
            .map_err(|e| e.to_string())?;
        let template = EapTlsConfigTemplate::new_tls12(&cert_config, verifier)
            .map_err(|e| format!("Failed to build TLS config: {:?}", e))?;
        self.configure_tls_with_template(
            realm,
            StdArc::new(template),
            cert_config.require_client_cert,
        );
        Ok(())
    }

    /// Configure EAP-TLS for a realm from an [`EapTlsConfigTemplate`]
    /// (see [`build_eap_server_config`]), stating whether it requires client
    /// certificates.
    ///
    /// When the template has a client verifier, every conversation binds
    /// the certificate to its User-Name inside the handshake: a mismatch
    /// ends the handshake with a fatal `access_denied` TLS alert, sent to
    /// the peer before the EAP-Failure (RFC 5216 §2.1.3, RFC 9190 §2.1.4).
    /// The post-handshake binding still runs, as defence in depth.
    ///
    /// With a client verifier a TLS session can be resumed, for at most eight
    /// hours after its full handshake, when the verifier (chain, validity,
    /// revocation) and the binding to the new conversation's User-Name accept
    /// its certificate again ([`EapTlsServer::with_identity_binding`]).
    #[cfg(feature = "tls")]
    pub fn configure_tls_with_template(
        &mut self,
        realm: &str,
        template: StdArc<EapTlsConfigTemplate>,
        client_cert_required: bool,
    ) {
        let mut configs = self
            .tls_configs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        configs.insert(
            realm.to_string(),
            TlsRealmConfig {
                server_config: StdArc::clone(template.base()),
                template: Some(template),
                client_cert_required,
                allow_anonymous_identity: false,
            },
        );
    }

    /// Configure EAP-TLS for a realm from an already-built rustls `ServerConfig`
    /// (e.g. one whose client verifier checks revocation; see
    /// [`Self::configure_from_config`]).
    ///
    /// The client certificate is treated as optional: when the peer presents
    /// one it is bound to the User-Name, and when it presents none the
    /// conversation is server-authenticated only. Use
    /// [`Self::configure_tls_with_client_auth`] when the configuration
    /// requires client certificates.
    ///
    /// The binding runs after the handshake only: an identity reject gets
    /// no TLS alert. Use [`Self::configure_tls_with_template`] for the
    /// in-handshake binding.
    #[cfg(feature = "tls")]
    pub fn configure_tls_with_server_config(
        &mut self,
        realm: &str,
        server_config: StdArc<rustls::ServerConfig>,
    ) {
        self.configure_tls_with_client_auth(realm, server_config, false);
    }

    /// Configure EAP-TLS for a realm from an already-built rustls
    /// `ServerConfig`, stating whether it requires client certificates.
    ///
    /// Session resumption settings in `server_config` are ignored: every
    /// conversation is a full handshake ([`EapTlsServer::new`]). RFC 9427 §4
    /// requires resumption support; [`Self::configure_tls_with_template`]
    /// provides it.
    ///
    /// With `client_cert_required`, a conversation whose handshake completes
    /// without a peer certificate is rejected (`no_peer_certificate`) rather
    /// than accepted without an identity binding, whatever the verifier in
    /// `server_config` enforces.
    ///
    /// The binding runs after the handshake only: an identity reject gets
    /// no TLS alert. Use [`Self::configure_tls_with_template`] for the
    /// in-handshake binding.
    #[cfg(feature = "tls")]
    pub fn configure_tls_with_client_auth(
        &mut self,
        realm: &str,
        server_config: StdArc<rustls::ServerConfig>,
        client_cert_required: bool,
    ) {
        let mut configs = self
            .tls_configs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        configs.insert(
            realm.to_string(),
            TlsRealmConfig {
                server_config,
                template: None,
                client_cert_required,
                allow_anonymous_identity: false,
            },
        );
    }

    /// Allow (or disallow) an anonymous outer identity (`@realm`,
    /// `anonymous@realm`) on EAP-TLS conversations that use the TLS config
    /// registered for `realm` (RFC 9190 §2.1.8).
    ///
    /// When allowed, a TLS 1.3 conversation with an anonymous User-Name is
    /// authorized as the client certificate's single rfc822Name/UPN mailbox
    /// in the outer realm, which the server returns as User-Name in the
    /// Access-Accept. TLS 1.2 conversations with an anonymous identity are
    /// rejected. Named identities are unaffected.
    ///
    /// # Errors
    ///
    /// No EAP-TLS config is registered for `realm`; or `allow` is true and
    /// that config does not require client certificates (the Peer-Id comes
    /// from the certificate, so the anonymous path never runs server-only).
    #[cfg(feature = "tls")]
    pub fn set_tls_allow_anonymous_identity(
        &mut self,
        realm: &str,
        allow: bool,
    ) -> Result<(), String> {
        let mut configs = self
            .tls_configs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(config) = configs.get_mut(realm) else {
            return Err("no EAP-TLS configuration registered for this realm".to_string());
        };
        if allow && !config.client_cert_required {
            return Err(
                "anonymous identities require an EAP-TLS configuration that requires client certificates"
                    .to_string(),
            );
        }
        config.allow_anonymous_identity = allow;
        Ok(())
    }

    /// Configure EAP-TEAP for a realm from an already-built rustls `ServerConfig`.
    ///
    /// The Phase 1 client certificate is treated as optional: when the peer
    /// presents one it is bound to the inner identity. Use
    /// [`Self::configure_teap_with_client_auth`] when the configuration
    /// requires client certificates.
    #[cfg(feature = "tls")]
    pub fn configure_teap_with_server_config(
        &mut self,
        realm: &str,
        server_config: StdArc<rustls::ServerConfig>,
    ) {
        self.configure_teap_with_client_auth(realm, server_config, false);
    }

    /// Configure EAP-TEAP for a realm from an already-built rustls
    /// `ServerConfig`, stating whether the tunnel requires a client
    /// certificate.
    ///
    /// Session resumption settings in `server_config` are ignored: every
    /// Phase 1 is a full handshake ([`EapTlsServer::new`]). RFC 9930 §3.5
    /// requires resumption support; [`Self::configure_teap_with_template`]
    /// provides it.
    ///
    /// A Phase 1 client certificate, required or presented, must identify
    /// the inner (Phase 2) identity (RFC 5216 §5.2 rules, the EAP-TLS
    /// matcher); otherwise the server ends the tunnel with Result=Failure.
    /// With `client_cert_required`, a tunnel without a certificate fails
    /// (`no_peer_certificate`) rather than running server-authenticated,
    /// whatever the verifier in `server_config` enforces.
    #[cfg(feature = "tls")]
    pub fn configure_teap_with_client_auth(
        &mut self,
        realm: &str,
        server_config: StdArc<rustls::ServerConfig>,
        client_cert_required: bool,
    ) {
        let mut configs = self
            .tls_configs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        configs.insert(
            format!("teap_{}", realm),
            TlsRealmConfig {
                server_config,
                template: None,
                client_cert_required,
                allow_anonymous_identity: false,
            },
        );
    }

    /// Configure EAP-TEAP for a realm from an [`EapTlsConfigTemplate`],
    /// stating whether the tunnel requires a client certificate (as
    /// [`Self::configure_teap_with_client_auth`]).
    ///
    /// Phase 1 may resume a TLS 1.3 session of an earlier EAP-TEAP
    /// conversation once the template's verifier has accepted its client
    /// certificate again; Phase 2 always runs
    /// ([`EapTeapServer::with_template`]). An EAP-TLS session is never
    /// resumed, also when both methods share `template`.
    #[cfg(feature = "tls")]
    pub fn configure_teap_with_template(
        &mut self,
        realm: &str,
        template: StdArc<EapTlsConfigTemplate>,
        client_cert_required: bool,
    ) {
        let mut configs = self
            .tls_configs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        configs.insert(
            format!("{TEAP_KEY_PREFIX}{realm}"),
            TlsRealmConfig {
                server_config: StdArc::clone(template.base()),
                template: Some(template),
                client_cert_required,
                allow_anonymous_identity: false,
            },
        );
    }

    /// Allow (or disallow) an anonymous outer identity (`@realm`,
    /// `anonymous@realm`; RFC 7542 §2.4) on EAP-TEAP conversations that use
    /// the TEAP config registered for `realm`.
    ///
    /// RFC 9930 §2: the outer identity SHOULD be an anonymous NAI. When
    /// allowed, the conversation is authorized as the inner
    /// Basic-Password-Auth identity, which must be `local@<outer realm>`
    /// (RFC 9930 §4.2.6 code 1021, RFC 7542 §2.6) and is returned as
    /// User-Name in the Access-Accept. Named identities are unaffected.
    /// Unlike EAP-TLS this does not require client certificates: the
    /// authorized identity comes from Phase 2.
    ///
    /// # Errors
    ///
    /// No EAP-TEAP config is registered for `realm`.
    #[cfg(feature = "tls")]
    pub fn set_teap_allow_anonymous_identity(
        &mut self,
        realm: &str,
        allow: bool,
    ) -> Result<(), String> {
        let mut configs = self
            .tls_configs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(config) = configs.get_mut(&format!("teap_{realm}")) else {
            return Err("no EAP-TEAP configuration registered for this realm".to_string());
        };
        config.allow_anonymous_identity = allow;
        Ok(())
    }

    /// Configure EAP-TLS and/or EAP-TEAP (default realm) from the server's
    /// `eap` config block.
    ///
    /// Builds one [`EapTlsConfigTemplate`] from `eap.tls`: server certificate and
    /// key, a WebPKI client verifier over `ca_path` when `require_client_cert`
    /// is set, wrapped in CRL/OCSP revocation checking when `eap.tls.revocation`
    /// is present (see [`crate::client_verifier`]). The same template serves both
    /// methods, as in [`Self::configure_tls`] / [`Self::configure_teap`], unless
    /// `eap.teap_tls` gives the TEAP tunnel its own TLS configuration.
    /// With client certificates required the EAP-TLS handshake binds the
    /// certificate to the User-Name and an identity reject sends a TLS alert
    /// ([`Self::configure_tls_with_template`]); EAP-TEAP binds it in Phase 2
    /// ([`Self::configure_teap_with_template`]).
    #[cfg(feature = "tls")]
    pub fn configure_from_config(
        &mut self,
        eap_cfg: &crate::config::EapConfig,
    ) -> Result<(), String> {
        eap_cfg
            .validate_tls_peer_authentication()
            .map_err(|error| error.to_string())?;
        if eap_cfg.enable_teap {
            let template = Self::build_template(eap_cfg, &eap_cfg.tls)?;
            self.configure_teap_from_config(eap_cfg, &template)?;
        }
        if eap_cfg.enable_tls {
            let template = Self::build_eap_tls_profile(eap_cfg)?;
            self.configure_tls_with_template("", template, true);
            self.set_tls_allow_anonymous_identity("", eap_cfg.tls.allow_anonymous_identity)?;
        }
        self.set_session_limits(eap_cfg.session_idle_timeout_secs, eap_cfg.max_sessions);
        Ok(())
    }

    #[cfg(feature = "tls")]
    fn build_eap_tls_profile(
        eap: &crate::config::EapConfig,
    ) -> Result<StdArc<EapTlsConfigTemplate>, String> {
        let tls = &eap.tls;
        let ca = tls
            .ca_path
            .as_deref()
            .ok_or("eap.tls.ca_path is required")?;
        let verifier =
            crate::client_verifier::build_client_verifier(ca, None, tls.revocation.as_ref())
                .map_err(|error| error.to_string())?
                .into_arc();
        let identity = TlsCertificateConfig::new(
            tls.cert_path.clone(),
            tls.key_path.clone(),
            tls.ca_path.clone(),
            true,
        );
        let template = match &eap.server_status {
            None => EapTlsConfigTemplate::new_tls12(&identity, verifier),
            #[cfg(feature = "revocation")]
            Some(status) => EapTlsConfigTemplate::new_with_server_status(
                &identity,
                verifier,
                &status.issuer_path,
                &status.response_path,
            ),
            #[cfg(not(feature = "revocation"))]
            Some(_) => return Err("eap.server_status requires the revocation feature".into()),
        }
        .map_err(|error| error.to_string())?;
        Ok(StdArc::new(
            template.with_session_resumption(eap.tls_session_resumption),
        ))
    }

    /// The template of one TLS block, with `eap.tls_session_resumption`.
    #[cfg(feature = "tls")]
    fn build_template(
        eap_cfg: &crate::config::EapConfig,
        tls: &crate::config::EapTlsConfig,
    ) -> Result<StdArc<EapTlsConfigTemplate>, String> {
        let template = build_eap_server_config(tls)?;
        Ok(StdArc::new(
            template.with_session_resumption(eap_cfg.tls_session_resumption),
        ))
    }

    /// Register the default-realm EAP-TEAP config: `eap.teap_tls` when
    /// present, `eap.tls` (and its already built `tls_template`) otherwise.
    /// `require_client_cert` follows the block in use; the anonymous-identity
    /// option is read from `eap.teap_tls` only and is never inherited from
    /// `eap.tls`, whose option means EAP-TLS's certificate-derived Peer-Id.
    #[cfg(feature = "tls")]
    fn configure_teap_from_config(
        &mut self,
        eap_cfg: &crate::config::EapConfig,
        tls_template: &StdArc<EapTlsConfigTemplate>,
    ) -> Result<(), String> {
        let (template, require_client_cert, allow_anonymous) = match &eap_cfg.teap_tls {
            Some(teap_tls) => (
                Self::build_template(eap_cfg, teap_tls)?,
                teap_tls.require_client_cert,
                teap_tls.allow_anonymous_identity,
            ),
            None => (
                StdArc::clone(tls_template),
                eap_cfg.tls.require_client_cert,
                false,
            ),
        };
        self.configure_teap_with_template("", template, require_client_cert);
        self.set_teap_allow_anonymous_identity("", allow_anonymous)?;
        if eap_cfg.tls.allow_anonymous_identity && eap_cfg.teap_tls.is_none() {
            tracing::info!(
                "EAP-TEAP does not inherit eap.tls.allow_anonymous_identity; \
                 set eap.teap_tls.allow_anonymous_identity to allow anonymous outer identities on EAP-TEAP"
            );
        }
        Ok(())
    }

    /// Configure EAP-TEAP for a specific realm or default
    ///
    /// # Arguments
    ///
    /// * `realm` - Realm identifier (use "" for default)
    /// * `cert_config` - TLS certificate configuration (same as EAP-TLS)
    ///
    /// # Returns
    ///
    /// Result indicating success or error
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tls")]
    /// # {
    /// # use radius_server::eap_auth::EapAuthHandler;
    /// # use radius_server::server::SimpleAuthHandler;
    /// # use radius_proto::eap::eap_tls::TlsCertificateConfig;
    /// # use std::sync::Arc;
    /// # let inner = SimpleAuthHandler::new();
    /// let mut eap_handler = EapAuthHandler::new(Arc::new(inner));
    ///
    /// let tls_config = TlsCertificateConfig::simple(
    ///     "certs/server.pem".to_string(),
    ///     "certs/server-key.pem".to_string(),
    /// );
    ///
    /// // TEAP uses the same TLS configuration as EAP-TLS for Phase 1
    /// eap_handler.configure_teap("", tls_config).unwrap();
    /// # }
    /// ```
    #[cfg(feature = "tls")]
    pub fn configure_teap(
        &mut self,
        realm: &str,
        cert_config: TlsCertificateConfig,
    ) -> Result<(), String> {
        let template = EapTlsConfigTemplate::from_cert_config(&cert_config)
            .map_err(|e| format!("Failed to build TLS config: {:?}", e))?;
        self.configure_teap_with_template(realm, StdArc::new(template), false);
        Ok(())
    }

    /// The session ID a RADIUS State attribute names: the lowercase hex of
    /// the State's [`STATE_LEN`] octets. `None` for a missing State or one of
    /// any other length, which therefore never names a session.
    fn session_id_for_state(state: Option<&[u8]>) -> Option<String> {
        let state = state?;
        #[cfg(feature = "tls")]
        let state = if Self::is_commitment_state(Some(state)) {
            &state[..STATE_LEN]
        } else {
            state
        };
        if state.len() != STATE_LEN {
            return None;
        }
        Some(state.iter().map(|b| format!("{b:02x}")).collect())
    }

    #[cfg(feature = "tls")]
    fn is_commitment_state(state: Option<&[u8]>) -> bool {
        state.is_some_and(|state| {
            state.len() == STATE_LEN + 1 && state[STATE_LEN] == COMMITMENT_STATE_SUFFIX
        })
    }

    #[cfg(feature = "tls")]
    fn tls_is_committed(&self, id: &str) -> bool {
        self.tls_sessions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .is_some_and(|server| server.commitment_sent())
    }

    /// The State attribute value of session `session_id` (inverse of
    /// [`Self::session_id_for_state`]; session IDs are only ever created
    /// from State octets by [`Self::start_session`]).
    fn state_for(session_id: &str) -> Vec<u8> {
        (0..session_id.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(session_id.get(i..i + 2)?, 16).ok())
            .collect()
    }

    /// Resolve the session a RADIUS State attribute refers to, without
    /// changing its LRU position. `None` when there is no State or it names
    /// no live session (expired, evicted, finished or never ours).
    #[cfg(all(test, feature = "tls"))]
    fn resolve_session(&self, state: Option<&[u8]>) -> Option<String> {
        let session_id = Self::session_id_for_state(state)?;
        let manager = self
            .session_manager
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        manager.get_session(&session_id)?;
        Some(session_id)
    }

    /// Start a new conversation bound to `binding` (see
    /// [`conversation_binding`]) and return its session ID.
    ///
    /// The conversation is named by a fresh State of [`STATE_LEN`] octets
    /// from the operating system's CSPRNG, so the State reveals nothing about
    /// the user and cannot be predicted from earlier ones. `None` (the caller
    /// rejects) if the CSPRNG fails or the State collides with a live
    /// conversation, which is never replaced.
    fn start_session(&self, binding: Vec<u8>) -> Option<String> {
        use rand::TryRng;

        // Make room first: idle conversations go, then (if the store is
        // full) the least recently used one.
        self.reap_at(Self::now_secs());

        let mut state = [0u8; STATE_LEN];
        if let Err(e) = rand::rngs::SysRng.try_fill_bytes(&mut state) {
            error!(error = %e, "EAP: OS CSPRNG failed; cannot start a conversation");
            return None;
        }
        let session_id = Self::session_id_for_state(Some(&state))?;
        let mut manager = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if manager.get_session(&session_id).is_some() {
            error!("EAP: new State collides with a live conversation; refusing");
            return None;
        }
        let max_eap_packet = self
            .max_fragment_size
            .saturating_add(EapSession::REQUEST_HEADER_LEN);
        manager
            .create_session_with_limit(session_id.clone(), max_eap_packet)
            .peer_binding = binding;
        Some(session_id)
    }

    /// Keep the EAP packets of the conversation within the Framed-MTU of
    /// `request`, if it has one. RFC 3579 §2.4: the server "MUST NOT send any
    /// subsequent packet in this EAP conversation containing EAP-Message
    /// attributes whose values, when concatenated, exceed the length
    /// specified by the Framed-MTU value".
    ///
    /// Call only once the conversation is known to belong to the sender.
    fn apply_framed_mtu(&self, request: &Packet, session_id: &str) {
        // TODO(gap): fragments that are already queued are not split again, so
        // a NAS that first sends (or lowers) Framed-MTU in the middle of a
        // server message gets the rest of that message in the old size.
        let Some(framed_mtu) = framed_mtu(request) else {
            return;
        };
        if let Some(session) = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .get_session_mut(session_id)
        {
            session.limit_eap_packet(framed_mtu.saturating_sub(FRAMED_MTU_LINK_OVERHEAD));
        }
    }

    /// Largest EAP-TLS / EAP-TEAP Type-Data for the next message of the
    /// conversation. If the conversation has ended meanwhile the value does
    /// not matter: [`Self::publish`] then sends nothing.
    #[cfg(feature = "tls")]
    fn fragment_size(&self, session_id: &str) -> usize {
        self.session_manager
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get_session(session_id)
            .map_or(self.max_fragment_size, EapSession::max_type_data)
    }

    /// Handle EAP-Identity exchange.
    ///
    /// Decides which EAP method to propose to the peer based on what was
    /// configured: prefers EAP-TEAP when a TEAP TLS context exists, falls
    /// back to EAP-TLS, then EAP-MD5. The session-manager write lock is
    /// released before calling `start_eap_*` because those methods reacquire
    /// the same lock to bump the identifier counter — std::sync::RwLock is
    /// not reentrant.
    fn handle_identity(&self, username: &str, session_id: &str) -> AuthResult {
        // Pick the preferred method up-front so we can release the session
        // lock before calling start_eap_*.
        #[cfg(feature = "tls")]
        let preferred = {
            let configs = self
                .tls_configs
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if configs.keys().any(|k| k.starts_with("teap_")) {
                Some(EapType::Teap)
            } else if configs.contains_key("") {
                Some(EapType::Tls)
            } else {
                None
            }
        };
        #[cfg(not(feature = "tls"))]
        let preferred = Some(EapType::Md5Challenge);

        // Mutate session state, then drop the lock.
        {
            let mut manager = self
                .session_manager
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(session) = manager.get_session_mut(session_id) else {
                warn!(session_id, "handle_identity: session not found");
                return AuthResult::Reject;
            };
            session.identity = Some(username.to_string());
            let _ = session.transition(EapState::IdentityReceived);
            let _ = session.transition(EapState::MethodRequested);
            session.eap_method = preferred;
        } // session_manager write lock released here

        debug!(username = ?LogEscaped(username), session_id, method = ?preferred, "handle_identity dispatch");

        match preferred {
            #[cfg(feature = "tls")]
            Some(EapType::Teap) => self.start_eap_teap(username, session_id),
            #[cfg(feature = "tls")]
            Some(EapType::Tls) => self.start_eap_tls(username, session_id),
            #[cfg(not(feature = "tls"))]
            Some(EapType::Md5Challenge) => self.start_eap_md5(username, session_id),
            _ => {
                error!(
                    "handle_identity: no EAP method configured (configure_tls / configure_teap not called)"
                );
                AuthResult::Reject
            }
        }
    }

    /// How far the method of `session` has got.
    ///
    /// Takes the lock of the method's map. The caller holds the session
    /// manager's, which comes first, as in [`Self::publish`].
    #[cfg(feature = "tls")]
    fn method_progress(&self, session: &EapSession, session_id: &str) -> MethodProgress {
        // For each method: whether it was aborted, and whether it has
        // processed a Response of the peer.
        let method = match session.eap_method {
            Some(EapType::Teap) => self
                .teap_sessions
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(session_id)
                .map(|t| (t.is_aborted(), t.negotiated_version().is_some())),
            Some(EapType::Tls) => self
                .tls_sessions
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(session_id)
                .map(|t| (t.is_aborted(), t.has_peer_answered())),
            _ => None,
        };
        match method {
            Some((false, false)) => MethodProgress::Proposed,
            Some((false, true)) => MethodProgress::Running,
            // RFC 9190 §2.5: after a TLS alert only EAP-Failure follows,
            // whatever the handshake state says (a pipelined TLS 1.2
            // ClientHello+Certificate is refused while it is `Started`).
            Some((true, _)) | None => MethodProgress::Over,
        }
    }

    /// Whether a Response of Type `eap_type` (`None`: one this server does
    /// not know) may answer the outstanding Request of `session`. RFC 3748
    /// §4.1: its Type must match that of the Request or be a Nak, and no Nak
    /// may follow "an initial non-Nak Response". (An Expanded Nak answers only
    /// a Request of Type 254, §5.3.2, which this server never sends.) If the
    /// method is over, any Type may: the Response gets the Access-Reject that
    /// ends the conversation.
    #[cfg(feature = "tls")]
    fn type_allowed(
        &self,
        session: &EapSession,
        session_id: &str,
        eap_type: Option<EapType>,
    ) -> bool {
        eap_type == session.eap_method
            || match self.method_progress(session, session_id) {
                MethodProgress::Proposed => eap_type == Some(EapType::Nak),
                MethodProgress::Running => false,
                MethodProgress::Over => true,
            }
    }

    /// EAP-Nak (RFC 3748 §5.3.1): the peer declined the method proposed in
    /// our last Request and lists, in the Type-Data, the Types it would
    /// accept (a single 0 means none). Switch to the first listed method
    /// that is configured here and differs from the one declined, discarding
    /// the declined method's state, so a server with both EAP-TEAP and
    /// EAP-TLS enabled serves supplicants of either kind. A Nak is honoured
    /// only as the peer's first answer to a method proposal (no method data
    /// processed yet) and at most once per conversation; anything else ends
    /// the conversation with a Reject (fail closed). A Nak while the method
    /// runs does not get here, see [`Self::type_allowed`].
    #[cfg(feature = "tls")]
    fn handle_nak(&self, username: &str, session_id: &str, nak: &EapPacket) -> AuthResult {
        // The method just proposed, and whether it has processed any peer data.
        let (declined, method_started) = {
            let manager = self
                .session_manager
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(session) = manager.get_session(session_id) else {
                return AuthResult::Reject;
            };
            if session.attempt_count > 0 {
                warn!(
                    username = ?LogEscaped(username),
                    session_id, "EAP-Nak after a method was already renegotiated; rejecting"
                );
                return AuthResult::Reject;
            }
            let progress = self.method_progress(session, session_id);
            (session.eap_method, progress != MethodProgress::Proposed)
        };
        if method_started {
            warn!(
                username = ?LogEscaped(username),
                session_id,
                method = ?declined,
                "EAP-Nak after the method had started; rejecting"
            );
            return AuthResult::Reject;
        }

        let (tls_enabled, teap_enabled) = {
            let configs = self
                .tls_configs
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            (
                configs.contains_key(""),
                configs.keys().any(|k| k.starts_with("teap_")),
            )
        };
        let next = nak
            .data
            .iter()
            .filter_map(|t| EapType::from_u8(*t))
            .find(|t| match t {
                EapType::Tls => tls_enabled && declined != Some(EapType::Tls),
                EapType::Teap => teap_enabled && declined != Some(EapType::Teap),
                _ => false,
            });
        let Some(next) = next else {
            warn!(
                username = ?LogEscaped(username),
                session_id,
                declined = ?declined,
                desired = ?&nak.data[..nak.data.len().min(NAK_TYPES_LOGGED)],
                desired_len = nak.data.len(),
                "EAP-Nak: peer accepts no method configured here; rejecting"
            );
            return AuthResult::Reject;
        };

        // Discard the declined method's state and propose the next one.
        self.drop_method_state(std::iter::once(session_id));
        {
            let mut manager = self
                .session_manager
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(session) = manager.get_session_mut(session_id) else {
                return AuthResult::Reject;
            };
            session.attempt_count += 1;
            session.eap_method = Some(next);
        }
        debug!(
            username = ?LogEscaped(username),
            session_id,
            declined = ?declined,
            next = ?next,
            "EAP-Nak: switching method (RFC 3748 §5.3.1)"
        );
        match next {
            EapType::Tls => self.start_eap_tls(username, session_id),
            EapType::Teap => self.start_eap_teap(username, session_id),
            _ => AuthResult::Reject,
        }
    }

    /// Start EAP-MD5 Challenge authentication.
    ///
    /// Outer EAP-MD5 is not implemented in the server; this deliberately
    /// fails closed and rejects every attempt.
    #[allow(dead_code)]
    fn start_eap_md5(&self, _username: &str, _session_id: &str) -> AuthResult {
        AuthResult::Reject
    }

    /// Start EAP-TLS authentication
    #[cfg(feature = "tls")]
    fn start_eap_tls(&self, username: &str, session_id: &str) -> AuthResult {
        let configs = self
            .tls_configs
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        // Never an EAP-TEAP entry: its anonymous flag has TEAP semantics and
        // no client-certificate precondition (RFC 9190 §2.1.8 vs RFC 9930 §2).
        let config = match select_realm_config(&configs, "", |k| !k.starts_with(TEAP_KEY_PREFIX)) {
            Ok(config) => config,
            Err(reason) => {
                error!(session_id, reason, "start_eap_tls: no usable TLS config");
                return AuthResult::Reject;
            }
        };
        let client_cert_required = config.client_cert_required;
        let allow_anonymous_identity = config.allow_anonymous_identity;
        let template = config.template.clone();
        let server_config = StdArc::clone(&config.server_config);
        drop(configs);

        // RFC 5216 §5.2 / RFC 9190 §2.1.8: with a template, the handshake
        // itself binds the certificate to this User-Name, so a mismatch ends
        // it with a TLS alert (RFC 5216 §2.1.3, RFC 9190 §2.1.4).
        let tls_server = match template {
            Some(template) => EapTlsServer::with_identity_binding(
                &template,
                TlsIdentityRule::for_outer(username, allow_anonymous_identity),
                client_cert_required,
            ),
            None => Ok(EapTlsServer::new(server_config)),
        };
        let mut tls_server = match tls_server {
            Ok(tls_server) => Box::new(tls_server),
            Err(e) => {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "start_eap_tls: per-conversation TLS config failed");
                return AuthResult::Reject;
            }
        };
        tls_server.set_client_cert_required(client_cert_required);
        tls_server.set_allow_anonymous_identity(allow_anonymous_identity);
        if let Err(e) = tls_server.initialize_connection() {
            error!(session_id, error = ?LogEscaped(&e.to_string()), "start_eap_tls: initialize_connection failed");
            return AuthResult::Reject;
        }

        let start = EapTlsPacket::start().to_eap_data();
        let Some(eap_packet) = self.publish(
            &self.tls_sessions,
            session_id,
            tls_server,
            EapType::Tls,
            start,
        ) else {
            return AuthResult::Reject;
        };

        debug!(
            session_id,
            identifier = eap_packet.identifier,
            "start_eap_tls: sending EAP-TLS Start"
        );
        Self::tls_challenge(session_id, &eap_packet)
    }

    /// Start EAP-TEAP authentication
    #[cfg(feature = "tls")]
    fn start_eap_teap(&self, username: &str, session_id: &str) -> AuthResult {
        let Some(mut teap_server) = self.new_teap_server(username, session_id).map(Box::new) else {
            return AuthResult::Reject;
        };
        if let Some(rounds) = self.teap_max_phase2_rounds {
            teap_server.set_max_phase2_rounds(rounds);
        }
        if let Err(e) = teap_server.initialize_connection() {
            error!(session_id, error = ?LogEscaped(&e.to_string()), "start_eap_teap: initialize_connection failed");
            return AuthResult::Reject;
        }
        // Create the TEAP/Start packet (RFC 9930 §3.2: S bit, version 1).
        let start = TeapPacket::start().to_eap_data();
        let Some(eap_packet) = self.publish(
            &self.teap_sessions,
            session_id,
            teap_server,
            EapType::Teap,
            start,
        ) else {
            return AuthResult::Reject;
        };

        // Convert EAP packet to RADIUS attributes
        match radius_proto::eap::eap_to_radius_attributes(&eap_packet) {
            Ok(eap_attrs) => {
                debug!(
                    session_id,
                    identifier = eap_packet.identifier,
                    "start_eap_teap: sending EAP-TEAP Start"
                );
                AuthResult::Challenge {
                    message: None,
                    state: Self::state_for(session_id),
                    attributes: eap_attrs,
                }
            }
            Err(e) => {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "start_eap_teap: eap_to_radius_attributes failed");
                AuthResult::Reject
            }
        }
    }

    /// The EAP-TEAP server for a new conversation with outer identity
    /// `username`, from the default TEAP config, or the only one registered
    /// ([`select_realm_config`]); `None` when none is registered or several
    /// are registered without a default.
    ///
    /// The inner Basic-Password-Auth handler looks the password up for the
    /// inner username the peer sends, after the outer identity's rule
    /// admits it ([`TeapIdentityRule`]). A refused or unknown identity fails
    /// inside the tunnel exactly like a wrong password (no enumeration), and
    /// the password never sits in session memory during Phase 1.
    #[cfg(feature = "tls")]
    fn new_teap_server(&self, username: &str, session_id: &str) -> Option<EapTeapServer> {
        let configs = self
            .tls_configs
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        // TODO(gap): the User-Name realm does not select a `teap_<realm>`
        // entry (RFC 7542 §3); only the default, or a sole registration, is
        // used, and several realms without a default fail closed.
        let config = match select_realm_config(&configs, TEAP_KEY_PREFIX, |k| {
            k.starts_with(TEAP_KEY_PREFIX)
        }) {
            Ok(config) => config,
            Err(reason) => {
                error!(
                    session_id,
                    reason, "start_eap_teap: no usable TEAP TLS config"
                );
                return None;
            }
        };
        let rule = teap_identity_rule(username, config.allow_anonymous_identity);
        let inner_method = BasicPasswordAuthHandler::with_password_lookup(
            self.teap_password_lookup(rule, username, session_id),
        );
        let mut teap_server = match &config.template {
            Some(template) => EapTeapServer::with_template(
                template,
                Box::new(inner_method),
                config.client_cert_required,
            ),
            None => EapTeapServer::with_inner_method(
                StdArc::clone(&config.server_config),
                Box::new(inner_method),
            ),
        };
        teap_server.set_client_cert_required(config.client_cert_required);
        teap_server.set_allow_anonymous_identity(config.allow_anonymous_identity);
        Some(teap_server)
    }

    /// The Basic-Password-Auth password lookup for one conversation: admit
    /// the inner identity under `rule`, then fetch its password from the
    /// inner handler. Runs once, on the peer's Basic-Password-Auth-Resp.
    /// Refusals are logged with a static reason and the escaped outer
    /// User-Name only: never the inner identity (attacker-supplied here, and
    /// possibly the permanent identity an anonymous NAI hides).
    #[cfg(feature = "tls")]
    fn teap_password_lookup(
        &self,
        rule: TeapIdentityRule,
        outer: &str,
        session_id: &str,
    ) -> PasswordLookup {
        let inner_handler = Arc::clone(&self.inner_handler);
        let outer = outer.to_owned();
        let session_id = session_id.to_owned();
        Box::new(move |inner: &str| {
            if let Err(reason) = rule.admit(inner) {
                warn!(
                    session_id = %session_id,
                    reason,
                    username = ?LogEscaped(&outer),
                    "continue_eap_teap: inner identity refused"
                );
                return None;
            }
            // The password is moved, not copied, into the handler's
            // `Zeroizing` buffer.
            let password = inner_handler.get_user_password(inner);
            if password.is_none() {
                warn!(
                    session_id = %session_id,
                    username = ?LogEscaped(&outer),
                    "continue_eap_teap: inner handler has no password for this identity; \
                     Basic-Password-Auth will fail"
                );
            }
            password
        })
    }

    #[cfg(feature = "tls")]
    fn prepare_reply(
        &self,
        session_id: &str,
        username: &str,
        peer_id: Option<&str>,
        key_name: Option<Vec<u8>>,
        authorize: Option<&EapReplyAuthorizer<'_>>,
    ) -> bool {
        let Some(authorize) = authorize else {
            return true;
        };
        let Some(prepared) = authorize(peer_id.unwrap_or(username), peer_id, key_name) else {
            return false;
        };
        // Keep the decision only while its conversation is live. Hold the
        // manager read guard through insertion so the reaper cannot miss it.
        let manager = self
            .session_manager
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if manager.get_session(session_id).is_none() {
            return false;
        }
        self.prepared_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(session_id.to_owned(), prepared);
        true
    }

    /// Continue EAP-TLS authentication.
    ///
    /// Drives the TLS handshake one EAP round-trip at a time. The peer sends
    /// either (a) an EAP-TLS ACK — empty payload, signaling "ready for next
    /// fragment" — or (b) actual TLS data. We handle both by checking the
    /// per-session outgoing fragment queue first; only when it's drained do we
    /// feed the incoming bytes to rustls.
    #[cfg(feature = "tls")]
    fn continue_eap_tls(
        &self,
        username: &str,
        session_id: &str,
        eap_response: &EapPacket,
        authenticator: &[u8; 16],
        authorize: Option<&EapReplyAuthorizer<'_>>,
    ) -> AuthResult {
        // Taken out of the map, so that no lock is held while it runs.
        let checked_out = self
            .tls_sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session_id);
        let Some(mut tls_server) = checked_out else {
            error!(
                session_id,
                "continue_eap_tls: no TLS session (state expired?)"
            );
            return AuthResult::Reject;
        };

        // Hand the server back and get the next EAP-Request; `None` when the
        // conversation has ended meanwhile.
        let next_request = |server, packet: &EapTlsPacket| {
            let data = packet.to_eap_data();
            self.publish(&self.tls_sessions, session_id, server, EapType::Tls, data)
        };

        // 1) Peer-ACK path: still have queued fragments from a previous round.
        if tls_server.has_pending_fragments() {
            if !Self::may_send_next_fragment(username, session_id, &tls_server, eap_response) {
                return AuthResult::Reject;
            }
            let committed = tls_server.commitment_sent();
            let Some(frag) = tls_server.next_outgoing_fragment() else {
                error!(session_id, "continue_eap_tls: has_pending_fragments lied");
                return AuthResult::Reject;
            };
            let Some(request) = next_request(tls_server, &frag) else {
                return AuthResult::Reject;
            };
            debug!(
                session_id,
                identifier = request.identifier,
                "continue_eap_tls: sending next fragment"
            );
            return Self::tls_challenge_with_state(session_id, &request, committed);
        }

        // 1a) RFC 5216 §2.1.3 / RFC 9190 §2.5: the handshake failed and any
        // TLS alert has been delivered. Whatever the peer answers (an ACK,
        // more TLS, a restart), the conversation ends in EAP-Failure; the
        // Response is not parsed.
        if tls_server.is_aborted() {
            debug!(
                session_id,
                "continue_eap_tls: response after TLS alert; rejecting"
            );
            return AuthResult::Reject;
        }

        // 1b) RFC 9190 Section 2.5 protected success: once we have sent the
        // commitment message (a TLS 1.3 application-data 0x00), the peer's next
        // EAP-Response, if it is an empty EAP-TLS ACK, is the cue to send
        // EAP-Success; any other one ends the login.
        if tls_server.commitment_sent() && tls_server.is_handshake_complete() {
            if !Self::commitment_acknowledged(username, session_id, eap_response) {
                return AuthResult::Reject;
            }
            return self.finish_eap_tls_success(
                username,
                session_id,
                &mut tls_server,
                eap_response.identifier,
                authenticator,
            );
        }

        // 2) Otherwise: parse the inbound EAP-TLS packet and feed rustls.
        let tls_packet = match EapTlsPacket::from_eap_data(&eap_response.data) {
            Ok(p) => p,
            Err(e) => {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "continue_eap_tls: malformed EAP-TLS packet");
                return AuthResult::Reject;
            }
        };

        let processed = tls_server.process_client_message(&tls_packet);
        Self::log_resumption_refusal(session_id, tls_server.resumption_refusal());
        match processed {
            // Rustls produced outbound TLS data — queue it as fragments and
            // send the first one. Subsequent rounds will hit the ACK path.
            Ok(Some(response_data)) => {
                tls_server.queue_outgoing_tls(response_data, self.fragment_size(session_id));
                let Some(frag) = tls_server.next_outgoing_fragment() else {
                    error!(session_id, "continue_eap_tls: queue produced no fragments");
                    return AuthResult::Reject;
                };
                let Some(request) = next_request(tls_server, &frag) else {
                    return AuthResult::Reject;
                };
                debug!(
                    session_id,
                    identifier = request.identifier,
                    "continue_eap_tls: sending first fragment of new TLS message"
                );
                Self::tls_challenge(session_id, &request)
            }

            // No outbound handshake data. Either the handshake just
            // finished, or rustls is still waiting for more from the peer.
            Ok(None) => {
                // RFC 5216 §2.1.5: a Response with the M bit set is answered
                // with an EAP-Request of Type EAP-TLS carrying no data (flags
                // 0x00, no TLS Message Length), so the peer sends the next
                // fragment. The reassembler has already bounded the buffer.
                if tls_packet.flags.more_fragments() {
                    let ack =
                        EapTlsPacket::new(TlsFlags::new(false, false, false), None, Vec::new());
                    let Some(request) = next_request(tls_server, &ack) else {
                        return AuthResult::Reject;
                    };
                    debug!(
                        session_id,
                        identifier = request.identifier,
                        "continue_eap_tls: ACKing non-final peer fragment"
                    );
                    return Self::tls_challenge(session_id, &request);
                }

                if !tls_server.is_handshake_complete() {
                    // Mid-handshake with nothing to send back is wrong — peer
                    // sent us nothing we could act on.
                    warn!(
                        session_id,
                        "continue_eap_tls: no outbound TLS, handshake incomplete"
                    );
                    return AuthResult::Reject;
                }

                // RFC 5216 §5.2 / RFC 9190 §2.1.8, §2.2: bind the peer
                // certificate before the commitment and any key export.
                if !Self::bind_tls_peer_identity(&mut tls_server, username, session_id) {
                    return AuthResult::Reject;
                }

                // RFC 9190 §2.5: EAP-TLS over TLS 1.3 requires a protected
                // success indication — a TLS application-data record of a single
                // 0x00 octet — that the peer acknowledges before EAP-Success.
                // Peers (e.g. wpa_supplicant) derive no MSK without it, so the
                // 4-way handshake and the MS-MPPE keys would both be unusable.
                // Send it as its own EAP-Request; the peer's ACK is handled by
                // the commitment fast path above. TLS 1.2 (RFC 5216) has no
                // commitment message, so it succeeds immediately.
                //
                if tls_server.is_tls13() {
                    if !self.prepare_reply(
                        session_id,
                        username,
                        tls_server.authorized_identity(),
                        tls_server.session_id(),
                        authorize,
                    ) {
                        tls_server.deny_authorization();
                        self.remember_failed_login(session_id);
                        return self.send_eap_tls_alert(
                            session_id,
                            tls_server,
                            "authorization_denied",
                        );
                    }
                    let record = match tls_server.write_commitment_record() {
                        Ok(r) => r,
                        Err(e) => {
                            error!(session_id, error = ?LogEscaped(&e.to_string()), "continue_eap_tls: failed to build commitment message");
                            return AuthResult::Reject;
                        }
                    };
                    tls_server.queue_outgoing_tls(record, self.fragment_size(session_id));
                    let Some(frag) = tls_server.next_outgoing_fragment() else {
                        error!(
                            session_id,
                            "continue_eap_tls: commitment produced no fragment"
                        );
                        return AuthResult::Reject;
                    };
                    let Some(request) = next_request(tls_server, &frag) else {
                        return AuthResult::Reject;
                    };
                    debug!(
                        session_id,
                        identifier = request.identifier,
                        "continue_eap_tls: sending RFC 9190 commitment message"
                    );
                    return Self::tls_challenge_with_state(session_id, &request, true);
                }

                self.finish_eap_tls_success(
                    username,
                    session_id,
                    &mut tls_server,
                    eap_response.identifier,
                    authenticator,
                )
            }

            Err(e) => self.fail_eap_tls(username, session_id, tls_server, &e),
        }
    }

    /// End a login whose TLS processing failed with `error`: send the fatal
    /// alert rustls queued, if there is one, or reject at once.
    #[cfg(feature = "tls")]
    fn fail_eap_tls(
        &self,
        username: &str,
        session_id: &str,
        tls_server: Box<EapTlsServer>,
        error: &radius_proto::eap::EapError,
    ) -> AuthResult {
        let identity_reject = tls_server.identity_reject_reason();
        if let Some(reason) = identity_reject {
            Self::log_identity_reject(session_id, reason, username);
        } else if matches!(
            error,
            radius_proto::eap::EapError::ExtendedMasterSecretRequired
        ) {
            Self::log_missing_ems(session_id, "EAP-TLS");
        } else {
            error!(username = ?LogEscaped(username), session_id, error = ?LogEscaped(&error.to_string()), "continue_eap_tls: TLS processing error");
        }
        self.send_eap_tls_alert(
            session_id,
            tls_server,
            alert_log_value(identity_reject.is_some()),
        )
    }

    #[cfg(feature = "tls")]
    fn send_eap_tls_alert(
        &self,
        session_id: &str,
        mut tls_server: Box<EapTlsServer>,
        alert_kind: &'static str,
    ) -> AuthResult {
        // RFC 5216 §2.1.3 / RFC 9190 §2.1.4: deliver the fatal alert
        // rustls queued before the EAP-Failure. Without one (the
        // peer sent the alert, or the EAP-TLS packet itself was
        // invalid) reject at once.
        let Some(alert) = tls_server.take_fatal_alert() else {
            return AuthResult::Reject;
        };
        tls_server.queue_outgoing_tls(alert, self.fragment_size(session_id));
        let Some(frag) = tls_server.next_outgoing_fragment() else {
            error!(
                session_id,
                "continue_eap_tls: TLS alert produced no fragment"
            );
            return AuthResult::Reject;
        };
        // RFC 9190 §2.1.4, Figures 4 and 6: the peer's next Response, whatever it
        // holds, gets Access-Reject with EAP-Failure (the
        // `is_aborted` check in `continue_eap_tls`). A larger alert goes out through
        // the pending-fragment path. No keys exist.
        let data = frag.to_eap_data();
        let Some(request) = self.publish(
            &self.tls_sessions,
            session_id,
            tls_server,
            EapType::Tls,
            data,
        ) else {
            return AuthResult::Reject;
        };
        debug!(
            session_id,
            identifier = request.identifier,
            alert = alert_kind,
            "continue_eap_tls: sent TLS alert before EAP-Failure"
        );
        Self::tls_challenge(session_id, &request)
    }

    /// Whether `eap_response` lets the next fragment of the server's message
    /// go out. RFC 5216 §2.1.5: the peer acknowledges each fragment with an
    /// EAP-Response of Type EAP-TLS and no data. Data here is out of order (a
    /// TLS alert, for example) and ends the login, as in EAP-TEAP. If the
    /// message is this server's own fatal alert, the login has already failed
    /// and the peer gets all of it, whatever it answers.
    #[cfg(feature = "tls")]
    fn may_send_next_fragment(
        username: &str,
        session_id: &str,
        tls_server: &EapTlsServer,
        eap_response: &EapPacket,
    ) -> bool {
        if tls_server.is_aborted() {
            return true;
        }
        match EapTlsPacket::from_eap_data(&eap_response.data) {
            Ok(packet) if packet.is_acknowledgement() => return true,
            // Not given to rustls: the peer cannot have read the message that
            // this would answer. The first octet is the TLS content type
            // (21 is a plaintext alert).
            Ok(packet) => warn!(
                username = ?LogEscaped(username),
                session_id,
                tls_data_len = packet.tls_data.len(),
                tls_content_type = ?packet.tls_data.first(),
                more_fragments = packet.flags.more_fragments(),
                "continue_eap_tls: peer sent data while server fragments were pending; rejecting"
            ),
            Err(e) => warn!(
                username = ?LogEscaped(username),
                session_id,
                error = ?LogEscaped(&e.to_string()),
                "continue_eap_tls: malformed acknowledgement of a server fragment; rejecting"
            ),
        }
        false
    }

    /// Check the acknowledgment again after claiming the conversation.
    #[cfg(feature = "tls")]
    fn commitment_acknowledged(username: &str, session_id: &str, response: &EapPacket) -> bool {
        let acknowledged = EapTlsPacket::from_eap_data(&response.data)
            .is_ok_and(|packet| packet.is_acknowledgement());
        if !acknowledged {
            debug!(username = ?LogEscaped(username), session_id, "Invalid EAP-TLS commitment acknowledgment");
        }
        acknowledged
    }

    /// The Access-Challenge with the EAP-Request `request`.
    fn eap_challenge(
        session_id: &str,
        request: &EapPacket,
    ) -> Result<AuthResult, radius_proto::eap::EapError> {
        Ok(AuthResult::Challenge {
            message: None,
            state: Self::state_for(session_id),
            attributes: radius_proto::eap::eap_to_radius_attributes(request)?,
        })
    }

    /// [`Self::eap_challenge`] for an EAP-TLS Request, or Reject when it
    /// cannot be encoded.
    #[cfg(feature = "tls")]
    fn tls_challenge(session_id: &str, request: &EapPacket) -> AuthResult {
        Self::eap_challenge(session_id, request).unwrap_or_else(|e| {
            error!(session_id, error = ?LogEscaped(&e.to_string()), "EAP-TLS: eap_to_radius_attributes failed");
            AuthResult::Reject
        })
    }

    #[cfg(feature = "tls")]
    fn tls_challenge_with_state(
        session_id: &str,
        request: &EapPacket,
        committed: bool,
    ) -> AuthResult {
        let mut challenge = Self::tls_challenge(session_id, request);
        if committed && let AuthResult::Challenge { state, .. } = &mut challenge {
            state.push(COMMITMENT_STATE_SUFFIX);
        }
        challenge
    }

    /// The one log line of an EAP-TLS identity reject: a static reason code
    /// and the escaped User-Name, never a certificate identity.
    #[cfg(feature = "tls")]
    fn log_identity_reject(session_id: &str, reason: &str, username: &str) {
        warn!(
            session_id,
            reason,
            username = ?LogEscaped(username),
            "continue_eap_tls: peer identity verification failed"
        );
    }

    /// Bind the peer certificate to the outer identity once the EAP-TLS
    /// handshake has completed. Returns `true` only when the conversation
    /// may proceed to the commitment message and key export.
    ///
    /// RFC 5216 §5.2: bind the peer certificate to the User-Name
    /// (client-cert mode) before the RFC 9190 §2.5 commitment and
    /// before any key export, so a mismatch never releases an MSK.
    /// Only `Ok(Matched(_))` proceeds; every other outcome rejects.
    /// When the configuration requires a client certificate, a
    /// handshake that completed without one (a verifier or
    /// resumption regression) yields `NoMatch(NoPeerCertificate)`
    /// and rejects too: fail closed, never server-only. Without
    /// that requirement, a certificate-less peer is
    /// server-authenticated only, as configured.
    ///
    /// RFC 9190 §2.1.8: with anonymous identities allowed, an
    /// anonymous outer identity (`@realm`, `anonymous@realm`,
    /// RFC 7542 §2.4) is not bound to the User-Name; the
    /// certificate's single rfc822Name/UPN in that realm becomes
    /// the Peer-Id that is authorized instead (RFC 9190 §2.2).
    /// That path always requires a certificate and TLS 1.3. With
    /// the option off, an anonymous identity takes the named path
    /// and is rejected with `anonymous_identity_disabled`.
    /// No certificate identity is logged, only static codes.
    #[cfg(feature = "tls")]
    fn bind_tls_peer_identity(
        tls_server: &mut EapTlsServer,
        username: &str,
        session_id: &str,
    ) -> bool {
        // The same rule the in-handshake verifier applied (if any): defence
        // in depth.
        let rule = TlsIdentityRule::for_outer(username, tls_server.allow_anonymous_identity());
        let Some(outcome) = tls_server.bind_peer_identity(&rule) else {
            Self::log_identity_reject(session_id, "no_peer_certificate", username);
            return false;
        };
        let reason = match outcome {
            Ok(PeerIdentity::Matched(by)) => {
                debug!(
                    session_id,
                    matched_by = by.as_str(),
                    anonymous = rule.is_anonymous(),
                    "continue_eap_tls: peer identity verified"
                );
                return true;
            }
            Ok(PeerIdentity::NoMatch(r)) => r.as_str(),
            Err(e) => e.as_str(),
        };
        Self::log_identity_reject(session_id, reason, username);
        false
    }

    /// Build the EAP-Success Access-Accept for a completed EAP-TLS exchange.
    ///
    /// For TLS 1.3 this runs after the peer has acknowledged the RFC 9190 §2.5
    /// commitment message; for TLS 1.2 it runs as soon as the handshake
    /// completes. It extracts the MSK/EMSK (RFC 5216 §2.3 / RFC 9190 §2.3),
    /// wraps an EAP-Success whose Identifier echoes the peer's last
    /// EAP-Response (RFC 3748 §4.2), and attaches the EAP-Key-Name Session-Id
    /// (RFC 9190 §2.3 / RFC 4072 §3.2, TLS 1.3 only). The returned MSK is
    /// encrypted into MS-MPPE-Recv/Send-Key by the Access-Accept builder.
    #[cfg(feature = "tls")]
    fn finish_eap_tls_success(
        &self,
        username: &str,
        session_id: &str,
        tls_server: &mut EapTlsServer,
        last_eap_identifier: u8,
        authenticator: &[u8; 16],
    ) -> AuthResult {
        if tls_server.extract_keys().is_err() {
            error!(
                session_id,
                "finish_eap_tls_success: extract_keys failed after handshake"
            );
            return AuthResult::Reject;
        }
        if !self.complete_session(session_id) {
            return AuthResult::Reject;
        }
        // RFC 3748 §4.2: the EAP-Success Identifier matches the peer's last
        // EAP-Response (the commitment ACK for TLS 1.3).
        let success = EapPacket::success(last_eap_identifier);
        let mut attrs = match radius_proto::eap::eap_to_radius_attributes(&success) {
            Ok(a) => a,
            Err(e) => {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "finish_eap_tls_success: failed to wrap EAP-Success");
                return AuthResult::Reject;
            }
        };
        let Some(msk) = tls_server.get_msk().map(|k| Zeroizing::new(k.to_vec())) else {
            error!(
                session_id,
                "finish_eap_tls_success: MSK missing after extract_keys"
            );
            return AuthResult::Reject;
        };
        if let Some(session_id_bytes) = tls_server.session_id()
            && let Ok(a) = Attribute::new(AttributeType::EapKeyName as u8, session_id_bytes)
        {
            attrs.push(a);
        }
        debug!(
            session_id,
            username = ?LogEscaped(username),
            resumed = tls_server.is_resumed(),
            "continue_eap_tls: success (MSK + EAP-Key-Name emitted)"
        );
        self.hold_accepted_session(
            session_id,
            tls_server.take_accepted_session(),
            authenticator,
        );
        AuthResult::Accept {
            attributes: attrs,
            msk: Some(msk),
            // RFC 9190 §2.2: the Peer-Id bound on the anonymous path, which
            // the server authorizes and returns as User-Name. `None` on the
            // named path. It lives on this conversation's `EapTlsServer`
            // only, so it cannot leak across conversations.
            authorized_identity: tls_server.authorized_identity().map(str::to_owned),
        }
    }

    /// Conclude a completed EAP-TEAP conversation: Access-Accept with the
    /// MSK and the authorized identity, or Access-Reject.
    ///
    /// RFC 9930 §6.4: the MSK is present only when the inner method
    /// succeeded, the Phase 1 certificate binding passed or did not apply,
    /// the Crypto-Binding verified and the peer acknowledged Result=Success.
    /// A "complete" conversation without key material did not authenticate
    /// the peer.
    #[cfg(feature = "tls")]
    fn finish_eap_teap(
        &self,
        username: &str,
        session_id: &str,
        teap_server: &EapTeapServer,
        last_eap_identifier: u8,
        authenticator: &[u8; 16],
    ) -> AuthResult {
        let anonymous = matches!(
            teap_identity_rule(username, teap_server.allow_anonymous_identity()),
            TeapIdentityRule::Anonymous { .. }
        );
        log_teap_identity_binding(teap_server, username, session_id, anonymous);
        if !teap_server.is_authenticated() {
            warn!(
                session_id,
                username = ?LogEscaped(username),
                "continue_eap_teap: conversation complete without a verified crypto-binding"
            );
            return AuthResult::Reject;
        }
        // The identity decision comes before the MSK is derived, so a reject
        // path never materialises key material.
        let Some(authorized_identity) =
            Self::teap_authorized_identity(username, session_id, teap_server)
        else {
            return AuthResult::Reject;
        };
        let Some(msk) = teap_server.get_msk() else {
            // Unreachable: `is_authenticated` implies an MSK. Fail closed.
            return AuthResult::Reject;
        };
        let result = self.finish_eap_teap_success(
            username,
            session_id,
            msk,
            authorized_identity,
            last_eap_identifier,
            teap_server.is_resumed(),
        );
        if matches!(result, AuthResult::Accept { .. }) {
            self.hold_accepted_session(
                session_id,
                teap_server.take_accepted_session(),
                authenticator,
            );
        }
        result
    }

    /// The identity to authorize for a successful conversation: `Some(None)`
    /// for a named outer identity (the request's User-Name, which equals the
    /// inner identity), `Some(Some(inner))` for an anonymous one, `None` to
    /// reject. Re-applies the rule the password lookup applied (defence in
    /// depth; the User-Name is fixed for the conversation by the State
    /// binding, so both reads agree).
    #[cfg(feature = "tls")]
    fn teap_authorized_identity(
        username: &str,
        session_id: &str,
        teap_server: &EapTeapServer,
    ) -> Option<Option<String>> {
        let rule = teap_identity_rule(username, teap_server.allow_anonymous_identity());
        let outcome = match teap_server.authenticated_identity() {
            Some(inner) => rule.authorized_identity(&inner),
            None => Err(INNER_IDENTITY_MISSING),
        };
        match outcome {
            Ok(authorized) => Some(authorized),
            Err(reason) => {
                warn!(
                    session_id,
                    reason,
                    username = ?LogEscaped(username),
                    "continue_eap_teap: inner identity refused"
                );
                None
            }
        }
    }

    /// Build the EAP-Success Access-Accept for an authenticated EAP-TEAP
    /// conversation. `authorized_identity` is `Some` on the anonymous path:
    /// `server.rs` then authorizes, audits and returns that identity as the
    /// Access-Accept User-Name (RFC 2865 §5.1) instead of the outer one.
    #[cfg(feature = "tls")]
    fn finish_eap_teap_success(
        &self,
        username: &str,
        session_id: &str,
        msk: Zeroizing<Vec<u8>>,
        authorized_identity: Option<String>,
        last_eap_identifier: u8,
        resumed: bool,
    ) -> AuthResult {
        if !self.complete_session(session_id) {
            return AuthResult::Reject;
        }

        // RFC 3748 §4.2: the EAP-Success Identifier matches the peer's last
        // EAP-Response (its Result TLV acknowledgement).
        let success_packet = EapPacket::success(last_eap_identifier);
        match radius_proto::eap::eap_to_radius_attributes(&success_packet) {
            Ok(eap_attrs) => {
                debug!(
                    session_id,
                    username = ?LogEscaped(username),
                    identifier = last_eap_identifier,
                    resumed,
                    "continue_eap_teap: success (MSK emitted)"
                );
                AuthResult::Accept {
                    attributes: eap_attrs,
                    msk: Some(msk),
                    authorized_identity,
                }
            }
            Err(e) => {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "continue_eap_teap: failed to wrap EAP-Success");
                AuthResult::Reject
            }
        }
    }

    /// Continue EAP-TEAP authentication (RFC 9930).
    ///
    /// Same shape as [`Self::continue_eap_tls`]: the peer's packet is either
    /// an ACK for a server fragment still queued from the previous round
    /// (send the next one), a fragment of a larger message (ACK it and wait,
    /// RFC 9930 §3.10), or a complete message for the TEAP state machine
    /// (Phase 1 handshake data or Phase 2 encrypted TLVs). Every outbound
    /// TLS message, in either phase, is fragmented to the EAP MTU.
    #[cfg(feature = "tls")]
    fn continue_eap_teap(
        &self,
        username: &str,
        session_id: &str,
        eap_response: &EapPacket,
        authenticator: &[u8; 16],
        authorize: Option<&EapReplyAuthorizer<'_>>,
    ) -> AuthResult {
        // Taken out of the map, so that no lock is held while it runs.
        let checked_out = self
            .teap_sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session_id);
        let Some(mut teap_server) = checked_out else {
            error!(
                session_id,
                "continue_eap_teap: no TEAP session (state expired?)"
            );
            return AuthResult::Reject;
        };

        let next_request = |server, packet: &TeapPacket| {
            let data = packet.to_eap_data();
            self.publish(&self.teap_sessions, session_id, server, EapType::Teap, data)
        };
        let make_challenge = |request: &EapPacket| {
            Self::eap_challenge(session_id, request).unwrap_or_else(|e| {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "continue_eap_teap: eap_to_radius_attributes failed");
                AuthResult::Reject
            })
        };

        // 0) RFC 9930 §3.9.2: the Phase 1 handshake failed and its TLS alert
        // has been delivered. Whatever the peer answers, unparsed, the
        // conversation ends in EAP-Failure.
        if teap_server.is_aborted() && !teap_server.has_pending_fragments() {
            debug!(
                session_id,
                "continue_eap_teap: response after TLS alert; rejecting"
            );
            return AuthResult::Reject;
        }

        let teap_packet = match TeapPacket::from_eap_data(&eap_response.data) {
            Ok(p) => p,
            Err(e) => {
                error!(session_id, error = ?LogEscaped(&e.to_string()), "continue_eap_teap: malformed EAP-TEAP packet");
                return AuthResult::Reject;
            }
        };

        // 1) Peer-ACK path: server fragments queued from the previous round.
        if teap_server.has_pending_fragments() {
            if !teap_packet.tls.tls_data.is_empty() || teap_packet.tls.flags.more_fragments() {
                // The peer may only acknowledge while we are mid-message
                // (RFC 9930 §3.10); data here is out of order. Fail closed.
                warn!(
                    session_id,
                    "continue_eap_teap: peer sent data while server fragments were pending"
                );
                return AuthResult::Reject;
            }
            let Some(frag) = teap_server.next_outgoing_fragment() else {
                error!(session_id, "continue_eap_teap: has_pending_fragments lied");
                return AuthResult::Reject;
            };
            let Some(request) = next_request(teap_server, &frag) else {
                return AuthResult::Reject;
            };
            debug!(
                session_id,
                identifier = request.identifier,
                "continue_eap_teap: sending next fragment"
            );
            return make_challenge(&request);
        }

        // 2) Feed the TEAP state machine (reassembly happens inside).
        let anonymous_allowed = teap_server.allow_anonymous_identity();
        let processed = teap_server.process_client_message_authorized(&teap_packet, |inner| {
            let Ok(peer_id) =
                teap_identity_rule(username, anonymous_allowed).authorized_identity(inner)
            else {
                return false;
            };
            self.prepare_reply(session_id, username, peer_id.as_deref(), None, authorize)
        });
        Self::log_resumption_refusal(session_id, teap_server.resumption_refusal());
        match processed {
            Ok(Some(response_data)) => {
                self.note_phase2_failure(&teap_server, username, session_id);
                teap_server.queue_outgoing_tls(response_data, self.fragment_size(session_id));
                let Some(frag) = teap_server.next_outgoing_fragment() else {
                    error!(session_id, "continue_eap_teap: queue produced no fragments");
                    return AuthResult::Reject;
                };
                let phase = teap_server.get_phase();
                let Some(request) = next_request(teap_server, &frag) else {
                    return AuthResult::Reject;
                };
                debug!(
                    session_id,
                    identifier = request.identifier,
                    phase = ?phase,
                    "continue_eap_teap: sending first fragment of new TLS message"
                );
                make_challenge(&request)
            }

            Ok(None) => {
                // RFC 9930 §3.10 (via RFC 5216 §2.1.5): a non-final peer
                // fragment is answered with an empty EAP-TEAP Request (ACK).
                if teap_packet.tls.flags.more_fragments() {
                    let ack = TeapPacket::ack();
                    let phase = teap_server.get_phase();
                    let Some(request) = next_request(teap_server, &ack) else {
                        return AuthResult::Reject;
                    };
                    debug!(
                        session_id,
                        identifier = request.identifier,
                        phase = ?phase,
                        "continue_eap_teap: ACKing peer fragment"
                    );
                    return make_challenge(&request);
                }

                if !teap_server.is_complete() {
                    warn!(
                        session_id,
                        phase = ?teap_server.get_phase(),
                        "continue_eap_teap: nothing to send and conversation not complete"
                    );
                    return AuthResult::Reject;
                }

                self.finish_eap_teap(
                    username,
                    session_id,
                    &teap_server,
                    eap_response.identifier,
                    authenticator,
                )
            }

            Err(e) => {
                if matches!(e, radius_proto::eap::EapError::ExtendedMasterSecretRequired) {
                    Self::log_missing_ems(session_id, "EAP-TEAP");
                } else {
                    error!(username = ?LogEscaped(username), session_id, error = ?LogEscaped(&e.to_string()), "continue_eap_teap: TEAP processing error");
                }
                // RFC 9930 §3.9.2: deliver the fatal alert rustls queued for
                // a failed Phase 1 handshake before the EAP-Failure. Identity
                // decisions are made in Phase 2 and never get here.
                let Some(alert) = teap_server.take_fatal_alert() else {
                    return AuthResult::Reject;
                };
                teap_server.queue_outgoing_tls(alert, self.fragment_size(session_id));
                let Some(frag) = teap_server.next_outgoing_fragment() else {
                    error!(
                        session_id,
                        "continue_eap_teap: TLS alert produced no fragment"
                    );
                    return AuthResult::Reject;
                };
                let Some(request) = next_request(teap_server, &frag) else {
                    return AuthResult::Reject;
                };
                debug!(
                    session_id,
                    identifier = request.identifier,
                    alert = alert_log_value(false),
                    "continue_eap_teap: sent TLS alert before EAP-Failure"
                );
                make_challenge(&request)
            }
        }
    }
}

/// The `alert` field of the "sent TLS alert" debug line. rustls does not say
/// which description it queued for its own errors (in TLS 1.3 the record is
/// encrypted); the preceding line ("TLS processing error", or the one of
/// `log_missing_ems`) has the error.
#[cfg(feature = "tls")]
fn alert_log_value(identity_reject: bool) -> &'static str {
    if identity_reject {
        "access_denied"
    } else {
        "from_tls_stack"
    }
}

/// EAP-TEAP refusal reason: the inner identity differs from the named outer
/// User-Name.
#[cfg(feature = "tls")]
const INNER_IDENTITY_MISMATCH: &str = "inner_identity_mismatch";
/// EAP-TEAP refusal reason: on the anonymous path, the inner identity is not
/// a `local@domain` NAI usable as User-Name ([`mailbox_realm`]).
#[cfg(feature = "tls")]
const INNER_IDENTITY_INVALID: &str = "inner_identity_invalid";
/// EAP-TEAP refusal reason: an authenticated conversation without an inner
/// identity (defensive; never expected).
#[cfg(feature = "tls")]
const INNER_IDENTITY_MISSING: &str = "inner_identity_missing";

/// What the outer (RADIUS User-Name) identity of an EAP-TEAP conversation
/// allows the inner (Phase 2) identity to be. The outer identity is never
/// authorized by itself (RFC 9930 §8.4.1: no trust in the outer identity).
#[cfg(feature = "tls")]
enum TeapIdentityRule {
    /// A named outer identity: the inner identity must equal it octet for
    /// octet. Local policy, stricter than RFC 9930 §8.4.1 ("should not
    /// attempt to compare"): NAS accounting, CoA and the State binding are
    /// keyed by the outer User-Name.
    Named(String),
    /// An anonymous outer identity (opt-in): the inner identity must be
    /// `local@<realm>`.
    Anonymous { realm: String },
    /// No inner identity is admitted.
    Refused(NoMatchReason),
}

/// The rule for outer identity `outer` (RFC 7542 §2.4 classification, the
/// same as EAP-TLS's).
#[cfg(feature = "tls")]
fn teap_identity_rule(outer: &str, allow_anonymous: bool) -> TeapIdentityRule {
    match classify_outer_identity(outer) {
        OuterIdentity::Named => TeapIdentityRule::Named(outer.to_owned()),
        _ if !allow_anonymous => {
            TeapIdentityRule::Refused(NoMatchReason::AnonymousIdentityDisabled)
        }
        OuterIdentity::Anonymous { realm } => TeapIdentityRule::Anonymous {
            realm: realm.to_owned(),
        },
        OuterIdentity::AnonymousWithoutRealm => {
            TeapIdentityRule::Refused(NoMatchReason::AnonymousRealmMissing)
        }
        // AnonymousRealmInvalid, and any future classification: fail closed.
        _ => TeapIdentityRule::Refused(NoMatchReason::AnonymousRealmInvalid),
    }
}

#[cfg(feature = "tls")]
impl TeapIdentityRule {
    /// `Ok` if `inner` may authenticate under this outer identity, else a
    /// static reason code for the log.
    fn admit(&self, inner: &str) -> Result<(), &'static str> {
        match self {
            // Identities are not secrets; plain equality is fine.
            TeapIdentityRule::Named(outer) if inner == outer => Ok(()),
            TeapIdentityRule::Named(_) => Err(INNER_IDENTITY_MISMATCH),
            // RFC 9930 §4.2.6 (Error code 1021, realm mismatch between
            // inner and outer identity) and RFC 7542 §2.6: the inner
            // identity lies in the realm that routed the request here.
            // Realms compare ASCII case-insensitively (RFC 4343).
            TeapIdentityRule::Anonymous { realm } => match mailbox_realm(inner) {
                Some(domain) if domain.eq_ignore_ascii_case(realm) => Ok(()),
                Some(_) => Err(NoMatchReason::AnonymousRealmMismatch.as_str()),
                None => Err(INNER_IDENTITY_INVALID),
            },
            TeapIdentityRule::Refused(reason) => Err(reason.as_str()),
        }
    }

    /// The identity to authorize for authenticated inner identity `inner`:
    /// `None` on the named path (the request's User-Name), `Some(inner as
    /// sent)` on the anonymous path (RFC 9930 §3.7: the Peer-Id comes from
    /// the inner method).
    fn authorized_identity(&self, inner: &str) -> Result<Option<String>, &'static str> {
        self.admit(inner)?;
        Ok(match self {
            TeapIdentityRule::Anonymous { .. } => Some(inner.to_owned()),
            _ => None,
        })
    }
}

/// Log the outcome of the Phase 1 certificate binding of a completed
/// EAP-TEAP conversation, if it ran: `matched_by` on success; a static
/// reason and the escaped outer User-Name on failure. Never certificate
/// contents or the inner identity.
#[cfg(feature = "tls")]
fn log_teap_identity_binding(
    teap_server: &EapTeapServer,
    username: &str,
    session_id: &str,
    anonymous: bool,
) {
    let reason = match teap_server.phase1_identity_binding() {
        None => return,
        Some(Ok(PeerIdentity::Matched(by))) => {
            debug!(
                session_id,
                matched_by = by.as_str(),
                anonymous,
                "continue_eap_teap: peer identity verified"
            );
            return;
        }
        Some(Ok(PeerIdentity::NoMatch(r))) => r.as_str(),
        Some(Err(e)) => e.as_str(),
    };
    warn!(
        session_id,
        reason,
        username = ?LogEscaped(username),
        "continue_eap_teap: peer identity verification failed"
    );
}

/// Log the Error TLV of a failure the server is about to send in EAP-TEAP
/// Phase 2, if there is one. Error 2001 (Tunnel Compromise: the Crypto-Binding
/// is missing or wrong) is the sign of a man in the middle, 2002 a violation of
/// the TLV rules; a wrong password has no Error TLV and no line here.
///
/// Call it when the failure is sent, not when the peer answers: a peer that
/// stays silent would leave no trace. That is also once per failure, because
/// the server sends nothing after it but EAP-Failure.
///
/// The audit record, one for every failed login, is written by the server when
/// it sends the failure ([`AuthHandler::failure_record_due`]).
#[cfg(feature = "tls")]
fn log_teap_phase2_error(teap_server: &EapTeapServer, username: &str, session_id: &str) {
    if let Some(error) = teap_server.sent_error() {
        warn!(
            session_id,
            username = ?LogEscaped(username),
            ?error,
            error_code = error as u32,
            "continue_eap_teap: Phase 2 failed; sending Result=Failure with an Error TLV"
        );
    }
}

/// Build the EAP TLS configuration template for the `eap.tls` block: the
/// rustls `ServerConfig` ([`EapTlsConfigTemplate::base`]) plus the client
/// verifier, from which each EAP-TLS conversation gets its identity-binding
/// configuration.
///
/// Client certificates are requested and verified only when
/// `require_client_cert` is set (`ca_path` is then required); with
/// `revocation` present the verifier also checks CRL/OCSP status. Returns the
/// chosen verifier kind in the log line so operators can confirm it.
#[cfg(feature = "tls")]
pub fn build_eap_server_config(
    tls: &crate::config::EapTlsConfig,
) -> Result<EapTlsConfigTemplate, String> {
    let cert_config = TlsCertificateConfig::new(
        tls.cert_path.clone(),
        tls.key_path.clone(),
        tls.ca_path.clone(),
        tls.require_client_cert,
    );
    let client_verifier = if tls.require_client_cert {
        let ca_path = tls.ca_path.as_deref().ok_or_else(|| {
            "eap.tls.require_client_cert = true but eap.tls.ca_path is not set".to_string()
        })?;
        let verifier =
            crate::client_verifier::build_client_verifier(ca_path, None, tls.revocation.as_ref())
                .map_err(|e| e.to_string())?;
        if verifier.checks_revocation() {
            tracing::info!("EAP-TLS: supplicant certificates are checked for revocation");
        }
        Some(verifier.into_arc())
    } else {
        if tls.revocation.is_some() {
            return Err(
                "eap.tls.revocation requires eap.tls.require_client_cert = true".to_string(),
            );
        }
        None
    };
    EapTlsConfigTemplate::new(&cert_config, client_verifier)
        .map_err(|e| format!("Failed to build TLS config: {:?}", e))
}

impl AuthHandler for EapAuthHandler {
    fn authenticate(&self, _username: &str, _password: &str) -> bool {
        // EAP doesn't use simple PAP authentication
        false
    }

    fn authenticate_with_challenge(
        &self,
        username: &str,
        password: Option<&str>,
        _state: Option<&[u8]>,
    ) -> AuthResult {
        // EAP-Message attributes start and continue every conversation, and
        // this entry point cannot see them: use authenticate_request. No
        // session is looked up, created or touched.
        Self::reject_without_eap_message(username, None, password.is_some())
    }

    /// Without the client's address the conversation is bound to the NAS
    /// attributes and User-Name only; the server always calls
    /// [`Self::authenticate_request_from`].
    fn authenticate_request(&self, request: &Packet, _secret: &[u8]) -> AuthResult {
        self.authenticate_eap(request, None, None).0
    }

    fn authenticate_request_from(
        &self,
        request: &Packet,
        _secret: &[u8],
        client: IpAddr,
    ) -> AuthResult {
        self.authenticate_eap(request, Some(client), None).0
    }

    fn authenticate_request_with_authorization(
        &self,
        request: &Packet,
        _secret: &[u8],
        client: IpAddr,
        authorize: &EapReplyAuthorizer<'_>,
    ) -> (AuthResult, Option<PreparedEapReply>) {
        self.authenticate_eap(request, Some(client), Some(authorize))
    }

    fn get_user_password(&self, username: &str) -> Option<String> {
        // Delegate to inner handler
        self.inner_handler.get_user_password(username)
    }

    fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
        // MS-MPPE keys are not added here: they are per-request (bound to the
        // Request Authenticator) and travel on `AuthResult::Accept::msk`.
        self.inner_handler.get_accept_attributes(username)
    }

    fn try_accept_attributes(
        &self,
        username: &str,
    ) -> Result<Vec<Attribute>, crate::server::AttributeLookupError> {
        // The inner backend's fallible lookup (PostgreSQL `attributes_query`
        // for an EAP-TLS authorized identity): a failure withholds the Accept.
        self.inner_handler.try_accept_attributes(username)
    }

    /// Store the TLS session of the conversation that `request` completed, so
    /// that a later one can resume it, only when its Access-Accept is sent.
    /// Any other request with the same State changes nothing.
    fn accept_decided(&self, request: &Packet, accepted: bool) {
        #[cfg(feature = "tls")]
        {
            let state = request
                .find_attribute(AttributeType::State as u8)
                .map(|attr| attr.value.as_slice());
            let decided = Self::session_id_for_state(state).and_then(|id| {
                let mut undecided = self.undecided_accepts.lock().ok()?;
                if undecided.get(&id)?.authenticator != request.authenticator {
                    return None;
                }
                undecided.remove(&id)
            });
            if accepted && let Some(accept) = decided {
                accept.session.commit();
            }
        }
        self.inner_handler.accept_decided(request, accepted);
    }

    /// One record per login. A login that failed in EAP-TEAP Phase 2 gets it
    /// with the Challenge that tells the peer, and none with the Challenges and
    /// the Reject that follow, also if the conversation was evicted before the
    /// peer answered. Reaping would be too late for the record: it runs only
    /// when another EAP packet arrives, and a restart would lose it.
    fn failure_record_due(
        &self,
        request: &Packet,
        client: IpAddr,
        challenge: Option<&[u8]>,
    ) -> bool {
        #[cfg(feature = "tls")]
        {
            // A CHAP or PAP login is not part of the conversation whose State
            // it may carry.
            let state = challenge.or_else(|| {
                eap_message(request)?;
                let state = request.find_attribute(AttributeType::State as u8)?;
                Some(state.value.as_slice())
            });
            let binding = conversation_binding(request, Some(client));
            if let Some(due) = self.claim_failure_record(state, &binding) {
                return due;
            }
        }
        #[cfg(not(feature = "tls"))]
        let _ = (request, client);
        challenge.is_none()
    }
}

/// Canonical encoding of who started an EAP conversation: the RADIUS client
/// as the transport saw it (`client`, the UDP source or RadSec peer address;
/// `None` when the caller does not know it) and the request's
/// NAS-IP-Address, NAS-IPv6-Address, NAS-Identifier and User-Name. Every
/// later Access-Request of the conversation must produce the same bytes, so
/// a State replayed by another NAS, or for another user, names nothing it
/// can use (see [`EapSessionManager::claim_response`]). Each field is a tag,
/// a presence octet and, when present, a two-octet length and the value, so
/// distinct tuples never encode alike.
fn conversation_binding(request: &Packet, client: Option<IpAddr>) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, tag: u8, value: Option<&[u8]>) {
        out.push(tag);
        match value {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&(v.len() as u16).to_be_bytes());
                out.extend_from_slice(v);
            }
            None => out.push(0),
        }
    }
    let mut out = Vec::with_capacity(64);
    let client = client.map(|ip| match ip.to_canonical() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    });
    put(&mut out, 0, client.as_deref());
    for t in [
        AttributeType::NasIpAddress,
        AttributeType::NasIpv6Address,
        AttributeType::NasIdentifier,
        AttributeType::UserName,
    ] {
        let value = request.find_attribute(t as u8).map(|a| a.value.as_slice());
        put(&mut out, t as u8, value);
    }
    out
}

/// The EAP packet of `request`, joined from its EAP-Message attributes in
/// order (RFC 3579 §3.1). `None` without any; empty for an EAP-Start (§2.1:
/// an EAP-Message without data).
fn eap_message(request: &Packet) -> Option<Vec<u8>> {
    let mut parts = request
        .attributes
        .iter()
        .filter(|attr| attr.attr_type == AttributeType::EapMessage as u8)
        .peekable();
    parts.peek()?;
    Some(parts.flat_map(|attr| attr.value.iter().copied()).collect())
}

/// The Framed-MTU of `request`: the smallest one if there are several, `None`
/// without a usable one. A value that is not four octets long or is outside
/// RFC 2865 §5.12 is a mistake of the NAS and says nothing about the link, so
/// it is ignored and the default EAP packet size applies.
fn framed_mtu(request: &Packet) -> Option<usize> {
    let valid = |attr: &Attribute| {
        let mtu = <[u8; 4]>::try_from(attr.value.as_slice())
            .ok()
            .map(u32::from_be_bytes);
        let usable = mtu.filter(|mtu| FRAMED_MTU_RANGE.contains(mtu));
        if usable.is_none() {
            debug!(framed_mtu = ?mtu, "ignoring Framed-MTU outside RFC 2865 §5.12");
        }
        usable
    };
    request
        .attributes
        .iter()
        .filter(|attr| attr.attr_type == AttributeType::FramedMtu as u8)
        .filter_map(valid)
        .min()
        .and_then(|mtu| usize::try_from(mtu).ok())
}

/// How far the EAP method of a conversation has got, see
/// [`EapAuthHandler::method_progress`].
#[cfg(feature = "tls")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MethodProgress {
    /// The peer has not answered it yet and may still decline it.
    Proposed,
    /// The peer has answered with the method's Type.
    Running,
    /// Failed with a TLS alert, or without state: only a reject can follow.
    Over,
}

impl EapAuthHandler {
    /// [`AuthHandler::authenticate_request_from`] body; `client` is `None`
    /// when entered through [`AuthHandler::authenticate_request`].
    fn authenticate_eap(
        &self,
        request: &Packet,
        client: Option<IpAddr>,
        #[cfg_attr(not(feature = "tls"), allow(unused_variables))] authorize: Option<
            &EapReplyAuthorizer<'_>,
        >,
    ) -> (AuthResult, Option<PreparedEapReply>) {
        // Extract username
        let username = request
            .find_attribute(1) // UserName
            .and_then(|attr| attr.as_string().ok())
            .unwrap_or_default();

        // Extract state
        let state = request
            .find_attribute(24) // State
            .map(|attr| attr.value.as_slice());

        // Enforce the idle timeout on every packet, before State is resolved:
        // an idle conversation is gone whether or not anything new starts,
        // and a late packet for it fails closed instead of reviving it.
        self.reap_idle_at(Self::now_secs());

        let binding = conversation_binding(request, client);

        #[cfg(feature = "tls")]
        let committed = Self::is_commitment_state(state);
        #[cfg(not(feature = "tls"))]
        let committed = false;

        // RFC 2865 §2.2: a server that cannot perform the requested
        // authentication MUST return an Access-Reject. An EAP challenge would
        // have the NAS ask a PAP user again and again.
        let Some(eap_data) = eap_message(request) else {
            if committed {
                return (AuthResult::Discard, None);
            }
            let pap = request
                .find_attribute(AttributeType::UserPassword as u8)
                .is_some();
            return (
                Self::reject_without_eap_message(&username, client, pap),
                None,
            );
        };

        if eap_data.is_empty() && !committed {
            return (self.answer_eap_start(request, &username, binding), None);
        }

        let parsed = EapPacket::from_bytes(&eap_data);
        #[cfg(feature = "tls")]
        if let Some(id) = Self::session_id_for_state(state) {
            let awaiting_ack = self.tls_is_committed(&id);
            if awaiting_ack || committed {
                let valid_ack = parsed.as_ref().is_ok_and(|packet| {
                    packet.code == EapCode::Response
                        && packet.eap_type == Some(EapType::Tls)
                        && EapTlsPacket::from_eap_data(&packet.data)
                            .is_ok_and(|tls| tls.is_acknowledgement())
                });
                if !(awaiting_ack && committed && valid_ack) {
                    debug!(
                        "EAP-TLS commitment acknowledgment missing or invalid; silently discarded"
                    );
                    return (AuthResult::Discard, None);
                }
            }
        }
        let eap_packet = match parsed {
            Ok(p) => p,
            Err(_) => return (AuthResult::Reject, None),
        };

        // Only an EAP-Response travels from the NAS to this server. RFC 3579
        // §2.6.2: an Access-Request encapsulating an EAP-Request (role
        // reversal) MUST get an Access-Reject (the server attaches the Nak);
        // a Success or Failure is no more valid. No session is looked up,
        // created or consumed.
        if eap_packet.code != EapCode::Response {
            warn!(
                username = ?LogEscaped(&username),
                eap_code = ?eap_packet.code,
                "Access-Request carries an EAP packet that is not a Response; rejecting"
            );
            return (AuthResult::Reject, None);
        }

        #[cfg(feature = "tls")]
        if let Some(id) = Self::session_id_for_state(state)
            && self
                .prepared_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .is_some_and(|reply| !reply.fits(request))
        {
            // Dropping the oversized packet before claim leaves the peer's
            // acknowledgment outstanding and does not contradict success.
            return (AuthResult::Discard, None);
        }
        let found = self.find_conversation(&username, state, binding, client, &eap_packet);
        let conversation = match found {
            Ok(conversation) => conversation,
            Err(refusal) => return (refusal, None),
        };

        let session_id = conversation.session_id.as_str();
        self.apply_framed_mtu(request, session_id);

        // Route to appropriate EAP method handler based on type
        #[cfg(feature = "tls")]
        let result = match eap_packet.eap_type {
            // First inbound EAP packet: peer's EAP-Response/Identity.
            // Start the configured method (TEAP > TLS > MD5).
            Some(EapType::Identity) => self.handle_identity(&username, session_id),
            Some(EapType::Tls) => self.continue_eap_tls(
                &username,
                session_id,
                &eap_packet,
                &request.authenticator,
                authorize,
            ),
            Some(EapType::Teap) => self.continue_eap_teap(
                &username,
                session_id,
                &eap_packet,
                &request.authenticator,
                authorize,
            ),
            // RFC 3748 §5.3.1: the peer rejected the proposed method and
            // lists the Types it would accept.
            Some(EapType::Nak) => self.handle_nak(&username, session_id, &eap_packet),
            other => {
                warn!(
                    username = ?LogEscaped(&username), session_id, eap_type = ?other,
                    "Unsupported EAP type from peer"
                );
                AuthResult::Reject
            }
        };
        #[cfg(not(feature = "tls"))]
        let result = AuthResult::Reject;

        // Release the conversation's state on Accept / Reject.
        #[cfg(feature = "tls")]
        let (result, prepared) = {
            let mut replies = self
                .prepared_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match result {
                AuthResult::Accept { .. } => {
                    let prepared = replies.remove(session_id);
                    drop(replies);
                    if authorize.is_some()
                        && (committed || eap_packet.eap_type == Some(EapType::Teap))
                        && prepared.is_none()
                    {
                        // Eviction may race with the final response. Never
                        // authorize again after the protected result.
                        self.accept_decided(request, false);
                        (AuthResult::Discard, None)
                    } else {
                        (result, prepared)
                    }
                }
                AuthResult::Reject if committed => (AuthResult::Discard, None),
                _ => (result, None),
            }
        };
        #[cfg(not(feature = "tls"))]
        let prepared = None;
        (conversation.conclude(result), prepared)
    }

    /// Answer an EAP-Start (RFC 3579 §2.1: one EAP-Message of length 2, no
    /// data): an initial request, so start a new conversation. A State in it
    /// is ignored; it never resumes or restarts one.
    fn answer_eap_start(&self, request: &Packet, username: &str, binding: Vec<u8>) -> AuthResult {
        let Some(session_id) = self.start_session(binding) else {
            return AuthResult::Reject;
        };
        let conversation = ActiveConversation::new(self, session_id);
        self.apply_framed_mtu(request, &conversation.session_id);
        let result = self.handle_identity(username, &conversation.session_id);
        conversation.conclude(result)
    }

    /// Refuse a request without EAP-Message, with the reason in the log. With
    /// an `eap` block this handler decides every login but CHAP, which the
    /// server verifies before it gets here ([`AuthHandler::authenticate_chap`]).
    /// Passing PAP on to the inner handler would open password logins on a
    /// server that is configured for EAP.
    fn reject_without_eap_message(username: &str, client: Option<IpAddr>, pap: bool) -> AuthResult {
        let reason = if pap {
            "PAP (User-Password) is not accepted when an `eap` block is configured"
        } else {
            "no EAP-Message"
        };
        warn!(
            username = ?LogEscaped(username),
            client_ip = ?client,
            reason,
            "Access-Request without EAP-Message on an EAP server; rejecting"
        );
        AuthResult::Reject
    }

    /// The conversation that `response` belongs to, or the answer to a request
    /// that belongs to none.
    ///
    /// An EAP-Response must name a live conversation through State, come from
    /// the NAS and for the User-Name that started it, and answer the
    /// outstanding EAP-Request. An EAP-Response/Identity that does not do so
    /// answers a Request of the NAS and starts a new conversation; its State is
    /// ignored, so replaying one never restarts a live conversation. An
    /// Identity that does has the wrong Type like any other (RFC 3748 §4.1):
    /// this server never asks for it.
    fn find_conversation(
        &self,
        username: &str,
        state: Option<&[u8]>,
        binding: Vec<u8>,
        client: Option<IpAddr>,
        response: &EapPacket,
    ) -> Result<ActiveConversation<'_>, AuthResult> {
        let session_id = Self::session_id_for_state(state).unwrap_or_default();
        let (claim, last_request) = self.claim(&session_id, &binding, response);
        let is_identity = response.eap_type == Some(EapType::Identity);
        #[cfg(feature = "tls")]
        if Self::is_commitment_state(state) && claim != ResponseClaim::Claimed {
            return Err(AuthResult::Discard);
        }
        match claim {
            // An Identity is admitted only when the method is over (see
            // `type_allowed`). RFC 9190 §2.5: only an EAP-Failure follows.
            ResponseClaim::Claimed if is_identity => Err(self.end_failed(
                username,
                session_id,
                response,
                "EAP-Response/Identity in a conversation that has failed",
            )),
            ResponseClaim::Claimed => Ok(ActiveConversation::new(self, session_id)),
            ResponseClaim::UnexpectedType => {
                warn!(
                    username = ?LogEscaped(username),
                    session_id,
                    eap_type = ?response.eap_type,
                    expected = ?last_request.as_ref().and_then(|r| r.eap_type),
                    "EAP-Response of a Type the outstanding Request does not allow; ignored"
                );
                Err(Self::ignore_invalid_response(&session_id, last_request))
            }
            ResponseClaim::TooManyInvalid => Err(self.end_failed(
                username,
                session_id,
                response,
                "too many EAP-Responses of a Type the outstanding Request does not allow",
            )),
            ResponseClaim::UnknownSession
            | ResponseClaim::BindingMismatch
            | ResponseClaim::IdentifierMismatch => {
                if is_identity {
                    return self
                        .open_conversation(binding, response.identifier)
                        .ok_or(AuthResult::Reject);
                }
                let has_state = state.is_some();
                Err(Self::refuse_unmatched(
                    username,
                    client,
                    has_state,
                    &session_id,
                    response,
                    claim,
                ))
            }
        }
    }

    /// The answer to a Response, other than an Identity, that `claim` says
    /// fits no live conversation. None is touched.
    fn refuse_unmatched(
        username: &str,
        client: Option<IpAddr>,
        has_state: bool,
        session_id: &str,
        response: &EapPacket,
        claim: ResponseClaim,
    ) -> AuthResult {
        match claim {
            // RFC 3748 §4.1: a Response whose Identifier does not match
            // the outstanding Request is silently discarded, and so is a
            // duplicate of one already processed. The conversation is
            // untouched, so the matching Response still proceeds.
            ResponseClaim::IdentifierMismatch => {
                debug!(
                    session_id,
                    identifier = response.identifier,
                    "EAP-Response does not answer the outstanding Request; silently discarded"
                );
                AuthResult::Discard
            }
            // A State presented by another NAS, or for another user,
            // is refused without touching the live conversation
            // (no LRU refresh, no activity, no state change).
            ResponseClaim::BindingMismatch => {
                warn!(
                    username = ?LogEscaped(username),
                    client = ?client,
                    "EAP State presented by a different NAS or for a different User-Name; \
                     rejecting without touching the conversation"
                );
                AuthResult::Reject
            }
            // Expired, evicted, finished, forged or malformed State:
            // rejected without allocating anything, so stale or bogus
            // State cannot churn the session store.
            ResponseClaim::UnknownSession => {
                warn!(
                    username = ?LogEscaped(username),
                    eap_type = ?response.eap_type,
                    has_state,
                    "EAP-Response for no live session (expired, evicted or unknown State); rejecting"
                );
                AuthResult::Reject
            }
            // These name a live session, and `find_conversation` answers them
            // itself. Fail closed should one ever arrive here.
            ResponseClaim::Claimed
            | ResponseClaim::UnexpectedType
            | ResponseClaim::TooManyInvalid => {
                warn!(
                    username = ?LogEscaped(username),
                    eap_type = ?response.eap_type,
                    has_state,
                    claim = ?claim,
                    "EAP-Response with an unexpected claim result; rejecting"
                );
                AuthResult::Reject
            }
        }
    }

    /// End the conversation `session_id` because of `response`, and reject.
    fn end_failed(
        &self,
        username: &str,
        session_id: String,
        response: &EapPacket,
        reason: &'static str,
    ) -> AuthResult {
        warn!(
            username = ?LogEscaped(username),
            session_id,
            eap_type = ?response.eap_type,
            "{reason}; rejecting"
        );
        drop(ActiveConversation::new(self, session_id));
        AuthResult::Reject
    }

    /// Start a new conversation for an EAP-Response/Identity with
    /// `identifier`. `None`, already logged, if that is not possible.
    fn open_conversation(
        &self,
        binding: Vec<u8>,
        identifier: u8,
    ) -> Option<ActiveConversation<'_>> {
        let conversation = ActiveConversation::new(self, self.start_session(binding)?);
        // RFC 3748 §4.1: the NAS chose the Identifier of its
        // EAP-Request/Identity, which the peer echoed here; our first
        // Request must carry a different one, so continue the NAS's
        // sequence instead of starting at 0.
        if let Some(session) = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .get_session_mut(&conversation.session_id)
        {
            session.seed_identifier_after(identifier);
        }
        Some(conversation)
    }

    /// Claim `response` for the session `session_id`. If only its Type is
    /// wrong, the outstanding EAP-Request comes with the result.
    fn claim(
        &self,
        session_id: &str,
        binding: &[u8],
        response: &EapPacket,
    ) -> (ResponseClaim, Option<EapPacket>) {
        #[cfg(feature = "tls")]
        let type_allowed =
            |session: &EapSession| self.type_allowed(session, session_id, response.eap_type);
        // Without `tls` there is no method, and every conversation ends in
        // its first round.
        #[cfg(not(feature = "tls"))]
        let type_allowed = |_: &EapSession| true;

        let mut manager = self
            .session_manager
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let claim = manager.claim_response(session_id, binding, response.identifier, type_allowed);
        let last_request = manager
            .get_session(session_id)
            .filter(|_| claim == ResponseClaim::UnexpectedType)
            .and_then(|session| session.last_request.clone());
        (claim, last_request)
    }

    /// The answer to a Response that was not processed because its Type is
    /// wrong. RFC 3579 §2.2 calls this a non-fatal error: an Access-Challenge
    /// with the same State, the EAP-Request sent last (`last_request`, with
    /// its Identifier) and Error-Cause 202, "Invalid EAP Packet (Ignored)".
    /// The NAS then forwards another Response it has, or asks the peer again.
    fn ignore_invalid_response(session_id: &str, last_request: Option<EapPacket>) -> AuthResult {
        if let Some(request) = last_request
            && let Ok(mut challenge) = Self::eap_challenge(session_id, &request)
            && let AuthResult::Challenge { attributes, .. } = &mut challenge
            && let Ok(error_cause) = Attribute::integer(
                AttributeType::ErrorCause as u8,
                ErrorCause::InvalidEapPacket.as_u32(),
            )
        {
            attributes.push(error_cause);
            return challenge;
        }
        // Not reached: `publish` stores each Request, and it was encoded
        // before. RFC 3748 §4.1: discard, and the conversation goes on.
        error!(
            session_id,
            "the last EAP-Request is missing or cannot be encoded again; discarding"
        );
        AuthResult::Discard
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::SimpleAuthHandler;
    use radius_proto::Code;

    #[test]
    fn test_eap_auth_handler_creation() {
        let inner = SimpleAuthHandler::new();
        let eap_handler = EapAuthHandler::new(Arc::new(inner));

        // Handler should be created successfully
        // Verify no sessions exist by trying to get a non-existent session
        assert!(
            eap_handler
                .session_manager
                .read()
                .unwrap()
                .get_session("nonexistent")
                .is_none()
        );
    }

    /// QA: EapAuthHandler forwards the fallible authorization lookup to the
    /// wrapped backend in both directions: an inner failure stays a failure
    /// (the server then withholds the Accept), and an inner success passes
    /// the inner backend's attributes through unchanged.
    #[test]
    fn qa_try_accept_attributes_forwards_inner_result() {
        use crate::server::AttributeLookupError;

        struct Inner {
            fail: bool,
        }
        impl AuthHandler for Inner {
            fn authenticate(&self, _username: &str, _password: &str) -> bool {
                false
            }
            fn get_accept_attributes(&self, _username: &str) -> Vec<Attribute> {
                vec![Attribute::string(11, "inner-infallible").unwrap()]
            }
            fn try_accept_attributes(
                &self,
                _username: &str,
            ) -> Result<Vec<Attribute>, AttributeLookupError> {
                if self.fail {
                    Err(AttributeLookupError)
                } else {
                    Ok(vec![Attribute::string(11, "inner-fallible").unwrap()])
                }
            }
        }

        let failing = EapAuthHandler::new(Arc::new(Inner { fail: true }));
        assert_eq!(
            failing.try_accept_attributes("peer"),
            Err(AttributeLookupError)
        );
        let working = EapAuthHandler::new(Arc::new(Inner { fail: false }));
        let attrs = working.try_accept_attributes("peer").unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].value, b"inner-fallible");
    }

    /// A handler that wraps another one forwards the server's decision
    /// ([`AuthHandler::accept_decided`]).
    #[test]
    fn accept_decided_is_forwarded_to_the_inner_handler() {
        #[derive(Default)]
        struct Inner(std::sync::Mutex<Vec<bool>>);
        impl AuthHandler for Inner {
            fn authenticate(&self, _username: &str, _password: &str) -> bool {
                false
            }
            fn accept_decided(&self, _request: &Packet, accepted: bool) {
                self.0.lock().unwrap().push(accepted);
            }
        }
        let inner = Arc::new(Inner::default());
        let handler = EapAuthHandler::new(inner.clone());
        let request = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        handler.accept_decided(&request, true);
        handler.accept_decided(&request, false);
        assert_eq!(*inner.0.lock().unwrap(), [true, false]);
    }

    #[test]
    fn test_session_creation() {
        let inner = SimpleAuthHandler::new();
        let eap_handler = EapAuthHandler::new(Arc::new(inner));

        let session_id = eap_handler.start_session(b"binding".to_vec()).unwrap();
        assert_eq!(session_id.len(), 2 * STATE_LEN);

        let sessions = eap_handler.session_manager.read().unwrap();
        assert!(sessions.get_session(&session_id).is_some());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_tls_configuration() {
        let inner = SimpleAuthHandler::new();
        let mut eap_handler = EapAuthHandler::new(Arc::new(inner));

        // Note: This test requires actual certificate files to work
        // For now, we just test that the method exists and has the right signature

        let result = eap_handler.configure_tls(
            "",
            TlsCertificateConfig::simple(
                "nonexistent.pem".to_string(),
                "nonexistent-key.pem".to_string(),
            ),
        );

        // Expected to fail since files don't exist
        assert!(result.is_err());
    }
}

/// End-to-end EAP-TLS conversations against an in-memory rustls supplicant,
/// checking that the concluding Access-Accept carries the RFC 2548 MS-MPPE
/// keys (and EAP-Key-Name) derived from the MSK both sides agree on.
#[cfg(all(test, feature = "tls"))]
mod eap_tls_mppe_tests {
    use super::*;
    use crate::config::Config;
    use crate::server::{PortRole, RadiusServer, ServerConfig, SimpleAuthHandler};
    use radius_proto::eap::eap_tls::{EAP_TLS_TYPE_CODE, TlsFlags};
    use radius_proto::eap::{EapCode, eap_from_radius_packet};
    use radius_proto::mppe::{MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY, MS_MPPE_SEND_KEY};
    use radius_proto::{
        Code, MppeKeys, calculate_message_authenticator, generate_request_authenticator,
        verify_response_authenticator,
    };
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{AlertDescription, ClientConfig, ClientConnection, RootCertStore};
    use std::io::Write as _;

    mod acknowledgements;
    mod extended_master_secret;
    mod failure_records;
    mod framed_mtu;
    mod invalid_responses;
    mod no_eap_message;
    mod slow_revocation;
    mod teap_close_notify;

    /// The shared secret the fake NAS and the handler agree on: random bytes
    /// drawn once per process (never a literal, so CodeQL does not read it as
    /// a hard-coded key).
    fn secret() -> &'static [u8] {
        static SECRET: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        SECRET.get_or_init(|| {
            use rand::RngExt;
            rand::rng().random::<[u8; 16]>().to_vec()
        })
    }
    const SERVER_NAME: &str = "radius.test";
    /// The debug line of a TLS alert sent before the EAP-Failure.
    const ALERT_SENT: &str = "continue_eap_tls: sent TLS alert before EAP-Failure";
    /// The same line on EAP-TEAP Phase 1.
    const TEAP_ALERT_SENT: &str = "continue_eap_teap: sent TLS alert before EAP-Failure";
    /// Every line carrying `message` (at least one) logs `username` in the
    /// quoted `?LogEscaped` form.
    fn assert_username_quoted(log: &str, message: &str) {
        let lines = lines_with(log, message);
        assert!(!lines.is_empty(), "expected log line missing: {message}");
        assert!(
            lines.iter().all(|l| l.contains("username=\"")),
            "username not quoted: {message}"
        );
    }

    /// A forged `\nFORGED line` tail as the quoted `?LogEscaped` field ends.
    const QUOTED_FORGED_LINE: &str = "\\nFORGED line\"";

    struct TestPki {
        _dir: tempfile::TempDir,
        cert_path: String,
        key_path: String,
        ca_der: CertificateDer<'static>,
        /// PEM of the CA, for a client-certificate verifier.
        ca_path: String,
        /// Signs client certificates for the client-auth tests.
        ca_issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    }

    /// Throwaway CA + CA-signed server certificate, written to PEM files the
    /// way `configure_tls` expects them.
    fn gen_pki() -> TestPki {
        gen_pki_named("USG Test EAP CA")
    }

    /// [`gen_pki`] with the CA's CN. An untrusted CA needs a name of its
    /// own: under a trusted CA's name its certificates fail on the signature
    /// (decrypt_error) instead of the issuer (unknown_ca).
    fn gen_pki_named(ca_cn: &str) -> TestPki {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec![SERVER_NAME.to_string()])
            .unwrap()
            .signed_by(&server_key, &issuer)
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, data: &str| {
            let path = dir.path().join(name);
            std::fs::File::create(&path)
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
            path.to_str().unwrap().to_string()
        };
        TestPki {
            cert_path: write("server.pem", &server.pem()),
            key_path: write("server.key", &server_key.serialize_pem()),
            ca_der: ca.der().clone(),
            ca_path: write("ca.pem", &ca.pem()),
            ca_issuer: Issuer::new(ca_params.clone(), ca_key),
            _dir: dir,
        }
    }

    fn eap_handler(pki: &TestPki) -> EapAuthHandler {
        // `build_server_config` uses `ServerConfig::builder()`, which needs a
        // process-level default provider when several are compiled in.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        client_auth_handler(pki)
    }

    #[test]
    fn configure_from_config_builds_tls_and_teap_from_the_eap_block() {
        use crate::config::{EapConfig, EapTlsConfig};

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        let cfg = EapConfig {
            server_status: None,
            enable_tls: true,
            enable_teap: true,
            session_idle_timeout_secs: 30,
            max_sessions: 10,
            tls_session_resumption: true,
            tls: EapTlsConfig {
                cert_path: pki.cert_path.clone(),
                key_path: pki.key_path.clone(),
                ca_path: Some(pki.ca_path.clone()),
                require_client_cert: true,
                revocation: None,
                allow_anonymous_identity: false,
            },
            teap_tls: None,
        };
        handler.configure_from_config(&cfg).unwrap();
        let configs = handler.tls_configs.read().unwrap();
        assert!(configs.contains_key(""), "EAP-TLS default realm configured");
        assert!(
            configs.contains_key("teap_"),
            "EAP-TEAP default realm configured"
        );
        assert_eq!(handler.session_limits(), (30, 10));
    }

    #[test]
    fn configure_from_config_rejects_revocation_without_client_certs() {
        use crate::config::{EapConfig, EapTlsConfig, RevocationConfig};

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        let cfg = EapConfig {
            server_status: None,
            enable_tls: true,
            enable_teap: false,
            session_idle_timeout_secs: 120,
            max_sessions: 4096,
            tls_session_resumption: true,
            tls: EapTlsConfig {
                cert_path: pki.cert_path.clone(),
                key_path: pki.key_path.clone(),
                ca_path: None,
                require_client_cert: false,
                revocation: Some(RevocationConfig::default()),
                allow_anonymous_identity: false,
            },
            teap_tls: None,
        };
        let err = handler.configure_from_config(&cfg).unwrap_err();
        assert!(err.contains("require_client_cert"), "{err}");
    }

    /// Presents one certificate chain whatever CAs the server names, without
    /// checking that the key belongs to it.
    #[derive(Debug)]
    struct Presents(Arc<rustls::sign::CertifiedKey>);

    impl rustls::client::ResolvesClientCert for Presents {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    fn presents(
        chain: Vec<CertificateDer<'static>>,
        key: &rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Arc<Presents> {
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(key).unwrap();
        Arc::new(Presents(Arc::new(rustls::sign::CertifiedKey::new(
            chain, key,
        ))))
    }

    /// Minimal in-memory EAP-TLS peer (RFC 5216 §2.1.1 flow, server-only
    /// authentication).
    struct Supplicant {
        conn: ClientConnection,
        reassembly: Vec<u8>,
        /// Application data the peer read post-handshake (e.g. the RFC 9190
        /// commitment 0x00).
        app_data: Vec<u8>,
        /// The TLS alert the server sent, if any. Like wpa_supplicant's
        /// `eap_tls_failure`, the peer answers it with an empty ACK.
        received_alert: Option<rustls::AlertDescription>,
        /// The last complete TLS message the server sent.
        last_tls_message: Vec<u8>,
        /// Largest EAP-TLS fragment this peer sends (RFC 5216 §2.1.5).
        fragment_size: usize,
        /// Fragments of the peer's current message not yet sent.
        out_queue: std::collections::VecDeque<EapTlsPacket>,
        /// Fragments sent with the M bit, each of which needs a server ACK.
        fragments_sent: usize,
        /// Send a ClientHello without Extended Master Secret, which rustls
        /// always offers.
        omit_ems: bool,
    }

    impl Supplicant {
        fn alice(pki: &TestPki) -> Self {
            let (cert, key) = client_cert(pki, "alice", Vec::new());
            Self::with_client_cert(pki, cert, key)
        }

        fn new(pki: &TestPki) -> Self {
            Self::build(pki, None)
        }

        /// A peer that presents `cert` (signed by the test CA) and proves
        /// possession of `key` (RFC 5216 §2.1.1 mutual authentication).
        fn with_client_cert(
            pki: &TestPki,
            cert: CertificateDer<'static>,
            key: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> Self {
            Self::build(pki, Some((cert, key)))
        }

        fn build(
            pki: &TestPki,
            client_auth: Option<(
                CertificateDer<'static>,
                rustls::pki_types::PrivateKeyDer<'static>,
            )>,
        ) -> Self {
            Self::from_config(Self::client_config(
                pki,
                client_auth,
                rustls::DEFAULT_VERSIONS,
            ))
        }

        /// The peer's rustls configuration, limited to `versions`. Sharing
        /// one config between conversations shares its in-memory session
        /// store, so a later conversation can resume an earlier session.
        fn client_config(
            pki: &TestPki,
            client_auth: Option<(
                CertificateDer<'static>,
                rustls::pki_types::PrivateKeyDer<'static>,
            )>,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> Arc<ClientConfig> {
            let resolver = client_auth.map(|(cert, key)| presents(vec![cert], &key));
            Self::client_config_with(pki, resolver, versions)
        }

        /// [`Self::client_config`] with any client certificate resolver, so
        /// a peer can present a chain, or a certificate it has no key for.
        fn client_config_with(
            pki: &TestPki,
            client_auth: Option<Arc<Presents>>,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> Arc<ClientConfig> {
            let mut roots = RootCertStore::empty();
            roots.add(pki.ca_der.clone()).unwrap();
            // X25519 only: keeps the ClientHello within a single EAP-TLS
            // fragment (no hybrid ML-KEM key share).
            let provider = rustls::crypto::CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
                ..rustls::crypto::aws_lc_rs::default_provider()
            };
            let builder = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots);
            let config = match client_auth {
                Some(resolver) => builder.with_client_cert_resolver(resolver),
                None => builder.with_no_client_auth(),
            };
            Arc::new(config)
        }

        /// A fresh conversation over an existing peer configuration.
        fn from_config(config: Arc<ClientConfig>) -> Self {
            let conn =
                ClientConnection::new(config, ServerName::try_from(SERVER_NAME).unwrap()).unwrap();
            Supplicant {
                conn,
                reassembly: Vec::new(),
                app_data: Vec::new(),
                received_alert: None,
                last_tls_message: Vec::new(),
                fragment_size: usize::MAX,
                out_queue: Default::default(),
                fragments_sent: 0,
                omit_ems: false,
            }
        }

        fn pending_tls(&mut self) -> Vec<u8> {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out).unwrap();
            out
        }

        /// Answer one EAP-Request/TLS with the peer's EAP-Response/TLS.
        fn respond(&mut self, request: &EapPacket) -> EapPacket {
            assert_eq!(request.code, EapCode::Request);
            assert_eq!(request.eap_type, Some(EapType::Tls), "unexpected EAP type");
            let pkt = EapTlsPacket::from_eap_data(&request.data).unwrap();

            if pkt.flags.start() {
                let mut client_hello = self.pending_tls();
                assert!(!client_hello.is_empty());
                if self.omit_ems {
                    client_hello = extended_master_secret::without_ems(&client_hello);
                }
                return self.send_message(request.identifier, client_hello);
            }

            // Server ACK of one of our fragments: send the next one.
            if let Some(next) = self.out_queue.pop_front() {
                assert!(pkt.tls_data.is_empty(), "server ACKs carry no data");
                return self.send_fragment(request.identifier, &next);
            }

            self.reassembly.extend_from_slice(&pkt.tls_data);
            if pkt.flags.more_fragments() {
                return Self::ack(request.identifier);
            }
            let data = std::mem::take(&mut self.reassembly);
            self.last_tls_message.clone_from(&data);
            self.conn.read_tls(&mut &data[..]).unwrap();
            match self.conn.process_new_packets() {
                Ok(_) => {}
                Err(rustls::Error::AlertReceived(alert)) => {
                    self.received_alert = Some(alert);
                    return Self::ack(request.identifier);
                }
                Err(e) => panic!("peer TLS error: {e}"),
            }
            // Drain any post-handshake application data (RFC 9190 commitment).
            use std::io::Read as _;
            let mut buf = [0u8; 64];
            while let Ok(n) = self.conn.reader().read(&mut buf) {
                if n == 0 {
                    break;
                }
                self.app_data.extend_from_slice(&buf[..n]);
            }
            let out = self.pending_tls();
            if out.is_empty() {
                Self::ack(request.identifier)
            } else {
                self.send_message(request.identifier, out)
            }
        }

        /// Send `data`, in fragments if it exceeds `fragment_size`.
        fn send_message(&mut self, identifier: u8, data: Vec<u8>) -> EapPacket {
            if data.len() <= self.fragment_size {
                return Self::tls_response(identifier, data);
            }
            self.out_queue =
                radius_proto::eap::eap_tls::fragment_tls_message(&data, self.fragment_size).into();
            let first = self.out_queue.pop_front().expect("message has a fragment");
            self.send_fragment(identifier, &first)
        }

        fn send_fragment(&mut self, identifier: u8, fragment: &EapTlsPacket) -> EapPacket {
            self.fragments_sent += usize::from(fragment.flags.more_fragments());
            fragment.to_eap_response(identifier)
        }

        fn tls_response(identifier: u8, data: Vec<u8>) -> EapPacket {
            let len = data.len() as u32;
            EapTlsPacket::new(TlsFlags::new(true, false, false), Some(len), data)
                .to_eap_response(identifier)
        }

        fn ack(identifier: u8) -> EapPacket {
            EapTlsPacket::new(TlsFlags::new(false, false, false), None, Vec::new())
                .to_eap_response(identifier)
        }

        fn export(&self, label: &[u8], len: usize) -> Vec<u8> {
            self.export_with(label, Some(&[EAP_TLS_TYPE_CODE]), len)
        }

        fn export_with(&self, label: &[u8], context: Option<&[u8]>, len: usize) -> Vec<u8> {
            let mut out = vec![0u8; len];
            self.conn
                .export_keying_material(out.as_mut_slice(), label, context)
                .unwrap();
            out
        }

        /// The peer's own MSK over TLS 1.2 (RFC 5216 §2.3:
        /// PRF(master_secret, "client EAP encryption", client.random ||
        /// server.random), no exporter context).
        fn msk_tls12(&self) -> Zeroizing<Vec<u8>> {
            assert_eq!(
                self.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2)
            );
            Zeroizing::new(self.export_with(b"client EAP encryption", None, 128)[..64].to_vec())
        }

        /// The peer's own MSK (RFC 9190 §2.3; the handshake is TLS 1.3).
        fn msk(&self) -> Zeroizing<Vec<u8>> {
            assert_eq!(
                self.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            Zeroizing::new(self.export(b"EXPORTER_EAP_TLS_Key_Material", 128)[..64].to_vec())
        }

        /// The peer's own EAP Session-Id (RFC 9190 §2.3).
        fn session_id(&self) -> Vec<u8> {
            let mut id = vec![EAP_TLS_TYPE_CODE];
            id.extend(self.export(b"EXPORTER_EAP_TLS_Method-Id", 64));
            id
        }
    }

    /// An Access-Request carrying `eap`, the optional State, and a valid
    /// Message-Authenticator (RFC 3579 §3.2).
    fn access_request(identifier: u8, eap: &EapPacket, state: Option<&[u8]>) -> Packet {
        access_request_from_nas(identifier, eap, state, "alice", "test-nas", None)
    }

    /// An Access-Request from a NAS identified by `nas_id` (and, if given,
    /// NAS-IP-Address `nas_ip`) for User-Name `user`, signed with a
    /// Message-Authenticator.
    fn access_request_from_nas(
        identifier: u8,
        eap: &EapPacket,
        state: Option<&[u8]>,
        user: &str,
        nas_id: &str,
        nas_ip: Option<[u8; 4]>,
    ) -> Packet {
        let mut p = Packet::new(
            Code::AccessRequest,
            identifier,
            generate_request_authenticator(),
        );
        p.add_attribute(Attribute::string(AttributeType::UserName as u8, user).unwrap());
        p.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, nas_id).unwrap());
        if let Some(ip) = nas_ip {
            p.add_attribute(
                Attribute::new(AttributeType::NasIpAddress as u8, ip.to_vec()).unwrap(),
            );
        }
        if let Some(s) = state {
            p.add_attribute(Attribute::new(AttributeType::State as u8, s.to_vec()).unwrap());
        }
        radius_proto::eap::add_eap_to_radius_packet(&mut p, eap).unwrap();
        // Zeroed placeholder last, so the encoded bytes are exactly the HMAC input.
        p.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        resign(p)
    }

    /// Recompute the Message-Authenticator (the last attribute) of `p`.
    fn resign(mut p: Packet) -> Packet {
        p.attributes.last_mut().unwrap().value = vec![0u8; 16];
        let mac = calculate_message_authenticator(&p.encode().unwrap(), secret());
        p.attributes.last_mut().unwrap().value = mac.to_vec();
        p
    }

    fn identity_request() -> Packet {
        access_request(1, &EapPacket::identity_response(1, "alice"), None)
    }

    /// Given the server's Access-Challenge, build the peer's next Access-Request.
    fn answer_challenge(peer: &mut Supplicant, challenge: &Packet) -> Packet {
        assert_eq!(challenge.code, Code::AccessChallenge);
        let state = challenge
            .find_attribute(AttributeType::State as u8)
            .expect("Access-Challenge must carry State")
            .value
            .clone();
        let eap_request = eap_from_radius_packet(challenge)
            .unwrap()
            .expect("Access-Challenge must carry EAP-Message");
        let eap_response = peer.respond(&eap_request);
        access_request(
            challenge.identifier.wrapping_add(1),
            &eap_response,
            Some(&state),
        )
    }

    fn packet_with(code: Code, identifier: u8, attributes: Vec<Attribute>) -> Packet {
        let mut p = Packet::new(code, identifier, [0u8; 16]);
        for a in attributes {
            p.add_attribute(a);
        }
        p
    }

    /// A server with EAP-TEAP and EAP-TLS enabled proposes TEAP first; an
    /// EAP-TLS supplicant answers the TEAP/Start with an EAP-Nak listing
    /// Type 13 (RFC 3748 §5.3.1) and must then get an EAP-TLS conversation
    /// through to Access-Accept. A second Nak or a Nak for nothing we offer
    /// ends the conversation. A Nak once the method has started is ignored.
    #[test]
    fn eap_nak_switches_from_teap_to_tls_once() {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler
            .configure_teap(
                "",
                TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            )
            .unwrap();

        let nak = |id: u8, types: &[u8]| {
            EapPacket::new(EapCode::Response, id, Some(EapType::Nak), types.to_vec())
        };
        let challenge_of = |request: &Packet, result: AuthResult| -> Packet {
            match result {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let mut c = packet_with(Code::AccessChallenge, request.identifier, attributes);
                    c.add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    c
                }
                other => panic!("expected Challenge, got {other:?}"),
            }
        };
        let eap_of = |challenge: &Packet| eap_from_radius_packet(challenge).unwrap().unwrap();
        let state_of = |challenge: &Packet| {
            challenge
                .find_attribute(AttributeType::State as u8)
                .unwrap()
                .value
                .clone()
        };

        // Identity → TEAP/Start.
        let request = identity_request();
        let start = challenge_of(&request, handler.authenticate_request(&request, secret()));
        let start_eap = eap_of(&start);
        assert_eq!(start_eap.eap_type, Some(EapType::Teap));

        // Nak(13) → EAP-TLS/Start, and the TEAP state is gone.
        let request = access_request(
            2,
            &nak(start_eap.identifier, &[13]),
            Some(&state_of(&start)),
        );
        let tls_start = challenge_of(&request, handler.authenticate_request(&request, secret()));
        let tls_start_eap = eap_of(&tls_start);
        assert_eq!(tls_start_eap.eap_type, Some(EapType::Tls));
        assert!(
            EapTlsPacket::from_eap_data(&tls_start_eap.data)
                .unwrap()
                .flags
                .start()
        );
        assert!(handler.teap_sessions.read().unwrap().is_empty());
        assert_eq!(handler.tls_sessions.read().unwrap().len(), 1);

        // The EAP-TLS conversation then completes with the peer's MSK.
        let mut peer = Supplicant::alice(&pki);
        let mut request = answer_challenge(&mut peer, &tls_start);
        let msk = loop {
            assert!(
                request.identifier < 64,
                "EAP-TLS did not converge after the Nak"
            );
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let mut c = packet_with(Code::AccessChallenge, request.identifier, attributes);
                    c.add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    request = answer_challenge(&mut peer, &c);
                }
                AuthResult::Accept { msk, .. } => break msk.expect("MSK"),
                other @ (AuthResult::Reject | AuthResult::Discard) => {
                    panic!("EAP-TLS rejected after the Nak: {other:?}")
                }
            }
        };
        assert!(msk == peer.msk(), "the MSKs differ");

        // A second Nak in the same conversation is rejected.
        let request = identity_request();
        let start = challenge_of(&request, handler.authenticate_request(&request, secret()));
        let request = access_request(
            2,
            &nak(eap_of(&start).identifier, &[13]),
            Some(&state_of(&start)),
        );
        let tls_start = challenge_of(&request, handler.authenticate_request(&request, secret()));
        let request = access_request(
            3,
            &nak(eap_of(&tls_start).identifier, &[55]),
            Some(&state_of(&tls_start)),
        );
        assert!(matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Reject
        ));

        // A Nak for methods we do not offer (none / MD5 / PEAP) is rejected.
        for desired in [&[0u8][..], &[4u8], &[25u8, 21u8]] {
            let request = identity_request();
            let start = challenge_of(&request, handler.authenticate_request(&request, secret()));
            let request = access_request(
                2,
                &nak(eap_of(&start).identifier, desired),
                Some(&state_of(&start)),
            );
            assert!(
                matches!(
                    handler.authenticate_request(&request, secret()),
                    AuthResult::Reject
                ),
                "Nak {desired:?} must be rejected"
            );
        }

        // A Nak once the method has started (after the ClientHello) is not
        // processed (RFC 3748 §2.1): the outstanding Request comes again.
        let mut peer = TeapPeer::new(&pki, 4096);
        let request = identity_request();
        let start = challenge_of(&request, handler.authenticate_request(&request, secret()));
        let hello = peer.respond(&eap_of(&start));
        let request = access_request(2, &hello, Some(&state_of(&start)));
        let flight = challenge_of(&request, handler.authenticate_request(&request, secret()));
        let request = access_request(
            3,
            &nak(eap_of(&flight).identifier, &[13]),
            Some(&state_of(&flight)),
        );
        let again = challenge_of(&request, handler.authenticate_request(&request, secret()));
        assert_eq!(eap_of(&again), eap_of(&flight));
        assert_eq!(state_of(&again), state_of(&flight));
    }

    /// A panic while a lock is held must not end EAP for every later login.
    #[test]
    fn eap_tls_login_succeeds_after_every_lock_is_poisoned() {
        fn poison<T>(lock: &RwLock<T>) {
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = lock.write().unwrap();
                panic!("the test poisons the lock");
            }));
            assert!(panicked.is_err() && lock.is_poisoned());
        }

        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        poison(&handler.session_manager);
        poison(&handler.tls_configs);
        poison(&handler.tls_sessions);
        poison(&handler.teap_sessions);

        let user = user_identity("afterpanic");
        let (cert, key) = client_cert(&pki, &user, Vec::new());
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);
        let result = run_eap_tls_as(&handler, &mut peer, &user);
        assert!(matches!(result, AuthResult::Accept { .. }), "{result:?}");
    }

    #[test]
    fn eap_tls_accept_carries_msk_and_eap_key_name() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);

        let mut request = identity_request();
        let (attributes, msk) = loop {
            assert!(
                request.identifier < 64,
                "EAP-TLS conversation did not converge"
            );
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let mut challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    challenge
                        .add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    request = answer_challenge(&mut peer, &challenge);
                }
                AuthResult::Accept {
                    attributes, msk, ..
                } => break (attributes, msk),
                other @ (AuthResult::Reject | AuthResult::Discard) => {
                    panic!("EAP-TLS rejected at id {}: {other:?}", request.identifier)
                }
            }
        };

        let msk = msk.expect("EAP-TLS Accept must carry the MSK");
        assert_eq!(msk.len(), 64);
        assert!(
            msk == peer.msk(),
            "server MSK must match the peer's exporter output"
        );

        let accept = packet_with(Code::AccessAccept, 0, attributes);
        let success = eap_from_radius_packet(&accept).unwrap().unwrap();
        assert_eq!(success.code, EapCode::Success);

        let key_name = accept
            .find_attribute(AttributeType::EapKeyName as u8)
            .expect("EAP-Key-Name on a TLS 1.3 Access-Accept");
        assert_eq!(key_name.value, peer.session_id());

        // The handler never emits MPPE attributes itself: they need the
        // request authenticator and transport secret, which server.rs owns.
        assert!(
            accept
                .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_SEND_KEY)
                .is_empty()
        );
    }

    /// The peer can split ClientHello across EAP-TLS Responses. Every
    /// non-final fragment must receive an empty EAP-TLS Request/ACK.
    #[test]
    fn eap_tls_acknowledges_fragmented_client_hello() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);

        let (state, attributes) = match handler.authenticate_request(&identity_request(), secret())
        {
            AuthResult::Challenge {
                state, attributes, ..
            } => (state, attributes),
            _ => panic!("expected EAP-TLS Start"),
        };

        let start = packet_with(Code::AccessChallenge, 1, attributes);
        let start_eap = eap_from_radius_packet(&start).unwrap().unwrap();
        assert!(
            EapTlsPacket::from_eap_data(&start_eap.data)
                .unwrap()
                .flags
                .start()
        );

        let client_hello = peer.pending_tls();
        let split = client_hello.len() / 2;
        assert!(split > 0);

        let first = EapTlsPacket::new(
            TlsFlags::new(true, true, false),
            Some(client_hello.len() as u32),
            client_hello[..split].to_vec(),
        )
        .to_eap_response(start_eap.identifier);
        let request = access_request(2, &first, Some(&state));
        let (state, attributes) = match handler.authenticate_request(&request, secret()) {
            AuthResult::Challenge {
                state, attributes, ..
            } => (state, attributes),
            other @ (AuthResult::Reject | AuthResult::Discard) => {
                panic!("server rejected a non-final ClientHello fragment: {other:?}")
            }
            AuthResult::Accept { .. } => panic!("server accepted an incomplete ClientHello"),
        };

        let ack_packet = packet_with(Code::AccessChallenge, request.identifier, attributes);
        let ack_eap = eap_from_radius_packet(&ack_packet).unwrap().unwrap();
        assert_eq!(ack_eap.code, EapCode::Request);
        assert_eq!(ack_eap.eap_type, Some(EapType::Tls));
        // RFC 3748 §4.1: the ACK is a new Request, so its Identifier differs
        // from the Start's; reusing it would read as a retransmitted Start and
        // make the peer resend its first fragment forever.
        assert_ne!(ack_eap.identifier, start_eap.identifier);

        let ack_tls = EapTlsPacket::from_eap_data(&ack_eap.data).unwrap();
        assert_eq!(ack_tls.flags.as_u8(), 0);
        assert_eq!(ack_tls.tls_message_length, None);
        assert!(ack_tls.tls_data.is_empty());

        // Send the final ClientHello fragment and finish the handshake.
        let last = EapTlsPacket::new(
            TlsFlags::new(false, false, false),
            None,
            client_hello[split..].to_vec(),
        )
        .to_eap_response(ack_eap.identifier);
        let mut request = access_request(3, &last, Some(&state));
        for _ in 0..64 {
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let mut challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    challenge
                        .add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    request = answer_challenge(&mut peer, &challenge);
                }
                AuthResult::Accept { msk, .. } => {
                    assert!(msk.expect("missing MSK") == peer.msk(), "the MSKs differ");
                    return;
                }
                other @ (AuthResult::Reject | AuthResult::Discard) => {
                    panic!("EAP-TLS rejected at id {}: {other:?}", request.identifier)
                }
            }
        }
        panic!("fragmented EAP-TLS conversation did not complete");
    }

    /// RFC 9190 §2.5 regression (interop with wpa_supplicant / FreeRADIUS over
    /// TLS 1.3): before EAP-Success the server MUST send a commitment message —
    /// a TLS application-data record of a single 0x00 octet — as its own
    /// EAP-Request, and send EAP-Success only after the peer acknowledges it.
    /// Without it, an OpenSSL-based peer derives no MSK and the authentication
    /// fails even though the TLS handshake succeeded. The exchange here is
    /// driven explicitly so the extra round and the 0x00 payload are asserted,
    /// not merely tolerated.
    #[test]
    fn eap_tls_tls13_sends_rfc9190_commitment_before_success() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);

        let mut request = identity_request();
        let mut challenges_after_app_data = 0usize;
        let (attributes, msk) = loop {
            assert!(
                request.identifier < 64,
                "EAP-TLS conversation did not converge"
            );
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    // Once the peer has seen the commitment, no further
                    // Challenge should carry TLS handshake data.
                    if !peer.app_data.is_empty() {
                        challenges_after_app_data += 1;
                    }
                    let mut challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    challenge
                        .add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    request = answer_challenge(&mut peer, &challenge);
                }
                AuthResult::Accept {
                    attributes, msk, ..
                } => break (attributes, msk),
                other @ (AuthResult::Reject | AuthResult::Discard) => {
                    panic!("EAP-TLS rejected at id {}: {other:?}", request.identifier)
                }
            }
        };

        // The peer received exactly the one-octet 0x00 commitment as TLS
        // application data, the hallmark of RFC 9190 §2.5 protected success.
        assert_eq!(
            peer.app_data,
            vec![0x00],
            "peer must receive the RFC 9190 commitment message (application data 0x00)"
        );
        // The commitment arrived as its own round: the peer saw it, then
        // answered once more (the ACK) before the Accept — no extra Challenge
        // carrying handshake data followed it.
        assert_eq!(
            challenges_after_app_data, 0,
            "EAP-Success must follow the commitment ACK with no further challenges"
        );

        // Success still carries the correct, peer-matching key material.
        let msk = msk.expect("EAP-TLS Accept must carry the MSK");
        assert!(
            msk == peer.msk(),
            "server MSK must match the peer after commitment"
        );
        let accept = packet_with(Code::AccessAccept, 0, attributes);
        let key_name = accept
            .find_attribute(AttributeType::EapKeyName as u8)
            .expect("EAP-Key-Name on the Access-Accept");
        assert_eq!(
            key_name.value,
            peer.session_id(),
            "EAP-Key-Name must equal the peer's derived Session-Id"
        );
    }

    /// An EAP-TLS handler that requires a client certificate chaining to the
    /// test CA (WebPKI verifier, as `require_client_cert = true` builds it).
    fn client_auth_handler(pki: &TestPki) -> EapAuthHandler {
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler.configure_tls_with_template("", client_auth_template(pki), false);
        handler
    }

    /// The template `require_client_cert = true` builds: WebPKI verifier
    /// over the test CA.
    fn client_auth_template(pki: &TestPki) -> Arc<EapTlsConfigTemplate> {
        use radius_proto::eap::eap_tls::build_client_cert_verifier;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let verifier = build_client_cert_verifier(&pki.ca_path).unwrap();
        Arc::new(
            EapTlsConfigTemplate::new(
                &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
                Some(verifier),
            )
            .unwrap(),
        )
    }

    /// A P-384 client certificate signed by the test CA with the given
    /// subject CN and SubjectAltNames, plus its PKCS#8 key.
    fn client_cert(
        pki: &TestPki,
        cn: &str,
        sans: Vec<rcgen::SanType>,
    ) -> (
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        client_cert_with(pki, cn, sans, Vec::new())
    }

    /// [`client_cert`] with further extensions.
    fn client_cert_with(
        pki: &TestPki,
        cn: &str,
        sans: Vec<rcgen::SanType>,
        extensions: Vec<rcgen::CustomExtension>,
    ) -> (
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.custom_extensions = extensions;
        let cert = params.signed_by(&key, &pki.ca_issuer).unwrap();
        (
            cert.der().clone(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    /// What `server.rs` does once an Access-Accept is certain.
    fn report_accept_sent(handler: &EapAuthHandler, request: &Packet, result: &AuthResult) {
        if matches!(result, AuthResult::Accept { .. }) {
            handler.accept_decided(request, true);
        }
    }

    /// Drive a whole EAP-TLS conversation for User-Name `user` (also the
    /// EAP-Response/Identity) and return the final non-Challenge result. An
    /// Accept is reported as sent, as `server.rs` does.
    fn run_eap_tls_as(handler: &EapAuthHandler, peer: &mut Supplicant, user: &str) -> AuthResult {
        let mut request = access_request_from_nas(
            1,
            &EapPacket::identity_response(1, user),
            None,
            user,
            "test-nas",
            None,
        );
        loop {
            assert!(
                request.identifier < 64,
                "EAP-TLS conversation did not converge"
            );
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    let eap_request = eap_from_radius_packet(&challenge).unwrap().unwrap();
                    let eap_response = peer.respond(&eap_request);
                    request = access_request_from_nas(
                        request.identifier.wrapping_add(1),
                        &eap_response,
                        Some(&state),
                        user,
                        "test-nas",
                        None,
                    );
                }
                other => {
                    report_accept_sent(handler, &request, &other);
                    return other;
                }
            }
        }
    }

    fn user_identity(local: &str) -> String {
        format!("{local}@usg.test")
    }

    /// RFC 5216 §5.2: the Peer-Id comes from the SubjectAltName. A matching
    /// rfc822Name admits the peer although the CN names something else, and
    /// the TLS 1.3 commitment and MSK follow as usual.
    #[test]
    fn eap_tls_accepts_cert_whose_san_matches_identity_cn_differs() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("sanuser");
        let (cert, key) = client_cert(
            &pki,
            "usg san test device",
            vec![rcgen::SanType::Rfc822Name(
                user.as_str().try_into().unwrap(),
            )],
        );
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        match run_eap_tls_as(&handler, &mut peer, &user) {
            AuthResult::Accept { msk, .. } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
            }
            other => panic!("expected Access-Accept, got {other:?}"),
        }
        assert_eq!(peer.app_data, vec![0x00], "RFC 9190 commitment expected");
    }

    /// Strict CN fallback (RFC 5216 §5.2 / RFC 9190 §2.2 local policy,
    /// modelled on RFC 6125 §6.4.4): a SAN that names someone else blocks the
    /// CN fallback even when the CN equals the User-Name. The reject comes
    /// before the commitment message, so no MSK is ever exported.
    #[test]
    fn eap_tls_rejects_san_mismatch_even_if_cn_matches() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("sanmismatch");
        let other = user_identity("someone-else");
        let (cert, key) = client_cert(
            &pki,
            &user,
            vec![rcgen::SanType::Rfc822Name(
                other.as_str().try_into().unwrap(),
            )],
        );
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        let result = run_eap_tls_as(&handler, &mut peer, &user);
        assert!(
            matches!(result, AuthResult::Reject),
            "SAN mismatch must be rejected, got {result:?}"
        );
        assert!(
            peer.app_data.is_empty(),
            "no RFC 9190 commitment may be sent to a rejected peer"
        );
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
    }

    /// Regression for existing deployments: a certificate with no SAN and
    /// the User-Name as its only CN is still accepted.
    #[test]
    fn eap_tls_accepts_cn_only_cert() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("cnuser");
        let (cert, key) = client_cert(&pki, &user, Vec::new());
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        match run_eap_tls_as(&handler, &mut peer, &user) {
            AuthResult::Accept { msk, .. } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
            }
            other => panic!("expected Access-Accept, got {other:?}"),
        }
    }

    /// A CN-only certificate naming a different user is rejected, as before.
    #[test]
    fn eap_tls_rejects_cn_only_cert_for_other_user() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let (cert, key) = client_cert(&pki, &user_identity("cnuser"), Vec::new());
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        let result = run_eap_tls_as(&handler, &mut peer, &user_identity("other"));
        assert!(matches!(result, AuthResult::Reject), "got {result:?}");
        assert!(peer.app_data.is_empty());
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
    }

    /// A UPN otherName (1.3.6.1.4.1.311.20.2.3) equal to the User-Name
    /// admits the peer; the domain part compares case-insensitively.
    #[test]
    fn eap_tls_accepts_upn_san() {
        use radius_proto::eap::peer_identity::UPN_OID;

        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("upnuser");
        let upn = user.replace("usg.test", "USG.test");
        let (cert, key) = client_cert(
            &pki,
            "usg upn test device",
            vec![rcgen::SanType::OtherName((
                UPN_OID.to_vec(),
                rcgen::OtherNameValue::Utf8String(upn),
            ))],
        );
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        match run_eap_tls_as(&handler, &mut peer, &user) {
            AuthResult::Accept { msk, .. } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
            }
            other => panic!("expected Access-Accept, got {other:?}"),
        }
    }

    /// An EAP-TLS handler whose rustls config requests no client
    /// certificate, registered with the given client-certificate requirement.
    /// With `true` this stands in for a verifier or resumption regression: the
    /// configuration says a certificate is mandatory, the handshake did not
    /// enforce it.
    fn server_only_handler(pki: &TestPki, client_cert_required: bool) -> EapAuthHandler {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let template = EapTlsConfigTemplate::from_cert_config(&TlsCertificateConfig::simple(
            pki.cert_path.clone(),
            pki.key_path.clone(),
        ))
        .unwrap();
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler.configure_tls_with_template("", Arc::new(template), client_cert_required);
        handler
    }

    /// RFC-004 hardening: when the configuration requires client
    /// certificates, a handshake that completes without one is rejected with
    /// `no_peer_certificate` before the RFC 9190 commitment and key export,
    /// instead of skipping the identity binding.
    #[test]
    fn eap_tls_rejects_certless_handshake_when_client_cert_required() {
        let pki = gen_pki();
        let handler = server_only_handler(&pki, true);
        let user = user_identity("nocert");
        let mut peer = Supplicant::new(&pki);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert!(
            peer.app_data.is_empty(),
            "no RFC 9190 commitment may be sent to a rejected peer"
        );
        let failed = lines_with(&log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("no_peer_certificate"));
        assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
    }

    #[test]
    fn eap_tls_server_only_mode_rejects_certless_peer() {
        let pki = gen_pki();
        let handler = server_only_handler(&pki, false);
        let mut peer = Supplicant::new(&pki);

        let result = run_eap_tls_as(&handler, &mut peer, &user_identity("anyone"));
        assert!(matches!(result, AuthResult::Reject));
        assert!(peer.app_data.is_empty());
    }

    /// `configure_from_config` carries `eap.tls.require_client_cert` into
    /// the EAP-TLS registration, and into the TEAP one when `eap.teap_tls`
    /// is absent (the Phase 1 certificate is then bound too).
    #[test]
    fn configure_from_config_records_client_cert_requirement() {
        use crate::config::{EapConfig, EapTlsConfig};

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        for required in [true, false] {
            let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
            let cfg = EapConfig {
                server_status: None,
                enable_tls: true,
                enable_teap: true,
                session_idle_timeout_secs: 120,
                max_sessions: 4096,
                tls_session_resumption: true,
                tls: EapTlsConfig {
                    cert_path: pki.cert_path.clone(),
                    key_path: pki.key_path.clone(),
                    ca_path: Some(pki.ca_path.clone()),
                    require_client_cert: required,
                    revocation: None,
                    allow_anonymous_identity: false,
                },
                teap_tls: None,
            };
            let result = handler.configure_from_config(&cfg);
            if !required {
                assert!(result.unwrap_err().contains("require_client_cert"));
                continue;
            }
            result.unwrap();
            let configs = handler.tls_configs.read().unwrap();
            assert_eq!(configs[""].client_cert_required, required);
            assert_eq!(configs["teap_"].client_cert_required, required);
        }
    }

    /// RFC 5216 (TLS 1.2): a client certificate whose SAN matches the
    /// User-Name is accepted, and the server's MSK equals the peer's
    /// RFC 5216 §2.3 MSK. TLS 1.2 has no commitment message.
    #[test]
    fn eap_tls12_accepts_matching_san() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("tls12user");
        let (cert, key) = client_cert(
            &pki,
            "usg tls12 test device",
            vec![rcgen::SanType::Rfc822Name(
                user.as_str().try_into().unwrap(),
            )],
        );
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert, key)),
            &[&rustls::version::TLS12],
        ));

        match run_eap_tls_as(&handler, &mut peer, &user) {
            AuthResult::Accept { msk, .. } => {
                assert!(
                    msk.expect("MSK on Accept") == peer.msk_tls12(),
                    "the MSKs differ"
                );
            }
            _ => panic!("expected Access-Accept"),
        }
        assert!(peer.app_data.is_empty(), "TLS 1.2 has no commitment");
    }

    /// RFC 5216 (TLS 1.2): a SAN naming someone else is rejected even though
    /// the CN equals the User-Name; no Access-Accept, so no MSK is released.
    #[test]
    fn eap_tls12_rejects_san_mismatch() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("tls12mismatch");
        let other = user_identity("someone-else");
        let (cert, key) = client_cert(
            &pki,
            &user,
            vec![rcgen::SanType::Rfc822Name(
                other.as_str().try_into().unwrap(),
            )],
        );
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert, key)),
            &[&rustls::version::TLS12],
        ));

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert_eq!(
            peer.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        let failed = lines_with(&log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("san_mismatch"));
        assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        // RFC 5216 §2.1.3: the plaintext alert arrives before the server's
        // ChangeCipherSpec, so the peer is still handshaking.
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
        assert!(peer.conn.is_handshaking());
        assert_eq!(lines_with(&log, ALERT_SENT).len(), 1);
    }

    // ---- TLS alert on identity rejects (RFC 5216 §2.1.3, RFC 9190 §2.1.4) ----

    /// Where [`drive_to_alert`] stops: the peer has just read the server's
    /// TLS alert and the conversation awaits its answer.
    struct AlertPoint {
        state: Vec<u8>,
        /// Identifier of the EAP-Request that carried (the end of) the alert.
        eap_identifier: u8,
        /// RADIUS Identifier for the next Access-Request.
        radius_identifier: u8,
        /// Access-Challenges the server sent from the first alert fragment
        /// on (1 unless the alert was fragmented).
        alert_requests: usize,
    }

    /// Run an EAP-TLS conversation for `user` until the peer has received a
    /// TLS alert. Panics if the conversation ends first.
    fn drive_to_alert(handler: &EapAuthHandler, peer: &mut Supplicant, user: &str) -> AlertPoint {
        let mut request = access_request_from_nas(
            1,
            &EapPacket::identity_response(1, user),
            None,
            user,
            "test-nas",
            None,
        );
        let mut alert_requests = 0;
        for _ in 0..2048 {
            let AuthResult::Challenge {
                state, attributes, ..
            } = handler.authenticate_request(&request, secret())
            else {
                panic!("conversation ended before a TLS alert");
            };
            let challenge = packet_with(Code::AccessChallenge, request.identifier, attributes);
            let eap_request = eap_from_radius_packet(&challenge).unwrap().unwrap();
            if peer.conn.peer_certificates().is_some() || alert_requests > 0 {
                alert_requests += 1;
            }
            let eap_response = peer.respond(&eap_request);
            let radius_identifier = request.identifier.wrapping_add(1);
            if peer.received_alert.is_some() {
                return AlertPoint {
                    state,
                    eap_identifier: eap_request.identifier,
                    radius_identifier,
                    alert_requests,
                };
            }
            request = access_request_from_nas(
                radius_identifier,
                &eap_response,
                Some(&state),
                user,
                "test-nas",
                None,
            );
        }
        panic!("EAP-TLS conversation did not converge");
    }

    /// Send `eap` as the answer at `point` for User-Name `user`.
    fn answer_alert(
        handler: &EapAuthHandler,
        point: &AlertPoint,
        user: &str,
        eap: &EapPacket,
    ) -> AuthResult {
        let request = access_request_from_nas(
            point.radius_identifier,
            eap,
            Some(&point.state),
            user,
            "test-nas",
            None,
        );
        handler.authenticate_request(&request, secret())
    }

    /// A TLS 1.3 peer whose certificate names someone other than `user`.
    fn mismatched_peer(pki: &TestPki, user: &str) -> Supplicant {
        let other = format!("not-{user}");
        let (cert, key) = client_cert(pki, "usg alert test device", vec![email_san(&other)]);
        Supplicant::from_config(Supplicant::client_config(
            pki,
            Some((cert, key)),
            &[&rustls::version::TLS13],
        ))
    }

    /// Builds a peer's answer to the alert Request from its Identifier.
    type AlertAnswer = Box<dyn Fn(u8) -> EapPacket>;

    /// RFC 9190 §2.5 / RFC 5216 §2.1.3: after the alert, every answer
    /// (the expected ACK, garbage, a restart ClientHello, an M-bit fragment,
    /// an unparsable packet, a Nak, another Type) ends in Access-Reject; none is parsed
    /// into a restart, a method switch, a commitment or keys.
    #[test]
    fn eap_tls_any_response_after_alert_rejects() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("alertuser");
        let mut fresh = Supplicant::new(&pki);
        let client_hello = fresh.pending_tls();
        let answers: Vec<(&str, AlertAnswer)> = vec![
            ("ack", Box::new(Supplicant::ack)),
            (
                "garbage",
                Box::new(|id| Supplicant::tls_response(id, vec![0x16, 0x03, 0x03, 0xff])),
            ),
            (
                "client hello",
                Box::new(move |id| Supplicant::tls_response(id, client_hello.clone())),
            ),
            (
                "more fragments",
                Box::new(|id| {
                    EapTlsPacket::new(TlsFlags::new(true, true, false), Some(64), vec![0x16; 8])
                        .to_eap_response(id)
                }),
            ),
            (
                "malformed",
                Box::new(|id| EapPacket::new(EapCode::Response, id, Some(EapType::Tls), vec![])),
            ),
            (
                "nak",
                Box::new(|id| EapPacket::new(EapCode::Response, id, Some(EapType::Nak), vec![13])),
            ),
            (
                "another method",
                Box::new(|id| {
                    EapPacket::new(EapCode::Response, id, Some(EapType::Md5Challenge), vec![0])
                }),
            ),
        ];
        for (name, answer) in answers {
            let mut peer = mismatched_peer(&pki, &user);
            let (result, log) = capture_logs(|| {
                let point = drive_to_alert(&handler, &mut peer, &user);
                answer_alert(&handler, &point, &user, &answer(point.eap_identifier))
            });
            assert_eq!(result, AuthResult::Reject, "answer: {name}");
            assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
            assert!(peer.app_data.is_empty(), "answer: {name}");
            assert_eq!(lines_with(&log, ALERT_SENT).len(), 1, "answer: {name}");
            assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        }
    }

    /// RFC 3748 §4.1: only the Response to the alert Request is claimed; one
    /// with another Identifier is silently discarded and the conversation
    /// still ends in Reject.
    #[test]
    fn eap_tls_alert_response_with_stale_identifier_is_discarded() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("alertstale");
        let mut peer = mismatched_peer(&pki, &user);
        let point = drive_to_alert(&handler, &mut peer, &user);

        let stale = Supplicant::ack(point.eap_identifier.wrapping_sub(1));
        assert_eq!(
            answer_alert(&handler, &point, &user, &stale),
            AuthResult::Discard
        );
        let ack = Supplicant::ack(point.eap_identifier);
        assert_eq!(
            answer_alert(&handler, &point, &user, &ack),
            AuthResult::Reject
        );
    }

    /// RFC 5216 §2.1.5: at the smallest fragment size the 24-octet TLS 1.3
    /// alert record takes two EAP-TLS Requests, then the ACK gets Reject.
    #[test]
    fn eap_tls_alert_fragments_at_minimum_mtu() {
        let pki = gen_pki();
        let mut handler = client_auth_handler(&pki);
        handler.set_max_fragment_size(16);
        let user = user_identity("alertmtu");
        let mut peer = mismatched_peer(&pki, &user);

        let point = drive_to_alert(&handler, &mut peer, &user);
        assert_eq!(point.alert_requests, 2, "alert split over two Requests");
        let ack = Supplicant::ack(point.eap_identifier);
        assert_eq!(
            answer_alert(&handler, &point, &user, &ack),
            AuthResult::Reject
        );
    }

    /// Fail closed after the alert: the Reject releases the conversation,
    /// and the same answer (or a restart ClientHello) sent again under the
    /// old State neither revives it nor reaches the commitment, keys or a
    /// second alert.
    #[test]
    fn eap_tls_alert_reject_releases_conversation() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("alertreplay");
        let mut peer = mismatched_peer(&pki, &user);
        let mut fresh = Supplicant::new(&pki);
        let client_hello = fresh.pending_tls();

        let (results, log) = capture_logs(|| {
            let point = drive_to_alert(&handler, &mut peer, &user);
            assert_eq!(handler.active_session_count(), 1);
            let ack = Supplicant::ack(point.eap_identifier);
            let first = answer_alert(&handler, &point, &user, &ack);
            let sessions_after = handler.active_session_count();
            let replay = answer_alert(&handler, &point, &user, &ack);
            let restart = answer_alert(
                &handler,
                &point,
                &user,
                &Supplicant::tls_response(point.eap_identifier, client_hello),
            );
            (first, sessions_after, replay, restart)
        });
        let (first, sessions_after, replay, restart) = results;
        assert_eq!(first, AuthResult::Reject);
        assert_eq!(sessions_after, 0, "conversation released on Reject");
        for later in [&replay, &restart] {
            assert!(
                !matches!(
                    later,
                    AuthResult::Accept { .. } | AuthResult::Challenge { .. }
                ),
                "a stale State must not continue the conversation"
            );
        }
        assert_eq!(handler.active_session_count(), 0);
        assert_eq!(lines_with(&log, ALERT_SENT).len(), 1);
        assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        assert!(peer.app_data.is_empty(), "no RFC 9190 commitment");
    }

    /// RFC 5216 §2.1.3 over TLS 1.2: the 7-octet plaintext alert fits one
    /// Request even at the smallest fragment size, and the peer, still
    /// handshaking, gets EAP-Failure after its ACK.
    #[test]
    fn eap_tls12_alert_at_minimum_mtu_is_one_request() {
        let pki = gen_pki();
        let mut handler = client_auth_handler(&pki);
        handler.set_max_fragment_size(16);
        let user = user_identity("alertmtu12");
        let other = format!("not-{user}");
        let (cert, key) = client_cert(&pki, "usg alert test device", vec![email_san(&other)]);
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert, key)),
            &[&rustls::version::TLS12],
        ));

        let point = drive_to_alert(&handler, &mut peer, &user);
        assert_eq!(point.alert_requests, 1, "TLS 1.2 alert in one Request");
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
        assert!(peer.conn.is_handshaking());
        let ack = Supplicant::ack(point.eap_identifier);
        assert_eq!(
            answer_alert(&handler, &point, &user, &ack),
            AuthResult::Reject
        );
    }

    /// A TLS 1.2 Certificate handshake message wrapped in its own plaintext
    /// record (RFC 5246 §6.2.1 type handshake(22), §7.4.2 certificate(11)).
    fn tls12_certificate_record(cert: &[u8]) -> Vec<u8> {
        let u24 = |n: usize| u32::try_from(n).unwrap().to_be_bytes()[1..].to_vec();
        let mut list = u24(cert.len());
        list.extend_from_slice(cert);
        let mut body = u24(list.len());
        body.extend(list);
        let mut handshake = vec![11];
        handshake.extend(u24(body.len()));
        handshake.extend(body);
        let mut record = vec![22, 3, 3];
        record.extend(u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend(handshake);
        record
    }

    /// RFC 9190 §2.5: a Nak answering the alert Request ends in Reject, not
    /// a method switch, even when the reject left the handshake state at
    /// `Started`: in TLS 1.2 a peer can pipeline its Certificate behind the
    /// ClientHello, and rustls refuses it in the first round.
    #[test]
    fn eap_tls_nak_after_alert_on_pipelined_tls12_certificate_rejects() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let (cert, key) = client_cert(
            &pki,
            "usg pipelined device",
            vec![email_san("other@usg.test")],
        );
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert.clone(), key)),
            &[&rustls::version::TLS12],
        ));

        let (result, log) = capture_logs(|| {
            let AuthResult::Challenge {
                state, attributes, ..
            } = handler.authenticate_request(&identity_request(), secret())
            else {
                panic!("expected EAP-TLS Start");
            };
            let start = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 1, attributes))
                .unwrap()
                .unwrap();
            let mut flight = peer.pending_tls();
            flight.extend(tls12_certificate_record(&cert));
            let first = Supplicant::tls_response(start.identifier, flight);
            let AuthResult::Challenge { attributes, .. } =
                handler.authenticate_request(&access_request(2, &first, Some(&state)), secret())
            else {
                panic!("expected the alert Challenge");
            };
            let alert = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 2, attributes))
                .unwrap()
                .unwrap();
            let alert_data = EapTlsPacket::from_eap_data(&alert.data).unwrap().tls_data;
            // The first round's queue is the server flight (never sent
            // before the reject) followed by the plaintext fatal
            // access_denied alert; rustls's output is forwarded as is.
            assert!(alert_data.ends_with(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31]));
            let nak = EapPacket::new(
                EapCode::Response,
                alert.identifier,
                Some(EapType::Nak),
                vec![EapType::Teap.as_u8()],
            );
            handler.authenticate_request(&access_request(3, &nak, Some(&state)), secret())
        });
        assert_eq!(result, AuthResult::Reject);
        assert_eq!(lines_with(&log, ALERT_SENT).len(), 1);
        assert_eq!(
            lines_with(&log, "EAP-Nak after the method had started").len(),
            1
        );
    }

    // ---- TLS alert on failures rustls detects itself (RFC 5216 §2.1.3,
    // RFC 9190 §2.1.4, RFC 9930 §3.9.2) ----

    /// A client verifier that accepts what `inner` accepts and then reports
    /// the certificate as revoked, as the CRL/OCSP verifier does.
    #[derive(Debug)]
    struct EverythingRevoked(Arc<dyn rustls::server::danger::ClientCertVerifier>);

    impl rustls::server::danger::ClientCertVerifier for EverythingRevoked {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            self.0.root_hint_subjects()
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            self.0.verify_client_cert(end_entity, intermediates, now)?;
            Err(rustls::CertificateError::Revoked.into())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    /// The handshake failures rustls detects, beyond identity rejects.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum TlsFailure {
        UntrustedCert,
        RevokedCert,
        NoCert,
        /// CertificateVerify signed with a key that is not the certificate's.
        BadCertificateVerify,
    }

    impl TlsFailure {
        const ALL: [Self; 4] = [
            Self::UntrustedCert,
            Self::RevokedCert,
            Self::NoCert,
            Self::BadCertificateVerify,
        ];

        /// RFC 8446 §6.2 / RFC 5246 §7.2.2 description for this failure.
        fn alert(self) -> AlertDescription {
            match self {
                Self::UntrustedCert => AlertDescription::UnknownCA,
                Self::RevokedCert => AlertDescription::CertificateRevoked,
                Self::NoCert => AlertDescription::CertificateRequired,
                Self::BadCertificateVerify => AlertDescription::DecryptError,
            }
        }

        /// The configuration of a peer that fails this way. Its certificate
        /// always names `user`, so the identity binding is never the cause.
        fn peer_config(
            self,
            pki: &TestPki,
            user: &str,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> Arc<ClientConfig> {
            let issue =
                |from: &TestPki| client_cert(from, "usg failing device", vec![email_san(user)]);
            let resolver = match self {
                Self::UntrustedCert => {
                    let (cert, key) = issue(&gen_pki_named("USG Rogue CA"));
                    Some(presents(vec![cert], &key))
                }
                Self::RevokedCert => {
                    let (cert, key) = issue(pki);
                    Some(presents(vec![cert], &key))
                }
                Self::NoCert => None,
                Self::BadCertificateVerify => {
                    let (cert, _) = issue(pki);
                    let (_, other_key) = issue(pki);
                    Some(presents(vec![cert], &other_key))
                }
            };
            Supplicant::client_config_with(pki, resolver, versions)
        }

        /// The verifier of the server this failure is tested against.
        fn verifier(self, pki: &TestPki) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let webpki =
                radius_proto::eap::eap_tls::build_client_cert_verifier(&pki.ca_path).unwrap();
            if self == Self::RevokedCert {
                Arc::new(EverythingRevoked(webpki))
            } else {
                webpki
            }
        }

        fn tls_handler(self, pki: &TestPki) -> EapAuthHandler {
            let template = EapTlsConfigTemplate::new(
                &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
                Some(self.verifier(pki)),
            )
            .unwrap();
            let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
            handler.configure_tls_with_template("", Arc::new(template), true);
            handler
        }

        fn teap_handler(self, pki: &TestPki, user: &str) -> EapAuthHandler {
            let config = radius_proto::eap::eap_tls::build_server_config_with_client_verifier(
                &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
                Some(self.verifier(pki)),
            )
            .unwrap();
            let mut inner = SimpleAuthHandler::new();
            inner.add_user(user, teap_password());
            let mut handler = EapAuthHandler::new(Arc::new(inner));
            handler.configure_teap_with_client_auth("", Arc::new(config), true);
            handler
        }
    }

    const BOTH_TLS_VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
        [&rustls::version::TLS13, &rustls::version::TLS12];

    /// Run an EAP-TLS conversation that must end in `expected` before the
    /// EAP-Failure: one alert, the peer's ACK, Reject, nothing released.
    fn assert_eap_tls_alert_then_reject(
        handler: &EapAuthHandler,
        peer: &mut Supplicant,
        user: &str,
        expected: AlertDescription,
        case: &str,
    ) -> String {
        let (result, log) = capture_logs(|| {
            let point = drive_to_alert(handler, peer, user);
            assert_eq!(handler.active_session_count(), 1, "{case}");
            let ack = Supplicant::ack(point.eap_identifier);
            answer_alert(handler, &point, user, &ack)
        });
        assert_eq!(result, AuthResult::Reject, "{case}");
        assert_eq!(peer.received_alert, Some(expected), "{case}");
        assert!(peer.app_data.is_empty(), "no commitment: {case}");
        let sent = lines_with(&log, ALERT_SENT);
        assert_eq!(sent.len(), 1, "{case}");
        assert!(sent[0].contains("from_tls_stack"), "{case}");
        assert_eq!(lines_with(&log, "TLS processing error").len(), 1, "{case}");
        assert!(
            lines_with(&log, "peer identity verification failed").is_empty(),
            "not an identity reject: {case}"
        );
        assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        assert_eq!(handler.active_session_count(), 0, "released: {case}");
        log
    }

    /// Every failure rustls detects from the client's second flight sends
    /// its alert before the EAP-Failure, over TLS 1.3 (encrypted) and
    /// TLS 1.2 (plaintext).
    #[test]
    fn eap_tls_handshake_failures_send_their_alert_then_reject() {
        for failure in TlsFailure::ALL {
            for version in BOTH_TLS_VERSIONS {
                let pki = gen_pki();
                let handler = failure.tls_handler(&pki);
                let user = user_identity("failing");
                let mut peer =
                    Supplicant::from_config(failure.peer_config(&pki, &user, &[version]));
                assert_eap_tls_alert_then_reject(
                    &handler,
                    &mut peer,
                    &user,
                    failure.alert(),
                    &format!("{failure:?} {:?}", version.version),
                );
            }
        }
    }

    /// After an alert rustls chose, as after an identity reject, a valid
    /// restart or a Nak cannot revive the conversation.
    #[test]
    fn eap_tls_restart_after_stack_alert_rejects() {
        let pki = gen_pki();
        let failure = TlsFailure::UntrustedCert;
        let handler = failure.tls_handler(&pki);
        let user = user_identity("restart");
        let (cert, key) = client_cert(&pki, "usg good device", vec![email_san(&user)]);
        let good = Supplicant::client_config(&pki, Some((cert, key)), &[&rustls::version::TLS13]);
        for nak in [false, true] {
            let config = failure.peer_config(&pki, &user, &[&rustls::version::TLS13]);
            let mut peer = Supplicant::from_config(config);
            let point = drive_to_alert(&handler, &mut peer, &user);
            let answer = if nak {
                EapPacket::new(
                    EapCode::Response,
                    point.eap_identifier,
                    Some(EapType::Nak),
                    vec![EapType::Tls.as_u8()],
                )
            } else {
                let hello = Supplicant::from_config(Arc::clone(&good)).pending_tls();
                Supplicant::tls_response(point.eap_identifier, hello)
            };
            assert_eq!(
                answer_alert(&handler, &point, &user, &answer),
                AuthResult::Reject,
                "nak: {nak}"
            );
            assert_eq!(handler.active_session_count(), 0);
        }
    }

    /// A ClientHello rustls refuses (only RSA suites offered to a server
    /// with an ECDSA certificate) is answered with the plaintext alert
    /// handshake_failure(40), RFC 5246 §7.2, although no server flight was
    /// ever sent. The octets are written from the RFC, not from rustls.
    #[test]
    fn eap_tls_refused_client_hello_sends_plaintext_alert() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("refusedhello");
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        let provider = rustls::crypto::CryptoProvider {
            cipher_suites: vec![
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut peer = Supplicant::from_config(Arc::new(config));
        assert_eap_tls_alert_then_reject(
            &handler,
            &mut peer,
            &user,
            AlertDescription::HandshakeFailure,
            "refused ClientHello",
        );
        assert_eq!(
            peer.last_tls_message,
            [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
        );
    }

    /// RFC 5216 §2.1.5: the alert follows a client Certificate flight that
    /// arrived in several fragments.
    #[test]
    fn eap_tls_alert_after_fragmented_client_flight() {
        for version in BOTH_TLS_VERSIONS {
            let pki = gen_pki();
            let failure = TlsFailure::UntrustedCert;
            let handler = failure.tls_handler(&pki);
            let user = user_identity("fragmented");
            let mut peer = Supplicant::from_config(failure.peer_config(&pki, &user, &[version]));
            peer.fragment_size = 200;
            assert_eap_tls_alert_then_reject(
                &handler,
                &mut peer,
                &user,
                failure.alert(),
                "fragmented flight",
            );
            assert!(peer.fragments_sent >= 3, "{}", peer.fragments_sent);
        }
    }

    /// A chain that makes the client flight larger than the 4096 octets
    /// rustls takes per read: accepted when it is trusted, answered with the
    /// alert when it is not.
    #[test]
    fn eap_tls_client_flight_over_4096_octets() {
        for version in BOTH_TLS_VERSIONS {
            let pki = gen_pki();
            let rogue = gen_pki_named("USG Rogue CA");
            let user = user_identity("longchain");
            let long_chain = |issuer: &TestPki| {
                let (cert, key) = client_cert(issuer, "usg chain device", vec![email_san(&user)]);
                let mut chain = vec![cert];
                chain.extend((0..12).map(|_| client_cert(issuer, "filler", vec![]).0));
                assert!(chain.iter().map(|c| c.len()).sum::<usize>() > 4096);
                Supplicant::client_config_with(&pki, Some(presents(chain, &key)), &[version])
            };
            let handler = TlsFailure::UntrustedCert.tls_handler(&pki);

            let mut good = Supplicant::from_config(long_chain(&pki));
            good.fragment_size = 1000;
            let AuthResult::Accept { msk, .. } = run_eap_tls_as(&handler, &mut good, &user) else {
                panic!("expected Access-Accept for a trusted long chain");
            };
            let peer_msk = if *version == rustls::version::TLS13 {
                good.msk()
            } else {
                good.msk_tls12()
            };
            assert!(msk.expect("MSK on Accept") == peer_msk, "the MSKs differ");

            let mut bad = Supplicant::from_config(long_chain(&rogue));
            bad.fragment_size = 1000;
            assert_eap_tls_alert_then_reject(
                &handler,
                &mut bad,
                &user,
                AlertDescription::UnknownCA,
                "untrusted long chain",
            );
        }
    }

    /// A peer that never answers the alert is bounded by the idle timeout,
    /// and its late answer does not revive the conversation.
    #[test]
    fn eap_tls_unanswered_alert_is_reaped() {
        let pki = gen_pki();
        let failure = TlsFailure::UntrustedCert;
        let handler = failure.tls_handler(&pki);
        let user = user_identity("silent");
        let config = failure.peer_config(&pki, &user, &[&rustls::version::TLS13]);
        let mut peer = Supplicant::from_config(config);
        let point = drive_to_alert(&handler, &mut peer, &user);
        assert_eq!(handler.active_session_count(), 1);

        let (idle, _) = handler.session_limits();
        assert_eq!(
            handler.reap_idle_at(EapAuthHandler::now_secs() + idle + 2),
            1
        );
        assert_eq!(handler.active_session_count(), 0);
        let late = Supplicant::ack(point.eap_identifier);
        assert_eq!(
            answer_alert(&handler, &point, &user, &late),
            AuthResult::Reject
        );
    }

    /// RFC 9930 §3.9.2: a failed Phase 1 handshake sends the same alerts in
    /// an EAP-TEAP Request; Phase 2 never starts and no key is released.
    #[test]
    fn eap_teap_phase1_failures_send_their_alert_then_reject() {
        for failure in TlsFailure::ALL {
            for version in BOTH_TLS_VERSIONS {
                let case = format!("{failure:?} {:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("teapfailing");
                let handler = failure.teap_handler(&pki, &user);
                // Fragmented client flights, RFC 9930 §3.10.
                let mut peer =
                    TeapPeer::from_config(failure.peer_config(&pki, &user, &[version]), 200);
                peer.inner_username = Some(user.clone());

                let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, &user));
                assert_eq!(result, AuthResult::Reject, "{case}");
                assert_eq!(peer.received_alert, Some(failure.alert()), "{case}");
                assert_eq!(peer.server_result, None, "no Phase 2: {case}");
                let sent = lines_with(&log, TEAP_ALERT_SENT);
                assert_eq!(sent.len(), 1, "{case}");
                assert!(sent[0].contains("from_tls_stack"), "{case}");
                assert_eq!(
                    lines_with(&log, "continue_eap_teap: response after TLS alert").len(),
                    1,
                    "{case}"
                );
                assert!(!log.contains("MSK emitted"), "{case}");
                assert_eq!(handler.active_session_count(), 0, "released: {case}");
            }
        }
    }

    // ---- TLS session resumption re-checks the peer (RFC 9190 §5.7) ----

    /// What [`SwitchableVerifier`] makes of a certificate from now on.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum CertFate {
        Good,
        Revoked,
        /// Verified at a time after the certificate's notAfter.
        Expired,
        /// Verified between the notAfter of [`intermediate_ca`] and that of
        /// the end-entity certificate.
        IntermediateExpired,
    }

    impl CertFate {
        fn alert(self) -> Option<AlertDescription> {
            match self {
                Self::Good => None,
                Self::Revoked => Some(AlertDescription::CertificateRevoked),
                Self::Expired | Self::IntermediateExpired => {
                    Some(AlertDescription::CertificateExpired)
                }
            }
        }
    }

    /// The WebPKI verifier over the test CA, whose view of the certificate
    /// can change between two conversations.
    #[derive(Debug)]
    struct SwitchableVerifier {
        inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
        fate: std::sync::Mutex<CertFate>,
    }

    impl SwitchableVerifier {
        fn new(pki: &TestPki) -> Arc<Self> {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            Arc::new(Self {
                inner: radius_proto::eap::eap_tls::build_client_cert_verifier(&pki.ca_path)
                    .unwrap(),
                fate: std::sync::Mutex::new(CertFate::Good),
            })
        }

        fn set(&self, fate: CertFate) {
            *self.fate.lock().unwrap() = fate;
        }
    }

    impl rustls::server::danger::ClientCertVerifier for SwitchableVerifier {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            self.inner.root_hint_subjects()
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            // Later than rcgen's default notAfter (year 4096).
            const YEAR_5000: u64 = 95_617_584_000;
            const YEAR_3500: u64 = 48_282_220_800;
            let at = |secs| {
                rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs))
            };
            let fate = *self.fate.lock().unwrap();
            let now = match fate {
                CertFate::Expired => at(YEAR_5000),
                CertFate::IntermediateExpired => at(YEAR_3500),
                CertFate::Good | CertFate::Revoked => now,
            };
            let verified = self
                .inner
                .verify_client_cert(end_entity, intermediates, now)?;
            if fate == CertFate::Revoked {
                return Err(rustls::CertificateError::Revoked.into());
            }
            Ok(verified)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// The EAP server configuration over `verifier`, as a template.
    fn switchable_template(
        pki: &TestPki,
        verifier: &Arc<SwitchableVerifier>,
    ) -> Arc<EapTlsConfigTemplate> {
        let verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> = verifier.clone();
        Arc::new(
            EapTlsConfigTemplate::new(
                &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
                Some(verifier),
            )
            .unwrap(),
        )
    }

    /// `config` with session store and tickets on, as a library caller could
    /// pass it in (the rustls defaults, and tickets on request).
    fn with_resumption(config: &rustls::ServerConfig) -> Arc<rustls::ServerConfig> {
        let mut config = config.clone();
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
        config.send_tls13_tickets = 4;
        config.max_tls13_tickets = 4;
        Arc::new(config)
    }

    /// Give the peer a TLS session it can offer: handshakes outside EAP with
    /// `server`, the second of which must resume (the control: the sessions
    /// the peer holds are usable, so a later full handshake is the EAP
    /// server's doing).
    fn give_peer_a_session(server: &Arc<rustls::ServerConfig>, peer: &Arc<ClientConfig>) {
        for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
            let mut client = Supplicant::from_config(Arc::clone(peer)).conn;
            for _ in 0..4 {
                let (mut up, mut down) = (Vec::new(), Vec::new());
                while client.wants_write() {
                    client.write_tls(&mut up).unwrap();
                }
                if !up.is_empty() {
                    assert_eq!(server.read_tls(&mut &up[..]).unwrap(), up.len());
                    server.process_new_packets().unwrap();
                }
                while server.wants_write() {
                    server.write_tls(&mut down).unwrap();
                }
                if !down.is_empty() {
                    assert_eq!(client.read_tls(&mut &down[..]).unwrap(), down.len());
                    client.process_new_packets().unwrap();
                }
            }
            assert_eq!(client.handshake_kind(), Some(expected));
        }
    }

    /// The conversation ran a full handshake and got no NewSessionTicket.
    fn assert_full_without_ticket(conn: &ClientConnection, case: &str) {
        assert_eq!(
            conn.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "{case}"
        );
        assert_eq!(conn.tls13_tickets_received(), 0, "{case}");
    }

    const FULL: rustls::HandshakeKind = rustls::HandshakeKind::Full;
    const RESUMED: rustls::HandshakeKind = rustls::HandshakeKind::Resumed;
    /// The debug line of a session that was offered and refused.
    const NOT_RESUMED: &str = "EAP session not resumed or not stored";

    /// Run EAP-TLS and require Access-Accept after a `kind` handshake, with
    /// the peer's MSK and (TLS 1.3) the RFC 9190 §2.5 commitment. Returns the
    /// peer and the authorized identity.
    fn assert_eap_tls_accept(
        handler: &EapAuthHandler,
        config: &Arc<ClientConfig>,
        user: &str,
        kind: rustls::HandshakeKind,
        case: &str,
    ) -> (Supplicant, Option<String>) {
        let mut peer = Supplicant::from_config(Arc::clone(config));
        let (result, log) = capture_logs(|| run_eap_tls_as(handler, &mut peer, user));
        let AuthResult::Accept {
            msk,
            authorized_identity,
            ..
        } = result
        else {
            panic!("expected Access-Accept: {case}");
        };
        assert_eq!(peer.conn.handshake_kind(), Some(kind), "{case}");
        let tls13 = peer.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let (peer_msk, commitment): (_, &[u8]) = if tls13 {
            (peer.msk(), &[0x00])
        } else {
            (peer.msk_tls12(), &[])
        };
        assert!(msk.expect("MSK on Accept") == peer_msk, "MSKs: {case}");
        assert_eq!(peer.app_data, commitment, "commitment: {case}");
        let success = lines_with(&log, "continue_eap_tls: success");
        assert_eq!(success.len(), 1, "{case}");
        let field = format!("resumed={}", kind == RESUMED);
        assert!(success[0].contains(&field), "logged: {case}");
        (peer, authorized_identity)
    }

    /// Run EAP-TEAP and require Access-Accept after a `kind` Phase 1
    /// handshake and a Phase 2, with the peer's MSK.
    fn assert_teap_accept(
        handler: &EapAuthHandler,
        config: &Arc<ClientConfig>,
        user: &str,
        kind: rustls::HandshakeKind,
        case: &str,
    ) -> TeapPeer {
        let mut peer = teap_peer(config, user);
        let (result, log) = run_teap_logged(handler, &mut peer, user);
        let AuthResult::Accept { msk, .. } = result else {
            panic!("expected Access-Accept: {case}");
        };
        assert_eq!(peer.conn.handshake_kind(), Some(kind), "{case}");
        assert_eq!(peer.server_result, Some(TeapResult::Success), "{case}");
        assert!(msk.expect("MSK on Accept") == peer.msk(), "MSKs: {case}");
        let success = lines_with(&log, "continue_eap_teap: success");
        assert_eq!(success.len(), 1, "{case}");
        let field = format!("resumed={}", kind == RESUMED);
        assert!(success[0].contains(&field), "logged: {case}");
        peer
    }

    fn teap_peer(config: &Arc<ClientConfig>, user: &str) -> TeapPeer {
        let mut peer = TeapPeer::from_config(Arc::clone(config), 4096);
        peer.inner_username = Some(user.to_string());
        peer
    }

    /// A peer configuration for `user`, with its certificate and its own
    /// session store.
    fn peer_config(
        pki: &TestPki,
        user: &str,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Arc<ClientConfig> {
        let auth = client_cert(pki, "usg device", vec![email_san(user)]);
        Supplicant::client_config(pki, Some(auth), &[version])
    }

    fn eap_tls_handler(template: &Arc<EapTlsConfigTemplate>) -> EapAuthHandler {
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler.configure_tls_with_template("", Arc::clone(template), true);
        handler
    }

    /// An EAP-TEAP handler over `template` whose user `user` has `password`.
    fn eap_teap_handler(
        template: &Arc<EapTlsConfigTemplate>,
        required: bool,
        user: &str,
        password: &str,
    ) -> EapAuthHandler {
        let mut inner = SimpleAuthHandler::new();
        inner.add_user(user, password);
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler.configure_teap_with_template("", Arc::clone(template), required);
        handler
    }

    /// Where a conversation's TLS configuration comes from when it must
    /// never resume.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum NoResumption {
        /// A library caller's `ServerConfig`, itself with resumption on.
        RawConfig,
        /// `eap.tls_session_resumption = false`, both methods on `eap.tls`.
        SwitchedOff,
        /// The same with an `eap.teap_tls` block of its own.
        SwitchedOffOwnTeapTls,
    }

    const NO_RESUMPTION: [NoResumption; 3] = [
        NoResumption::RawConfig,
        NoResumption::SwitchedOff,
        NoResumption::SwitchedOffOwnTeapTls,
    ];

    /// An `eap` block for `pki` with both methods enabled.
    fn eap_config(
        pki: &TestPki,
        own_teap_tls: bool,
        tls_session_resumption: bool,
    ) -> crate::config::EapConfig {
        crate::config::EapConfig {
            server_status: None,
            enable_tls: true,
            enable_teap: true,
            session_idle_timeout_secs: 120,
            max_sessions: 4096,
            tls_session_resumption,
            teap_tls: own_teap_tls.then(|| eap_tls_block(pki)),
            tls: eap_tls_block(pki),
        }
    }

    impl NoResumption {
        /// Configure EAP-TEAP or EAP-TLS for `handler`.
        fn configure(
            self,
            handler: &mut EapAuthHandler,
            teap: bool,
            pki: &TestPki,
            raw: Arc<rustls::ServerConfig>,
        ) {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let own_teap_tls = match self {
                Self::RawConfig if teap => {
                    return handler.configure_teap_with_client_auth("", raw, true);
                }
                Self::RawConfig => {
                    return handler.configure_tls_with_client_auth("", raw, true);
                }
                Self::SwitchedOff => false,
                Self::SwitchedOffOwnTeapTls => true,
            };
            let cfg = crate::config::EapConfig {
                server_status: None,
                enable_tls: !teap,
                enable_teap: teap,
                ..eap_config(pki, own_teap_tls, false)
            };
            handler.configure_from_config(&cfg).unwrap();
        }
    }

    /// Length of the session ID in the ServerHello that starts `flight`.
    fn session_id_len(flight: &EapPacket) -> u8 {
        let flight = EapTlsPacket::from_eap_data(&flight.data).unwrap();
        // Record header 5, handshake header 4, version 2, random 32.
        assert_eq!((flight.tls_data[0], flight.tls_data[5]), (22, 2));
        flight.tls_data[43]
    }

    /// Where resumption is off, a peer that holds a TLS session gets a full
    /// handshake on every EAP-TLS conversation and no new ticket, over TLS
    /// 1.3 and 1.2.
    #[test]
    fn eap_tls_offered_session_gets_full_handshake() {
        for version in BOTH_TLS_VERSIONS {
            for source in NO_RESUMPTION {
                if source != NoResumption::RawConfig
                    && version.version == rustls::ProtocolVersion::TLSv1_3
                {
                    continue;
                }
                let case = format!("{:?} {source:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("fullagain");
                let config = peer_config(&pki, &user, version);
                let resumable = with_resumption(client_auth_template(&pki).base());
                give_peer_a_session(&resumable, &config);
                let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
                source.configure(&mut handler, false, &pki, resumable);
                for _ in 0..2 {
                    assert_eap_tls_full_accept(&handler, &config, &user, &case);
                }
                if version.version == rustls::ProtocolVersion::TLSv1_2 {
                    let mut peer = Supplicant::from_config(Arc::clone(&config));
                    let (_, flight) = open_with_hello(&handler, &user, |start| peer.respond(start));
                    assert_eq!(session_id_len(&flight), 0, "{case}");
                }
            }
        }
    }

    /// The same for EAP-TEAP Phase 1.
    #[test]
    fn eap_teap_offered_session_gets_full_handshake() {
        for version in BOTH_TLS_VERSIONS {
            for source in NO_RESUMPTION {
                let case = format!("{:?} {source:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("teapagain");
                let config = peer_config(&pki, &user, version);
                let resumable = with_resumption(client_auth_template(&pki).base());
                give_peer_a_session(&resumable, &config);
                let mut inner = SimpleAuthHandler::new();
                inner.add_user(&user, teap_password());
                let mut handler = EapAuthHandler::new(Arc::new(inner));
                source.configure(&mut handler, true, &pki, resumable);
                for _ in 0..2 {
                    assert_teap_full_accept(&handler, &config, &user, &case);
                }
                if version.version == rustls::ProtocolVersion::TLSv1_2 {
                    let mut peer = teap_peer(&config, &user);
                    let (_, flight) = open_with_hello(&handler, &user, |start| peer.respond(start));
                    assert_eq!(session_id_len(&flight), 0, "{case}");
                }
            }
        }
    }

    /// `template` with `eap.tls_session_resumption = false`.
    fn never_resuming(template: Arc<EapTlsConfigTemplate>) -> Arc<EapTlsConfigTemplate> {
        let template = Arc::into_inner(template).expect("not shared yet");
        Arc::new(template.with_session_resumption(false))
    }

    /// [`assert_eap_tls_accept`] after a full handshake without a ticket.
    fn assert_eap_tls_full_accept(
        handler: &EapAuthHandler,
        config: &Arc<ClientConfig>,
        user: &str,
        case: &str,
    ) {
        let (peer, _) = assert_eap_tls_accept(handler, config, user, FULL, case);
        assert_full_without_ticket(&peer.conn, case);
    }

    /// [`assert_teap_accept`] after a full handshake without a ticket.
    fn assert_teap_full_accept(
        handler: &EapAuthHandler,
        config: &Arc<ClientConfig>,
        user: &str,
        case: &str,
    ) {
        let peer = assert_teap_accept(handler, config, user, FULL, case);
        assert_full_without_ticket(&peer.conn, case);
    }

    /// A certificate revoked or expired after a first accepted conversation
    /// is refused on the next one with its TLS alert, although the peer
    /// offers a session. Resumption is off.
    #[test]
    fn eap_tls_rejects_cert_revoked_or_expired_since_last_conversation() {
        for version in BOTH_TLS_VERSIONS {
            for fate in [CertFate::Revoked, CertFate::Expired] {
                let case = format!("{:?} {fate:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("laterbad");
                let (cert, key) = client_cert(&pki, "usg device", vec![email_san(&user)]);
                let config = Supplicant::client_config(&pki, Some((cert, key)), &[version]);
                let verifier = SwitchableVerifier::new(&pki);
                let template = never_resuming(switchable_template(&pki, &verifier));
                give_peer_a_session(&with_resumption(template.base()), &config);
                let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
                handler.configure_tls_with_template("", template, true);

                assert_eap_tls_full_accept(&handler, &config, &user, &case);
                verifier.set(fate);
                let mut peer = Supplicant::from_config(config);
                assert_eap_tls_alert_then_reject(
                    &handler,
                    &mut peer,
                    &user,
                    fate.alert().unwrap(),
                    &case,
                );
            }
        }
    }

    /// RFC 9190 §2.2, §2.1.4: the certificate is bound to the User-Name of
    /// each conversation. A second one that names someone else, or (with an
    /// anonymous identity) another realm, gets `access_denied` although the
    /// peer offers a session. Resumption is off.
    #[test]
    fn eap_tls_identity_mismatch_on_second_conversation_gets_access_denied() {
        for version in BOTH_TLS_VERSIONS {
            let pki = gen_pki();
            let handler = eap_tls_handler(&never_resuming(client_auth_template(&pki)));
            let user = user_identity("first");
            let (cert, key) = client_cert(&pki, "usg device", vec![email_san(&user)]);
            let config = Supplicant::client_config(&pki, Some((cert, key)), &[version]);
            give_peer_a_session(&with_resumption(client_auth_template(&pki).base()), &config);
            assert_eap_tls_full_accept(&handler, &config, &user, "first");

            let mut peer = Supplicant::from_config(Arc::clone(&config));
            let (result, log) =
                capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user_identity("second")));
            assert_eq!(result, AuthResult::Reject);
            assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
            assert!(peer.app_data.is_empty(), "no commitment");
            assert_eq!(lines_with(&log, ALERT_SENT).len(), 1);
            assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
            // The refusal does not affect the rightful user.
            assert_eap_tls_full_accept(&handler, &config, &user, "third");
        }

        let pki = gen_pki();
        let mut handler = eap_tls_handler(&never_resuming(client_auth_template(&pki)));
        handler.set_tls_allow_anonymous_identity("", true).unwrap();
        let sans = vec![email_san(&user_identity("sanuser"))];
        let (cert, key) = client_cert(&pki, "usg anon test device", sans);
        let config = Supplicant::client_config(&pki, Some((cert, key)), &[&rustls::version::TLS13]);
        give_peer_a_session(&with_resumption(client_auth_template(&pki).base()), &config);
        assert_eap_tls_full_accept(&handler, &config, "@usg.test", "anonymous");
        let mut peer = Supplicant::from_config(config);
        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@other.test"));
        assert_anon_reject(&result, &peer, &log, "anonymous_realm_mismatch");
    }

    /// A certificate revoked or expired since the last EAP-TEAP conversation
    /// fails Phase 1 with its TLS alert (RFC 9930 §3.9.2). Resumption is off: a
    /// raw `ServerConfig`.
    #[test]
    fn eap_teap_rejects_cert_revoked_or_expired_since_last_conversation() {
        for version in BOTH_TLS_VERSIONS {
            for fate in [CertFate::Revoked, CertFate::Expired] {
                let case = format!("{:?} {fate:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("teaplaterbad");
                let (cert, key) = client_cert(&pki, "usg device", vec![email_san(&user)]);
                let config = Supplicant::client_config(&pki, Some((cert, key)), &[version]);
                let verifier = SwitchableVerifier::new(&pki);
                let template = switchable_template(&pki, &verifier);
                give_peer_a_session(&with_resumption(template.base()), &config);
                let mut inner = SimpleAuthHandler::new();
                inner.add_user(&user, teap_password());
                let mut handler = EapAuthHandler::new(Arc::new(inner));
                handler.configure_teap_with_client_auth("", Arc::clone(template.base()), true);

                assert_teap_full_accept(&handler, &config, &user, &case);
                verifier.set(fate);
                let mut peer = TeapPeer::from_config(config, 4096);
                peer.inner_username = Some(user.clone());
                let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, &user));
                assert_eq!(result, AuthResult::Reject, "{case}");
                assert_eq!(peer.received_alert, fate.alert(), "{case}");
                assert_eq!(peer.server_result, None, "no Phase 2: {case}");
                assert_eq!(lines_with(&log, TEAP_ALERT_SENT).len(), 1, "{case}");
                assert!(!log.contains("MSK emitted"), "{case}");
            }
        }
    }

    /// RFC 9427 §4: a peer whose certificate is still good resumes, again
    /// and again, with the commitment message on TLS 1.3 only.
    #[test]
    fn eap_tls_resumes_valid_certificate_repeatedly() {
        for version in BOTH_TLS_VERSIONS {
            let case = format!("{:?}", version.version);
            let pki = gen_pki();
            let user = user_identity("resumes");
            let config = peer_config(&pki, &user, version);
            let handler = eap_tls_handler(&client_auth_template(&pki));
            for kind in [FULL, RESUMED, RESUMED, RESUMED] {
                assert_eap_tls_accept(&handler, &config, &user, kind, &case);
            }
        }
    }

    /// Embedded EAP-TLS and both configured TEAP variants can resume.
    #[test]
    fn configured_handlers_resume() {
        let pki = gen_pki();
        let user = user_identity("configured");
        let config = peer_config(&pki, &user, &rustls::version::TLS13);
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certs = TlsCertificateConfig::new(
            pki.cert_path.clone(),
            pki.key_path.clone(),
            Some(pki.ca_path.clone()),
            true,
        );
        let new_handler = || {
            let mut inner = SimpleAuthHandler::new();
            inner.add_user(&user, teap_password());
            EapAuthHandler::new(Arc::new(inner))
        };
        let mut handler = new_handler();
        handler.configure_tls("", certs.clone()).unwrap();
        let tls12 = peer_config(&pki, &user, &rustls::version::TLS12);
        for kind in [FULL, RESUMED] {
            assert_eap_tls_accept(&handler, &tls12, &user, kind, "configure_tls");
        }
        let mut handler = new_handler();
        handler.configure_teap("", certs).unwrap();
        for kind in [FULL, RESUMED] {
            assert_teap_accept(&handler, &config, &user, kind, "configure_teap");
        }

        for own_teap_tls in [false, true] {
            let cfg = eap_config(&pki, own_teap_tls, true);
            let mut handler = new_handler();
            handler.configure_from_config(&cfg).unwrap();
            {
                let configs = handler.tls_configs.read().unwrap();
                let [tls, teap] = ["", "teap_"].map(|k| configs[k].template.as_ref().unwrap());
                assert!(
                    !Arc::ptr_eq(tls, teap),
                    "EAP-TLS and TEAP use distinct profiles"
                );
            }
            for kind in [FULL, RESUMED] {
                assert_teap_accept(&handler, &config, &user, kind, "configure_from_config");
            }
        }
    }

    /// The `eap.tls` block for `pki`, with client certificates required.
    fn eap_tls_block(pki: &TestPki) -> crate::config::EapTlsConfig {
        crate::config::EapTlsConfig {
            cert_path: pki.cert_path.clone(),
            key_path: pki.key_path.clone(),
            ca_path: Some(pki.ca_path.clone()),
            require_client_cert: true,
            revocation: None,
            allow_anonymous_identity: false,
        }
    }

    /// An intermediate CA under the test CA that expires in the year 3000,
    /// and its issuer.
    fn intermediate_ca(
        pki: &TestPki,
    ) -> (
        CertificateDer<'static>,
        rcgen::Issuer<'static, rcgen::KeyPair>,
    ) {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "USG Test Intermediate");
        params.not_after = rcgen::date_time_ymd(3000, 1, 1);
        let cert = params.signed_by(&key, &pki.ca_issuer).unwrap();
        (cert.der().clone(), Issuer::new(params, key))
    }

    /// A peer configuration whose certificate comes from [`intermediate_ca`].
    fn peer_config_with_intermediate(
        pki: &TestPki,
        user: &str,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Arc<ClientConfig> {
        let (ca, issuer) = intermediate_ca(pki);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![email_san(user)];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, &issuer).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let chain = vec![cert.der().clone(), ca];
        Supplicant::client_config_with(pki, Some(presents(chain, &key)), &[version])
    }

    const BAD_FATES: [CertFate; 3] = [
        CertFate::Revoked,
        CertFate::Expired,
        CertFate::IntermediateExpired,
    ];

    /// The one refusal line of a session that was offered, with its code.
    fn assert_refused(log: &str, code: &str, case: &str) {
        let refused = lines_with(log, NOT_RESUMED);
        assert_eq!(refused.len(), 1, "{case}");
        assert!(refused[0].contains(code), "{case}");
    }

    /// A certificate (or its intermediate) revoked or expired after a login
    /// that left a resumable session: the session is refused, the full
    /// handshake runs, and its verifier rejects with the TLS alert.
    #[test]
    fn eap_tls_revoked_or_expired_since_login_gets_full_handshake_and_alert() {
        for version in BOTH_TLS_VERSIONS {
            for fate in BAD_FATES {
                let case = format!("{:?} {fate:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("laterbad");
                let config = peer_config_with_intermediate(&pki, &user, version);
                let verifier = SwitchableVerifier::new(&pki);
                let handler = eap_tls_handler(&switchable_template(&pki, &verifier));
                for kind in [FULL, RESUMED] {
                    assert_eap_tls_accept(&handler, &config, &user, kind, &case);
                }
                verifier.set(fate);
                let mut peer = Supplicant::from_config(config.clone());
                let alert = fate.alert().unwrap();
                let log =
                    assert_eap_tls_alert_then_reject(&handler, &mut peer, &user, alert, &case);
                assert_refused(&log, "certificate_refused", &case);
                // Reinstated: the refused session does not come back.
                verifier.set(CertFate::Good);
                assert_eap_tls_accept(&handler, &config, &user, FULL, &case);
            }
        }
    }

    /// RFC 9190 §5.7: a session is bound to the User-Name of each
    /// conversation. Offered under another name it is refused, and the full
    /// handshake ends with `access_denied`; the rightful user can still log
    /// in.
    #[test]
    fn resumed_other_identity_gets_access_denied() {
        for version in BOTH_TLS_VERSIONS {
            let case = format!("{:?}", version.version);
            let pki = gen_pki();
            let user = user_identity("first");
            let config = peer_config(&pki, &user, version);
            let handler = eap_tls_handler(&client_auth_template(&pki));
            assert_eap_tls_accept(&handler, &config, &user, FULL, &case);

            let mut peer = Supplicant::from_config(Arc::clone(&config));
            let (result, log) =
                capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user_identity("second")));
            assert_eq!(result, AuthResult::Reject);
            assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
            assert!(peer.app_data.is_empty(), "no commitment");
            assert_eq!(lines_with(&log, ALERT_SENT).len(), 1);
            assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
            assert_refused(&log, "identity_mismatch", &case);

            for kind in [FULL, RESUMED] {
                assert_eap_tls_accept(&handler, &config, &user, kind, &case);
            }
        }
    }

    /// RFC 9190 §2.1.8: a resumed anonymous conversation takes the Peer-Id
    /// from the stored certificate again; another realm is refused.
    #[test]
    fn anonymous_resumption_rebinds_peer_id() {
        let pki = gen_pki();
        let user = user_identity("sanuser");
        let config = peer_config(&pki, &user, &rustls::version::TLS13);
        let handler = anon_handler(&pki, true);
        for kind in [FULL, RESUMED] {
            let (_, authorized) =
                assert_eap_tls_accept(&handler, &config, "@usg.test", kind, "anonymous");
            assert!(authorized.as_deref() == Some(user.as_str()), "the Peer-Id");
        }
        let mut peer = Supplicant::from_config(config);
        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@other.test"));
        assert_anon_reject(&result, &peer, &log, "anonymous_realm_mismatch");
        assert_refused(&log, "identity_mismatch", "other realm");
    }

    /// Start an EAP-TLS conversation for `user` and send `hello` as the
    /// peer's first TLS message; returns the server's State and EAP-Request.
    fn open_with_hello(
        handler: &EapAuthHandler,
        user: &str,
        hello: impl FnOnce(&EapPacket) -> EapPacket,
    ) -> (Vec<u8>, EapPacket) {
        let send = |id, eap: &EapPacket, state: Option<&[u8]>| {
            let request = access_request_from_nas(id, eap, state, user, "test-nas", None);
            let AuthResult::Challenge {
                state, attributes, ..
            } = handler.authenticate_request(&request, secret())
            else {
                panic!("expected a Challenge");
            };
            let challenge = packet_with(Code::AccessChallenge, id, attributes);
            (state, eap_from_radius_packet(&challenge).unwrap().unwrap())
        };
        let (state, start) = send(1, &EapPacket::identity_response(1, user), None);
        send(2, &hello(&start), Some(&state))
    }

    /// TLS 1.2 session IDs travel in clear. Someone who replays the
    /// ClientHello of a resumption under the right User-Name gets the
    /// abbreviated server flight but cannot answer it, so no Accept; the
    /// session is used up, and its owner falls back to a full handshake.
    #[test]
    fn replayed_session_id_gets_no_accept() {
        let pki = gen_pki();
        let user = user_identity("observed");
        let config = peer_config(&pki, &user, &rustls::version::TLS12);
        let handler = eap_tls_handler(&client_auth_template(&pki));
        assert_eap_tls_accept(&handler, &config, &user, FULL, "owner");

        let captured = Supplicant::from_config(Arc::clone(&config)).pending_tls();
        let (state, flight) = open_with_hello(&handler, &user, |start| {
            Supplicant::tls_response(start.identifier, captured)
        });
        assert_eq!(session_id_len(&flight), 32, "resumed by its ID");
        let flight = EapTlsPacket::from_eap_data(&flight.data).unwrap();
        let sent: usize = flight.tls_data.len();
        assert!(sent < 400, "abbreviated: no server certificate");

        // ChangeCipherSpec and a made-up encrypted Finished.
        let mut forged = vec![20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 40];
        forged.extend((0..40).map(|_| rand::random::<u8>()));
        let eap = Supplicant::tls_response(outstanding(&handler, &state), forged);
        let request = access_request_from_nas(3, &eap, Some(&state), &user, "test-nas", None);
        assert!(!matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Accept { .. }
        ));
        assert_eap_tls_accept(&handler, &config, &user, FULL, "owner again");
    }

    /// RFC 5246 §7.2: a resumption that is not completed invalidates the
    /// session, although the peer offers the same session ID again.
    #[test]
    fn failed_resumption_invalidates_session() {
        let pki = gen_pki();
        let user = user_identity("dropped");
        let config = peer_config(&pki, &user, &rustls::version::TLS12);
        let handler = eap_tls_handler(&client_auth_template(&pki));
        for kind in [FULL, RESUMED] {
            assert_eap_tls_accept(&handler, &config, &user, kind, "before");
        }
        let mut peer = Supplicant::from_config(Arc::clone(&config));
        open_with_hello(&handler, &user, |start| peer.respond(start));
        assert_eap_tls_accept(&handler, &config, &user, FULL, "after");
    }

    /// RFC 9427 §4, §5.1: EAP-TEAP over TLS 1.3 resumes Phase 1 and runs
    /// Phase 2 with its Crypto-Binding, with and without a client
    /// certificate.
    #[test]
    fn eap_teap_resumes_phase1_and_runs_phase2() {
        for with_cert in [true, false] {
            let case = format!("with_cert={with_cert}");
            let pki = gen_pki();
            let user = user_identity("teapresumes");
            let version = &rustls::version::TLS13;
            let (config, template) = if with_cert {
                let template = client_auth_template(&pki);
                (peer_config(&pki, &user, version), template)
            } else {
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
                let certs =
                    TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone());
                let template = Arc::new(EapTlsConfigTemplate::new(&certs, None).unwrap());
                (Supplicant::client_config(&pki, None, &[version]), template)
            };
            let handler = eap_teap_handler(&template, with_cert, &user, teap_password());
            for kind in [FULL, RESUMED, RESUMED] {
                assert_teap_accept(&handler, &config, &user, kind, &case);
            }
        }
    }

    /// RFC 9930 §3.5 bypasses Phase 2 when a TLS 1.2 session is resumed, so
    /// this server, which never does, resumes none.
    #[test]
    fn eap_teap_tls12_is_not_resumed() {
        let pki = gen_pki();
        let user = user_identity("teap12");
        let config = peer_config(&pki, &user, &rustls::version::TLS12);
        let template = client_auth_template(&pki);
        let handler = eap_teap_handler(&template, true, &user, teap_password());
        for _ in 0..3 {
            assert_teap_accept(&handler, &config, &user, FULL, "TLS 1.2");
        }
    }

    /// A resumed Phase 1 proves nothing about the inner credentials: a wrong
    /// password, or one changed since, fails and ends the session.
    #[test]
    fn eap_teap_resumed_phase1_rejects_wrong_or_changed_password() {
        for changed in [false, true] {
            let case = format!("changed={changed}");
            let pki = gen_pki();
            let user = user_identity("teapwrong");
            let config = peer_config(&pki, &user, &rustls::version::TLS13);
            let template = client_auth_template(&pki);
            let mut handler = eap_teap_handler(&template, true, &user, teap_password());
            assert_teap_accept(&handler, &config, &user, FULL, &case);

            let other = format!("{}x", teap_password());
            let mut peer = teap_peer(&config, &user);
            if changed {
                handler = eap_teap_handler(&template, true, &user, &other);
            } else {
                peer.password = Some(other);
            }
            let (result, log) = run_teap_logged(&handler, &mut peer, &user);
            assert_eq!(peer.conn.handshake_kind(), Some(RESUMED), "{case}");
            assert_eq!(result, AuthResult::Reject, "{case}");
            assert_eq!(peer.server_result, Some(TeapResult::Failure), "{case}");
            assert!(!log.contains("MSK emitted"), "{case}");

            // The ticket of the failed conversation is worthless.
            let handler = eap_teap_handler(&template, true, &user, teap_password());
            assert_teap_accept(&handler, &config, &user, FULL, &case);
        }
    }

    /// RFC 9427 §3: rustls sends the ticket before inner authentication, so
    /// a peer that then fails holds one. It resumes nothing.
    #[test]
    fn teap_ticket_before_inner_auth_is_useless() {
        let pki = gen_pki();
        let user = user_identity("teapearly");
        let config = peer_config(&pki, &user, &rustls::version::TLS13);
        let handler = eap_teap_handler(&client_auth_template(&pki), true, &user, teap_password());
        let mut peer = teap_peer(&config, &user);
        peer.password = Some(format!("{}x", teap_password()));
        assert_eq!(
            run_teap_as(&handler, &mut peer, &user).0,
            AuthResult::Reject
        );
        assert_eq!(peer.conn.tls13_tickets_received(), 1, "the premise");
        for kind in [FULL, RESUMED] {
            assert_teap_accept(&handler, &config, &user, kind, "after the failure");
        }
    }

    /// As for EAP-TLS: the Phase 1 certificate is re-checked, and the full
    /// handshake sends the alert (RFC 9930 §3.9.2).
    #[test]
    fn eap_teap_revoked_or_expired_since_login_gets_alert() {
        for version in BOTH_TLS_VERSIONS {
            for fate in BAD_FATES {
                let case = format!("{:?} {fate:?}", version.version);
                let pki = gen_pki();
                let user = user_identity("teaplaterbad");
                let config = peer_config_with_intermediate(&pki, &user, version);
                let verifier = SwitchableVerifier::new(&pki);
                let template = switchable_template(&pki, &verifier);
                let handler = eap_teap_handler(&template, true, &user, teap_password());
                assert_teap_accept(&handler, &config, &user, FULL, &case);
                verifier.set(fate);
                let mut peer = teap_peer(&config, &user);
                let (result, log) = run_teap_logged(&handler, &mut peer, &user);
                assert_eq!(result, AuthResult::Reject, "{case}");
                assert_eq!(peer.received_alert, fate.alert(), "{case}");
                assert_eq!(peer.server_result, None, "no Phase 2: {case}");
                assert_eq!(lines_with(&log, TEAP_ALERT_SENT).len(), 1, "{case}");
                assert!(!log.contains("MSK emitted"), "{case}");
                if version.version == rustls::ProtocolVersion::TLSv1_3 {
                    assert_refused(&log, "certificate_refused", &case);
                }
            }
        }
    }

    /// RFC 9427 §4: a session is never resumed across EAP types, although
    /// both methods share the template (`eap.teap_tls` absent) and the peer
    /// offers it.
    #[test]
    fn no_resumption_across_methods() {
        let pki = gen_pki();
        let user = user_identity("crossing");
        let config = peer_config(&pki, &user, &rustls::version::TLS13);
        let template = client_auth_template(&pki);
        let tls = eap_tls_handler(&template);
        let teap = eap_teap_handler(&template, true, &user, teap_password());
        assert_eap_tls_accept(&tls, &config, &user, FULL, "EAP-TLS first");
        assert_teap_accept(&teap, &config, &user, FULL, "EAP-TLS to EAP-TEAP");
        assert_eap_tls_accept(&tls, &config, &user, FULL, "EAP-TEAP to EAP-TLS");
        assert_eap_tls_accept(&tls, &config, &user, RESUMED, "control");
    }

    /// An Accept the server never confirms stores nothing, and the waiting
    /// session is dropped after a while.
    #[test]
    fn accept_without_decision_stores_no_session() {
        let pki = gen_pki();
        let user = user_identity("undecided");
        let config = peer_config(&pki, &user, &rustls::version::TLS13);
        let handler = eap_tls_handler(&client_auth_template(&pki));
        let waiting = || handler.undecided_accepts.lock().unwrap().len();
        for round in 0..2 {
            let mut peer = Supplicant::from_config(Arc::clone(&config));
            let (mut eap, mut state) = (EapPacket::identity_response(1, &user), None);
            let accepted = (1..64).any(|id| {
                let state_ref = state.as_deref();
                let request = access_request_from_nas(id, &eap, state_ref, &user, "test-nas", None);
                match handler.authenticate_request(&request, secret()) {
                    AuthResult::Challenge {
                        state: s,
                        attributes,
                        ..
                    } => {
                        let challenge = packet_with(Code::AccessChallenge, id, attributes);
                        eap = peer.respond(&eap_from_radius_packet(&challenge).unwrap().unwrap());
                        state = Some(s);
                        false
                    }
                    AuthResult::Accept { .. } => true,
                    _ => panic!("rejected"),
                }
            });
            assert!(accepted);
            assert_eq!(peer.conn.handshake_kind(), Some(FULL));
            assert_eq!(waiting(), round + 1);
        }
        handler.reap_idle_at(EapAuthHandler::now_secs() + ACCEPT_DECISION_SECS + 5);
        assert_eq!(waiting(), 0);
    }

    /// The server reports CHAP and PAP Accepts through the same call. One that
    /// carries the State of an accepted EAP conversation neither stores nor
    /// drops that conversation's session (RFC 9427 §3).
    #[test]
    fn decision_on_another_request_leaves_the_session_waiting() {
        let pki = gen_pki();
        let user = user_identity("undecided");
        let config = peer_config(&pki, &user, &rustls::version::TLS13);
        let handler = eap_tls_handler(&client_auth_template(&pki));
        let waiting = || handler.undecided_accepts.lock().unwrap().len();
        // Returns the request the handler accepted, not reported to it yet.
        let log_in = |expected| {
            let mut peer = Supplicant::from_config(Arc::clone(&config));
            let (mut eap, mut state) = (EapPacket::identity_response(1, &user), None);
            for id in 1..64 {
                let state_ref = state.as_deref();
                let request = access_request_from_nas(id, &eap, state_ref, &user, "test-nas", None);
                match handler.authenticate_request(&request, secret()) {
                    AuthResult::Challenge {
                        state: s,
                        attributes,
                        ..
                    } => {
                        let challenge = packet_with(Code::AccessChallenge, id, attributes);
                        eap = peer.respond(&eap_from_radius_packet(&challenge).unwrap().unwrap());
                        state = Some(s);
                    }
                    AuthResult::Accept { .. } => {
                        assert_eq!(peer.conn.handshake_kind(), Some(expected));
                        return request;
                    }
                    _ => panic!("rejected"),
                }
            }
            panic!("the conversation did not converge");
        };

        let request = log_in(FULL);
        let state = request.find_attribute(AttributeType::State as u8).unwrap();
        let mut other = Packet::new(
            Code::AccessRequest,
            request.identifier,
            generate_request_authenticator(),
        );
        other.add_attribute(state.clone());
        for accepted in [true, false] {
            handler.accept_decided(&other, accepted);
            assert_eq!(waiting(), 1, "accepted: {accepted}");
        }
        // The entry owns the session, so the other request stored nothing.
        handler.accept_decided(&request, true);
        assert_eq!(waiting(), 0);
        log_in(RESUMED);
    }

    // ---- resumption through the server's request path (RFC 9427 §3) ----

    /// A supplicant of either method.
    trait Peer {
        fn answer(&mut self, request: &EapPacket) -> EapPacket;
        fn conn(&self) -> &ClientConnection;
        fn saw_protected_success(&self) -> bool;
        /// The TLS alert the server sent, if any.
        fn received_alert(&self) -> Option<AlertDescription>;
    }

    impl Peer for Supplicant {
        fn answer(&mut self, request: &EapPacket) -> EapPacket {
            self.respond(request)
        }
        fn conn(&self) -> &ClientConnection {
            &self.conn
        }
        fn saw_protected_success(&self) -> bool {
            self.app_data == [0]
        }
        fn received_alert(&self) -> Option<AlertDescription> {
            self.received_alert
        }
    }

    impl Peer for TeapPeer {
        fn answer(&mut self, request: &EapPacket) -> EapPacket {
            self.respond(request)
        }
        fn conn(&self) -> &ClientConnection {
            &self.conn
        }
        fn saw_protected_success(&self) -> bool {
            self.server_result == Some(TeapResult::Success)
        }
        fn received_alert(&self) -> Option<AlertDescription> {
            self.received_alert
        }
    }

    /// Run a conversation of `user` through `RadiusServer::process_request`,
    /// which alone decides about the session. Returns the code of the final
    /// reply and the handshake kind.
    async fn log_in_through_server(
        cfg: &Arc<ServerConfig>,
        teap: bool,
        config: &Arc<ClientConfig>,
        user: &str,
    ) -> (Code, Option<rustls::HandshakeKind>) {
        let (code, kind, _, _) = observed_login(cfg, teap, config, user, || {}).await;
        (code, kind)
    }

    async fn observed_login(
        cfg: &Arc<ServerConfig>,
        teap: bool,
        config: &Arc<ClientConfig>,
        user: &str,
        on_success: impl Fn(),
    ) -> (
        Code,
        Option<rustls::HandshakeKind>,
        bool,
        Option<AlertDescription>,
    ) {
        let mut protected = false;
        let mut peer: Box<dyn Peer> = if teap {
            Box::new(teap_peer(config, user))
        } else {
            Box::new(Supplicant::from_config(Arc::clone(config)))
        };
        let nas = "10.0.0.1:1812".parse().unwrap();
        let (mut eap, mut state) = (EapPacket::identity_response(1, user), None::<Vec<u8>>);
        for id in 1..64 {
            let request =
                access_request_from_nas(id, &eap, state.as_deref(), user, "test-nas", None);
            let reply = send(cfg, nas, &request.encode().unwrap()).await;
            let reply = Packet::decode(&reply.unwrap().expect("a reply")).unwrap();
            if reply.code != Code::AccessChallenge {
                return (
                    reply.code,
                    peer.conn().handshake_kind(),
                    protected,
                    peer.received_alert(),
                );
            }
            state = reply
                .find_attribute(AttributeType::State as u8)
                .map(|a| a.value.clone());
            eap = peer.answer(&eap_from_radius_packet(&reply).unwrap().unwrap());
            if !protected && peer.saw_protected_success() {
                protected = true;
                on_success();
            }
        }
        panic!("the conversation did not converge");
    }

    const METHODS: [(bool, &rustls::SupportedProtocolVersion); 3] = [
        (false, &rustls::version::TLS13),
        (false, &rustls::version::TLS12),
        (true, &rustls::version::TLS13),
    ];

    /// The handler as the `usg-radius` binary builds it from the `eap` block
    /// over an inner handler, driven by the server alone: a handler or
    /// wrapper that lost the `accept_decided` call would never resume.
    #[tokio::test]
    async fn sessions_resume_through_the_server_request_path() {
        for (teap, version) in METHODS {
            let case = format!("teap={teap} {:?}", version.version);
            let pki = gen_pki();
            let user = user_identity("throughserver");
            let config = peer_config(&pki, &user, version);
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let mut inner = SimpleAuthHandler::new();
            inner.add_user(&user, teap_password());
            let inner: Arc<dyn AuthHandler> = Arc::new(inner);
            let mut handler = EapAuthHandler::new(inner);
            if !teap && version.version == rustls::ProtocolVersion::TLSv1_3 {
                handler.configure_tls_with_template("", client_auth_template(&pki), true);
            } else {
                handler
                    .configure_from_config(&crate::config::EapConfig {
                        server_status: None,
                        enable_tls: !teap,
                        enable_teap: teap,
                        ..eap_config(&pki, false, true)
                    })
                    .unwrap();
            }
            let handler = Arc::new(handler);
            let cfg = server_config(Arc::clone(&handler));
            for kind in [FULL, RESUMED, RESUMED] {
                let outcome = log_in_through_server(&cfg, teap, &config, &user).await;
                assert_eq!(outcome, (Code::AccessAccept, Some(kind)), "{case}");
                assert!(handler.undecided_accepts.lock().unwrap().is_empty());
                assert_eq!(handler.active_session_count(), 0, "{case}");
            }
        }
    }

    /// An inner handler whose attribute lookup can be made to fail.
    struct FlakyAttributes {
        users: SimpleAuthHandler,
        fail: std::sync::atomic::AtomicBool,
        oversized: std::sync::atomic::AtomicBool,
    }

    impl AuthHandler for FlakyAttributes {
        fn authenticate(&self, username: &str, password: &str) -> bool {
            self.users.authenticate(username, password)
        }
        fn get_user_password(&self, username: &str) -> Option<String> {
            self.users.get_user_password(username)
        }
        fn try_accept_attributes(
            &self,
            _username: &str,
        ) -> Result<Vec<Attribute>, crate::server::AttributeLookupError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(crate::server::AttributeLookupError);
            }
            if self.oversized.load(Ordering::SeqCst) {
                // The base attributes fit. Adding the EAP keys and signature does not.
                return Ok(vec![Attribute::new(11, vec![b'a'; 248]).unwrap(); 16]);
            }
            Ok(Vec::new())
        }
    }

    /// RFC 9427 §3: the method succeeded and the peer holds a ticket, but the
    /// server answered Access-Reject with EAP-Failure. That session, new or
    /// resumed, cannot be resumed.
    #[tokio::test]
    async fn policy_reject_and_failed_attribute_lookup_leave_no_session() {
        use crate::policy::{Effect, PolicyConfig, user_name_equals_policy};

        for (teap, version) in METHODS {
            for refusal in ["policy", "lookup", "size"] {
                let case = format!("teap={teap} {:?} {refusal}", version.version);
                let pki = gen_pki();
                let user = user_identity("denied");
                let config = peer_config(&pki, &user, version);
                let mut users = SimpleAuthHandler::new();
                users.add_user(&user, teap_password());
                let inner = Arc::new(FlakyAttributes {
                    users,
                    fail: false.into(),
                    oversized: false.into(),
                });
                let mut handler = EapAuthHandler::new(inner.clone());
                let template = client_auth_template(&pki);
                if teap {
                    handler.configure_teap_with_template("", template, true);
                } else {
                    handler.configure_tls_with_template("", template, true);
                }
                let handler = Arc::new(handler);
                let policy = Arc::new(std::sync::RwLock::new(PolicyConfig::default()));
                let server = Config {
                    strict_rfc_compliance: false,
                    ..Config::default()
                };
                let cfg = Arc::new(
                    ServerConfig::from_config(server, handler.clone())
                        .unwrap()
                        .with_policy(policy.clone()),
                );
                let deny = |on: bool| {
                    if refusal == "policy" {
                        *policy.write().unwrap() = if on {
                            user_name_equals_policy(&user, Effect::Reject)
                        } else {
                            PolicyConfig::default()
                        };
                    } else if refusal == "lookup" {
                        inner.fail.store(on, Ordering::SeqCst);
                    } else {
                        inner.oversized.store(on, Ordering::SeqCst);
                    }
                };
                let accept = Code::AccessAccept;
                let reject = Code::AccessReject;
                for (denied, code, kind) in [
                    (true, reject, FULL),
                    (false, accept, FULL),
                    (true, reject, RESUMED),
                    (false, accept, FULL),
                    (false, accept, RESUMED),
                ] {
                    deny(denied);
                    let outcome = observed_login(&cfg, teap, &config, &user, || {}).await;
                    assert_eq!((outcome.0, outcome.1), (code, Some(kind)), "{case}");
                    assert!(
                        !denied || !outcome.2,
                        "denied exchange signaled success: {case}"
                    );
                    let expected_alert =
                        (denied && !teap && version.version == rustls::ProtocolVersion::TLSv1_3)
                            .then_some(AlertDescription::AccessDenied);
                    assert_eq!(outcome.3, expected_alert, "{case}");
                    assert!(handler.undecided_accepts.lock().unwrap().is_empty());
                }
                if teap || version.version == rustls::ProtocolVersion::TLSv1_3 {
                    deny(false);
                    let (code, _, protected, alert) =
                        observed_login(&cfg, teap, &config, &user, || deny(true)).await;
                    assert!(protected, "{case}");
                    assert_eq!(alert, None, "{case}");
                    assert_eq!(
                        code,
                        Code::AccessAccept,
                        "policy changed after commitment: {case}"
                    );
                    assert!(handler.prepared_replies.lock().unwrap().is_empty());
                }
            }
        }
    }

    /// The Phase 1 alert at the smallest fragment size, then an unparsable
    /// answer: still Reject.
    #[test]
    fn eap_teap_phase1_alert_fragments_and_any_answer_rejects() {
        let pki = gen_pki();
        for nak in [false, true] {
            let failure = TlsFailure::UntrustedCert;
            let user = user_identity("teapmtu");
            let mut handler = failure.teap_handler(&pki, &user);
            handler.set_max_fragment_size(16);
            // A method a Nak could switch to.
            handler.configure_tls_with_template("", client_auth_template(&pki), true);
            let config = failure.peer_config(&pki, &user, &[&rustls::version::TLS13]);
            let mut peer = TeapPeer::from_config(config, 4096);

            let mut request = access_request_from_nas(
                1,
                &EapPacket::identity_response(1, &user),
                None,
                &user,
                "test-nas",
                None,
            );
            for _ in 0..512 {
                let AuthResult::Challenge {
                    state, attributes, ..
                } = handler.authenticate_request(&request, secret())
                else {
                    panic!("conversation ended before a TLS alert");
                };
                let challenge = packet_with(Code::AccessChallenge, request.identifier, attributes);
                let eap_request = eap_from_radius_packet(&challenge).unwrap().unwrap();
                let mut eap_response = peer.respond(&eap_request);
                let done = peer.received_alert.is_some();
                if done && nak {
                    eap_response.eap_type = Some(EapType::Nak);
                    eap_response.data = vec![EapType::Tls.as_u8()];
                } else if done {
                    eap_response.data = Vec::new();
                }
                request = access_request_from_nas(
                    request.identifier.wrapping_add(1),
                    &eap_response,
                    Some(&state),
                    &user,
                    "test-nas",
                    None,
                );
                if done {
                    break;
                }
            }
            assert_eq!(peer.received_alert, Some(AlertDescription::UnknownCA));
            assert_eq!(
                handler.authenticate_request(&request, secret()),
                AuthResult::Reject
            );
            assert_eq!(handler.active_session_count(), 0);
        }
    }

    /// A library registration from a raw `ServerConfig` has no verifier to
    /// wrap: the post-handshake binding rejects, without a TLS alert.
    #[test]
    fn eap_tls_without_template_rejects_post_handshake_without_alert() {
        use radius_proto::eap::eap_tls::{
            build_client_cert_verifier, build_server_config_with_client_verifier,
        };

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let verifier = build_client_cert_verifier(&pki.ca_path).unwrap();
        let server_config = build_server_config_with_client_verifier(
            &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            Some(verifier),
        )
        .unwrap();
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler.configure_tls_with_client_auth("", Arc::new(server_config), true);
        let user = user_identity("rawconfig");
        let mut peer = mismatched_peer(&pki, &user);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert_eq!(result, AuthResult::Reject);
        assert_eq!(peer.received_alert, None);
        assert!(peer.app_data.is_empty());
        let failed = lines_with(&log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("san_mismatch"));
        assert!(lines_with(&log, ALERT_SENT).is_empty());
    }

    // ---- anonymous NAI (RFC 9190 §2.1.8) ----

    /// An EAP-TLS handler that requires a client certificate chaining to the
    /// test CA, with anonymous outer identities allowed or not.
    fn anon_handler(pki: &TestPki, allow: bool) -> EapAuthHandler {
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler.configure_tls_with_template("", client_auth_template(pki), true);
        handler.set_tls_allow_anonymous_identity("", allow).unwrap();
        handler
    }

    fn email_san(mailbox: &str) -> rcgen::SanType {
        rcgen::SanType::Rfc822Name(mailbox.try_into().unwrap())
    }

    fn upn_san(mailbox: &str) -> rcgen::SanType {
        use radius_proto::eap::peer_identity::UPN_OID;
        rcgen::SanType::OtherName((
            UPN_OID.to_vec(),
            rcgen::OtherNameValue::Utf8String(mailbox.to_string()),
        ))
    }

    /// A TLS 1.3 peer presenting a CA-signed certificate with `sans`.
    fn anon_peer(pki: &TestPki, sans: Vec<rcgen::SanType>) -> Supplicant {
        let (cert, key) = client_cert(pki, "usg anon test device", sans);
        Supplicant::from_config(Supplicant::client_config(
            pki,
            Some((cert, key)),
            &[&rustls::version::TLS13],
        ))
    }

    /// Assert a reject with `reason`, before the RFC 9190 commitment and
    /// with no MSK; the reject line carries no certificate identity.
    fn assert_anon_reject(result: &AuthResult, peer: &Supplicant, log: &str, reason: &str) {
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert!(
            peer.app_data.is_empty(),
            "no RFC 9190 commitment may be sent to a rejected peer"
        );
        let failed = lines_with(log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains(reason), "unexpected reject reason");
        assert!(!failed[0].contains("sanuser"));
        assert!(!failed[0].contains("usg anon test device"));
        assert!(lines_with(log, "MSK + EAP-Key-Name emitted").is_empty());
        // Refused inside the handshake with a fatal access_denied alert.
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
        assert_eq!(lines_with(log, ALERT_SENT).len(), 1);
    }

    /// RFC 9190 §2.1.8: an anonymous outer identity `@usg.test` over TLS 1.3
    /// is accepted and authorized as the certificate's rfc822Name in that
    /// realm (the CN is unrelated). The commitment and the MSK follow as on
    /// the named path.
    #[test]
    fn eap_tls13_anonymous_nai_binds_peer_id_from_san() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let peer_id = user_identity("sanuser");
        let mut peer = anon_peer(&pki, vec![email_san(&peer_id)]);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
        match result {
            AuthResult::Accept {
                msk,
                authorized_identity,
                ..
            } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
                assert_eq!(authorized_identity.as_deref(), Some(peer_id.as_str()));
            }
            _ => panic!("expected Access-Accept"),
        }
        assert_eq!(peer.app_data, vec![0x00], "RFC 9190 commitment expected");
        let verified = lines_with(&log, "peer identity verified");
        assert_eq!(verified.len(), 1);
        assert!(verified[0].contains("rfc822_name"));
        assert!(verified[0].contains("anonymous=true"));
    }

    /// The legacy `anonymous@REALM` form, detected case-insensitively, with a
    /// UPN SAN: the Peer-Id is the UPN with its domain lowercased.
    #[test]
    fn eap_tls13_anonymous_keyword_with_upn() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let mut peer = anon_peer(&pki, vec![upn_san(&format!("{}@usg.TEST", "upnuser"))]);

        match run_eap_tls_as(&handler, &mut peer, "anonymous@USG.test") {
            AuthResult::Accept {
                msk,
                authorized_identity,
                ..
            } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
                assert_eq!(
                    authorized_identity.as_deref(),
                    Some(user_identity("upnuser").as_str())
                );
            }
            _ => panic!("expected Access-Accept"),
        }
    }

    /// RFC 9190 §2.1.7: the certificate mailbox must be in the outer realm.
    #[test]
    fn eap_tls13_anonymous_wrong_realm_rejected() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let mut peer = anon_peer(&pki, vec![email_san(&user_identity("sanuser"))]);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@other.test"));
        assert_anon_reject(&result, &peer, &log, "anonymous_realm_mismatch");
    }

    /// Option off (the default): an anonymous identity is rejected as before,
    /// now with the reason `anonymous_identity_disabled`.
    #[test]
    fn eap_tls13_anonymous_disabled_rejected() {
        let pki = gen_pki();
        for handler in [anon_handler(&pki, false), client_auth_handler(&pki)] {
            let mut peer = anon_peer(&pki, vec![email_san(&user_identity("sanuser"))]);
            let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
            assert_anon_reject(&result, &peer, &log, "anonymous_identity_disabled");
        }
    }

    /// The anonymous mode is TLS 1.3 only: over TLS 1.2 the client
    /// Certificate travels in clear, so the request is rejected.
    #[test]
    fn eap_tls12_anonymous_rejected() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let (cert, key) = client_cert(
            &pki,
            "usg anon test device",
            vec![email_san(&user_identity("sanuser"))],
        );
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert, key)),
            &[&rustls::version::TLS12],
        ));

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
        assert_eq!(
            peer.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        assert_anon_reject(&result, &peer, &log, "anonymous_requires_tls13");
    }

    /// The Subject CN is never a Peer-Id in anonymous mode.
    #[test]
    fn eap_tls13_anonymous_cn_only_cert_rejected() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let (cert, key) = client_cert(&pki, &user_identity("cnuser"), Vec::new());
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert, key)),
            &[&rustls::version::TLS13],
        ));

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
        assert_anon_reject(&result, &peer, &log, "anonymous_no_peer_id");
        assert!(!log.contains("cnuser"));
    }

    /// Two distinct mailboxes in the outer realm: the server cannot tell
    /// which user to authorize, so it rejects.
    #[test]
    fn eap_tls13_anonymous_ambiguous_rejected() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let mut peer = anon_peer(
            &pki,
            vec![
                email_san(&user_identity("sanuser")),
                email_san(&user_identity("other")),
            ],
        );

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
        assert_anon_reject(&result, &peer, &log, "anonymous_peer_id_ambiguous");
    }

    /// Realm-less and invalid-realm anonymous identities are rejected.
    #[test]
    fn eap_tls13_anonymous_realmless_rejected() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        for (outer, reason) in [
            ("anonymous", "anonymous_realm_missing"),
            ("@local", "anonymous_realm_invalid"),
        ] {
            let mut peer = anon_peer(&pki, vec![email_san(&user_identity("sanuser"))]);
            let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, outer));
            assert_anon_reject(&result, &peer, &log, reason);
        }
    }

    /// With the option on, named identities keep the strict binding and the
    /// Accept carries no authorized identity.
    #[test]
    fn eap_tls13_named_identity_unchanged_with_option_on() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let user = user_identity("sanuser");

        let mut peer = anon_peer(&pki, vec![email_san(&user)]);
        match run_eap_tls_as(&handler, &mut peer, &user) {
            AuthResult::Accept {
                msk,
                authorized_identity,
                ..
            } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
                assert!(authorized_identity.is_none());
            }
            _ => panic!("expected Access-Accept"),
        }

        let mut peer = anon_peer(&pki, vec![email_san(&user)]);
        let (result, log) =
            capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user_identity("bob")));
        assert_anon_reject(&result, &peer, &log, "san_mismatch");
    }

    /// QA: with the option off (the default), every anonymous form is
    /// rejected before the commitment and with no MSK, whatever the
    /// certificate says: `anonymous@REALM`, a realm-less `anonymous`, and an
    /// invalid realm.
    #[test]
    fn eap_tls13_anonymous_forms_rejected_when_disabled() {
        let pki = gen_pki();
        let handler = anon_handler(&pki, false);
        for outer in [
            "anonymous@usg.test",
            "ANONYMOUS@usg.test",
            "anonymous",
            "@local",
        ] {
            let mut peer = anon_peer(&pki, vec![email_san(&user_identity("sanuser"))]);
            let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, outer));
            assert_anon_reject(&result, &peer, &log, "anonymous_identity_disabled");
        }
    }

    /// QA, fail-secure on the `Err` branch in anonymous mode: a CA-signed
    /// certificate whose UPN is malformed (IA5String, not UTF8String) is
    /// rejected with `upn_malformed`, even though an rfc822Name in the outer
    /// realm would otherwise make it the Peer-Id.
    #[test]
    fn eap_tls13_anonymous_malformed_upn_rejected() {
        use rcgen::{CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, KeyPair};

        let pki = gen_pki();
        let handler = anon_handler(&pki, true);
        let mailbox = user_identity("sanuser");

        // SAN ::= SEQUENCE { [1] rfc822Name <mailbox>,
        //   [0] otherName { UPN OID, [0] EXPLICIT IA5String <mailbox> } }
        let rfc822 = {
            let mut v = vec![0x81, mailbox.len() as u8];
            v.extend_from_slice(mailbox.as_bytes());
            v
        };
        let upn = {
            let mut ia5 = vec![0x16, mailbox.len() as u8];
            ia5.extend_from_slice(mailbox.as_bytes());
            let mut explicit = vec![0xa0, ia5.len() as u8];
            explicit.extend(ia5);
            let mut other = vec![
                0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
            ];
            other.extend(explicit);
            let mut gn = vec![0xa0, other.len() as u8];
            gn.extend(other);
            gn
        };
        let mut body = rfc822;
        body.extend(upn);
        let mut san = vec![0x30, body.len() as u8];
        san.extend(body);

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "usg anon test device");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.custom_extensions = vec![CustomExtension::from_oid_content(&[2, 5, 29, 17], san)];
        let cert = params.signed_by(&key, &pki.ca_issuer).unwrap();
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((
                cert.der().clone(),
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )),
            &[&rustls::version::TLS13],
        ));

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
        assert_anon_reject(&result, &peer, &log, "upn_malformed");
    }

    /// QA: the Peer-Id only ever comes from a certificate that chains to the
    /// configured CA. A certificate from another CA carrying an in-realm
    /// rfc822Name fails the handshake: no Accept, no Peer-Id, no commitment,
    /// no MSK, and no peer-identity decision is logged at all.
    #[test]
    fn eap_tls13_anonymous_untrusted_cert_never_binds() {
        let pki = gen_pki();
        let rogue = gen_pki();
        let handler = anon_handler(&pki, true);
        let (cert, key) = client_cert(
            &rogue,
            "usg anon test device",
            vec![email_san(&user_identity("sanuser"))],
        );
        let mut peer = Supplicant::from_config(Supplicant::client_config(
            &pki,
            Some((cert, key)),
            &[&rustls::version::TLS13],
        ));

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "@usg.test"));
        assert!(
            !matches!(result, AuthResult::Accept { .. }),
            "an untrusted certificate must never be accepted"
        );
        assert!(peer.app_data.is_empty(), "no RFC 9190 commitment expected");
        assert!(lines_with(&log, "peer identity verified").is_empty());
        assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        assert!(!log.contains("sanuser"));
    }

    /// The library setter refuses anonymous identities for a realm without
    /// a registration or without required client certificates.
    #[test]
    fn set_tls_allow_anonymous_identity_requires_client_cert() {
        let pki = gen_pki();
        let mut optional = client_auth_handler(&pki);
        assert!(optional.set_tls_allow_anonymous_identity("", true).is_err());
        assert!(!optional.tls_configs.read().unwrap()[""].allow_anonymous_identity);
        // Turning it off is always allowed.
        assert!(optional.set_tls_allow_anonymous_identity("", false).is_ok());
        assert!(
            optional
                .set_tls_allow_anonymous_identity("other.test", false)
                .is_err()
        );

        let mut required = server_only_handler(&pki, true);
        assert!(required.set_tls_allow_anonymous_identity("", true).is_ok());
        assert!(required.tls_configs.read().unwrap()[""].allow_anonymous_identity);
        assert!(
            required
                .set_tls_allow_anonymous_identity("other.test", true)
                .is_err()
        );
    }

    /// The TLS 1.2 profile refuses an anonymous EAP-TLS configuration.
    #[test]
    fn configure_from_config_requires_status_for_anonymous_tls() {
        use crate::config::{EapConfig, EapTlsConfig};

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        for allow in [true, false] {
            let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
            let cfg = EapConfig {
                server_status: None,
                enable_tls: true,
                enable_teap: true,
                session_idle_timeout_secs: 120,
                max_sessions: 4096,
                tls_session_resumption: true,
                tls: EapTlsConfig {
                    cert_path: pki.cert_path.clone(),
                    key_path: pki.key_path.clone(),
                    ca_path: Some(pki.ca_path.clone()),
                    require_client_cert: true,
                    revocation: None,
                    allow_anonymous_identity: allow,
                },
                teap_tls: None,
            };
            if allow {
                let error = handler.configure_from_config(&cfg).unwrap_err();
                assert!(error.contains("eap.server_status"), "{error}");
                continue;
            }
            handler.configure_from_config(&cfg).unwrap();
            let configs = handler.tls_configs.read().unwrap();
            assert_eq!(configs[""].allow_anonymous_identity, allow);
            assert!(!configs["teap_"].allow_anonymous_identity);
        }

        // Without required client certificates the library refuses it too
        // (config validation catches this first in the binary).
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        let cfg = EapConfig {
            server_status: None,
            enable_tls: true,
            enable_teap: false,
            session_idle_timeout_secs: 120,
            max_sessions: 4096,
            tls_session_resumption: true,
            tls: EapTlsConfig {
                cert_path: pki.cert_path.clone(),
                key_path: pki.key_path.clone(),
                ca_path: Some(pki.ca_path.clone()),
                require_client_cert: false,
                revocation: None,
                allow_anonymous_identity: true,
            },
            teap_tls: None,
        };
        assert!(handler.configure_from_config(&cfg).is_err());
    }

    // ---- QA additions: peer identity ----

    #[derive(Clone)]
    struct LogSink(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run `f` with every tracing event (TRACE and up) captured; returns
    /// `f`'s value and the captured text. Same interest-cache workaround as
    /// `ldap_auth::forged_newline_in_username_stays_on_one_log_line`.
    fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
        let sink = LogSink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _second_dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        let value = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        (value, out)
    }

    /// The lines of `log` that contain `needle`.
    fn lines_with<'a>(log: &'a str, needle: &str) -> Vec<&'a str> {
        log.lines().filter(|l| l.contains(needle)).collect()
    }

    /// Fail secure on the `Err` branch: a CA-signed certificate whose UPN
    /// otherName is malformed (`[0]` wraps an IA5String, not a UTF8String)
    /// passes the handshake (webpki does not decode otherName) but is
    /// rejected by the identity check with `upn_malformed`, before the
    /// RFC 9190 commitment, although the CN equals the User-Name.
    #[test]
    fn eap_tls_rejects_cert_with_malformed_upn_san() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("upnbad");
        let (cert, key) = malformed_upn_cert(&pki, &user);
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert!(
            peer.app_data.is_empty(),
            "no RFC 9190 commitment may be sent to a rejected peer"
        );
        // The reject came from the identity check, not the handshake.
        let failed = lines_with(&log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("upn_malformed"));
        assert!(lines_with(&log, "MSK + EAP-Key-Name emitted").is_empty());
        assert_eq!(peer.received_alert, Some(AlertDescription::AccessDenied));
    }

    /// A CA-signed P-384 client certificate with CN `user` and a SAN whose
    /// only entry is a UPN otherName wrapping an IA5String instead of a
    /// UTF8String (malformed), plus its PKCS#8 key.
    fn malformed_upn_cert(
        pki: &TestPki,
        user: &str,
    ) -> (
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        use rcgen::{CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, KeyPair};

        // SAN ::= SEQUENCE { [0] otherName { OID 1.3.6.1.4.1.311.20.2.3,
        //   [0] EXPLICIT IA5String <user> } }, hand-encoded.
        let value = {
            let mut v = vec![0x16, user.len() as u8];
            v.extend_from_slice(user.as_bytes());
            let mut w = vec![0xa0, v.len() as u8];
            w.extend(v);
            w
        };
        let mut other = vec![
            0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        ];
        other.extend(value);
        let mut gn = vec![0xa0, other.len() as u8];
        gn.extend(other);
        let mut san = vec![0x30, gn.len() as u8];
        san.extend(gn);

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, user);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.custom_extensions = vec![CustomExtension::from_oid_content(&[2, 5, 29, 17], san)];
        let cert = params.signed_by(&key, &pki.ca_issuer).unwrap();
        (
            cert.der().clone(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    /// A device certificate whose dNSName equals a host-style User-Name is
    /// accepted (case-insensitively) and logged as `matched_by=dns_name`.
    #[test]
    fn eap_tls_accepts_dns_name_san() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let (cert, key) = client_cert(
            &pki,
            "usg dns test device",
            vec![rcgen::SanType::DnsName(
                "Host1.USG.test".try_into().unwrap(),
            )],
        );
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, "host1.usg.test"));
        match result {
            AuthResult::Accept { msk, .. } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
            }
            _ => panic!("expected Access-Accept"),
        }
        let verified = lines_with(&log, "peer identity verified");
        assert_eq!(verified.len(), 1);
        assert!(verified[0].contains("dns_name"));
        // No certificate identity (CN or SAN as encoded) is logged.
        assert!(!log.contains("usg dns test device"));
        assert!(!log.contains("Host1.USG.test"));
    }

    /// The reject line carries a static reason code and an escaped
    /// User-Name, and never the certificate's own identities (SAN or CN).
    #[test]
    fn eap_tls_identity_reject_log_has_reason_and_no_cert_identity() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let user = user_identity("sanmismatch");
        let other = user_identity("someone-else");
        let (cert, key) = client_cert(
            &pki,
            "usg mismatch device",
            vec![rcgen::SanType::Rfc822Name(
                other.as_str().try_into().unwrap(),
            )],
        );
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let failed = lines_with(&log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("san_mismatch"));
        assert!(
            !log.contains(other.as_str()),
            "SAN value must not be logged"
        );
        assert!(
            !log.contains("usg mismatch device"),
            "CN must not be logged"
        );
    }

    /// A User-Name with an embedded line break cannot forge a log line from
    /// the identity-check warn: it is rejected as `identity_invalid` and
    /// written escaped.
    #[test]
    fn eap_tls_identity_reject_log_escapes_username() {
        let pki = gen_pki();
        let handler = client_auth_handler(&pki);
        let base = user_identity("cnuser");
        let (cert, key) = client_cert(&pki, &base, Vec::new());
        let mut peer = Supplicant::with_client_cert(&pki, cert, key);
        let forged = format!("{base}\nFORGED line");

        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &forged));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let failed = lines_with(&log, "peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("identity_invalid"));
        assert!(failed[0].contains(QUOTED_FORGED_LINE));
    }

    #[tokio::test]
    async fn access_accept_carries_encrypted_ms_mppe_keys() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        let cfg = Arc::new(ServerConfig::from_config(config, Arc::new(handler)).unwrap());
        let nas_ip = "10.0.0.1:1812".parse().unwrap();

        let mut request = identity_request();
        let accept = loop {
            assert!(
                request.identifier < 64,
                "EAP-TLS conversation did not converge"
            );
            let bytes = RadiusServer::process_request(
                &request.encode().unwrap(),
                nas_ip,
                secret(),
                PortRole::Auth,
                &cfg,
            )
            .await
            .unwrap()
            .expect("Access-Request warrants a reply");
            let response = Packet::decode(&bytes).unwrap();
            // No reply before the Accept may leak key material.
            assert!(
                response
                    .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY)
                    .is_empty()
                    || response.code == Code::AccessAccept
            );
            match response.code {
                Code::AccessChallenge => request = answer_challenge(&mut peer, &response),
                Code::AccessAccept => break response,
                other => panic!("unexpected {other:?} at id {}", request.identifier),
            }
        };

        assert!(verify_response_authenticator(
            &accept,
            &request.authenticator,
            secret()
        ));
        assert!(
            accept
                .find_attribute(AttributeType::MessageAuthenticator as u8)
                .is_some()
        );

        // One Send-Key and one Recv-Key, encrypted with the client secret and
        // the authenticator of the request this Accept answers.
        assert_eq!(
            accept
                .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_SEND_KEY)
                .len(),
            1
        );
        assert_eq!(
            accept
                .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY)
                .len(),
            1
        );
        let keys = MppeKeys::from_packet(&accept, secret(), &request.authenticator)
            .unwrap()
            .expect("Access-Accept must carry MS-MPPE keys");
        let msk = peer.msk();
        assert!(keys.recv_key[..] == msk[..32], "Recv-Key = MSK[0..32]");
        assert!(keys.send_key[..] == msk[32..64], "Send-Key = MSK[32..64]");

        // Wrong secret must not recover the keys.
        if let Ok(Some(bogus)) = MppeKeys::from_packet(&accept, b"wrong", &request.authenticator) {
            assert!(bogus != keys, "decrypted under a wrong secret");
        }
    }

    // =====================================================================
    // EAP-TEAP (RFC 9930) through the handler: fragmentation in both phases
    // and directions, EAP-Success Identifier, fail-closed negative cases.
    // =====================================================================

    use radius_proto::eap::eap_teap::{
        CryptoBinding, CryptoBindingTlv, IdentityType, TeapHash, TeapPacket, TeapResult, TeapTlv,
        TlvType,
    };
    use radius_proto::eap::eap_tls::TlsFragmentAssembler;

    const TEAP_USER: &str = "alice";

    /// The inner-method password shared by the test handler and the test
    /// peer: random per test process, so no credential is hard-coded.
    fn teap_password() -> &'static str {
        static PASSWORD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        PASSWORD.get_or_init(|| {
            let bytes: Vec<u8> = (0..12).map(|_| rand::random::<u8>()).collect();
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        })
    }
    /// Non-mandatory, unassigned TLV type the server ignores; used as padding
    /// to make a peer Phase 2 message span several fragments.
    const PADDING_TLV_TYPE: u16 = 0x3FFF;

    fn teap_handler(pki: &TestPki) -> EapAuthHandler {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut inner = SimpleAuthHandler::new();
        inner.add_user(TEAP_USER, teap_password());
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler
            .configure_teap(
                "",
                TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            )
            .unwrap();
        handler
    }

    /// In-memory TEAP peer: rustls client for Phase 1, Basic-Password-Auth
    /// inner method and crypto-binding for Phase 2, with RFC 9930 §3.10
    /// fragmentation of its own messages and reassembly of the server's.
    struct TeapPeer {
        conn: ClientConnection,
        /// Largest EAP-TLS Type-Data this peer sends per fragment.
        fragment_size: usize,
        /// Fragments of the peer's current message not yet sent.
        out_queue: std::collections::VecDeque<EapTlsPacket>,
        /// Reassembly of a fragmented server message.
        reassembly: Vec<u8>,
        /// Extra non-mandatory TLV bytes appended to the Basic-Password-Auth
        /// response, to make it span fragments.
        identity_padding: usize,
        /// Counts, for assertions.
        acks_received: usize,
        acks_sent: usize,
        phase2_fragments_received: usize,
        handshake_done: bool,
        peer_result_sent: bool,
        /// Password the peer presents (`None` = the right one).
        password: Option<String>,
        /// Answer the server's Basic-Password-Auth-Req with an Identity-Type
        /// TLV only, instead of a password (protocol error).
        answer_password_request_with_identity_type: bool,
        /// The server's Result TLV, once received; the peer echoes it.
        server_result: Option<TeapResult>,
        /// Basic-Password-Auth username the peer sends (`None` = TEAP_USER).
        inner_username: Option<String>,
        /// The TLS alert the server sent, if any; answered with an empty ACK.
        received_alert: Option<AlertDescription>,
        /// As [`Supplicant::omit_ems`].
        omit_ems: bool,
    }

    impl TeapPeer {
        fn new(pki: &TestPki, fragment_size: usize) -> Self {
            Self::build(pki, fragment_size, None)
        }

        /// A peer that presents `cert` (signed by the test CA) in Phase 1.
        fn with_client_cert(
            pki: &TestPki,
            cert: CertificateDer<'static>,
            key: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> Self {
            Self::build(pki, 4096, Some((cert, key)))
        }

        fn build(
            pki: &TestPki,
            fragment_size: usize,
            client_auth: Option<(
                CertificateDer<'static>,
                rustls::pki_types::PrivateKeyDer<'static>,
            )>,
        ) -> Self {
            Self::from_config(
                Supplicant::client_config(pki, client_auth, rustls::DEFAULT_VERSIONS),
                fragment_size,
            )
        }

        fn from_config(config: Arc<ClientConfig>, fragment_size: usize) -> Self {
            let conn =
                ClientConnection::new(config, ServerName::try_from(SERVER_NAME).unwrap()).unwrap();
            TeapPeer {
                conn,
                fragment_size,
                out_queue: Default::default(),
                reassembly: Vec::new(),
                identity_padding: 0,
                acks_received: 0,
                acks_sent: 0,
                phase2_fragments_received: 0,
                handshake_done: false,
                peer_result_sent: false,
                password: None,
                answer_password_request_with_identity_type: false,
                server_result: None,
                inner_username: None,
                received_alert: None,
                omit_ems: false,
            }
        }

        fn pending_tls(&mut self) -> Vec<u8> {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out).unwrap();
            out
        }

        fn teap_response(identifier: u8, pkt: &EapTlsPacket) -> EapPacket {
            EapPacket::new(
                EapCode::Response,
                identifier,
                Some(EapType::Teap),
                TeapPacket::new(pkt.clone()).to_eap_data(),
            )
        }

        fn ack(identifier: u8) -> EapPacket {
            Self::teap_response(
                identifier,
                &EapTlsPacket::new(TlsFlags::new(false, false, false), None, Vec::new()),
            )
        }

        /// Queue `data` as RFC 9930 §3.10 fragments and send the first.
        fn send_message(&mut self, identifier: u8, data: Vec<u8>) -> EapPacket {
            let frags = radius_proto::eap::eap_tls::fragment_tls_message(&data, self.fragment_size);
            self.out_queue = frags.into_iter().collect();
            let first = self.out_queue.pop_front().expect("message has a fragment");
            Self::teap_response(identifier, &first)
        }

        /// Independent peer-side use of the negotiated TLS exporter.
        fn exporter(&self, label: &[u8], context: Option<&[u8]>, len: usize) -> Zeroizing<Vec<u8>> {
            let mut output = Zeroizing::new(vec![0; len]);
            self.conn
                .export_keying_material(output.as_mut_slice(), label, context)
                .unwrap();
            output
        }

        fn compound_key_material(&self) -> (TeapHash, Zeroizing<Vec<u8>>) {
            let hash = TeapHash::from_cipher_suite(self.conn.negotiated_cipher_suite().unwrap());
            let tls13 = self.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
            let context = tls13.then_some(&[55][..]);
            let mut seed = self.exporter(b"EXPORTER: teap session key seed", context, 40);
            let imck = if tls13 {
                seed.extend_from_slice(&[0; 32]);
                self.exporter(b"EXPORTER: Inner Methods Compound Keys", Some(&seed), 60)
            } else {
                CryptoBinding::derive_imck(hash, &seed, &[0; 32])
            };
            (hash, imck)
        }

        fn msk(&self) -> Zeroizing<Vec<u8>> {
            let (hash, imck) = self.compound_key_material();
            if self.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                self.exporter(
                    b"EXPORTER: Session Key Generating Function",
                    Some(&imck[..40]),
                    64,
                )
            } else {
                CryptoBinding::tls_prf(
                    hash,
                    &imck[..40],
                    b"Session Key Generating Function",
                    &[],
                    64,
                )
            }
        }

        /// Answer one server TLV message with the peer's TLVs (RFC 9930
        /// Appendix C.1, TLVs in wpa_supplicant's order).
        fn answer_tlvs(&mut self, tlvs: &[TeapTlv]) -> Vec<TeapTlv> {
            let find = |t: TlvType| tlvs.iter().find(|tlv| tlv.get_type() == Some(t));
            let types: Vec<_> = tlvs.iter().map(TeapTlv::get_type).collect();

            if find(TlvType::BasicPasswordAuthReq).is_some() {
                // Opening message: Basic-Password-Auth-Req + Identity-Type.
                assert!(
                    find(TlvType::IdentityType).is_some(),
                    "Identity-Type accompanies the request: {types:?}"
                );
                if self.answer_password_request_with_identity_type {
                    // Protocol error: an Identity-Type TLV without the
                    // inner-method response it should accompany.
                    return vec![IdentityType::User.to_tlv()];
                }
                // RFC 9930 §4.2.15: one-octet Userlen / Passlen.
                let user = self.inner_username.as_deref().unwrap_or(TEAP_USER);
                let mut value = vec![user.len() as u8];
                value.extend_from_slice(user.as_bytes());
                let password = self
                    .password
                    .clone()
                    .unwrap_or_else(|| teap_password().to_string());
                value.push(password.len() as u8);
                value.extend_from_slice(password.as_bytes());
                let mut out = vec![
                    TeapTlv::new(TlvType::BasicPasswordAuthResp, true, value),
                    IdentityType::User.to_tlv(),
                ];
                if self.identity_padding > 0 {
                    out.push(TeapTlv::new_raw(
                        PADDING_TLV_TYPE,
                        false,
                        vec![0xAB; self.identity_padding],
                    ));
                }
                return out;
            }

            if let Some(cb_tlv) = find(TlvType::CryptoBinding) {
                // Binding message: Intermediate-Result, Result, Crypto-Binding.
                let iresult = find(TlvType::IntermediateResult)
                    .expect("Intermediate-Result accompanies the Crypto-Binding");
                assert_eq!(
                    TeapResult::from_intermediate_result_tlv(iresult).unwrap(),
                    TeapResult::Success
                );
                let result = find(TlvType::Result).expect("Result accompanies the Crypto-Binding");
                assert_eq!(
                    TeapResult::from_result_tlv(result).unwrap(),
                    TeapResult::Success
                );

                let request = CryptoBindingTlv::from_tlv(cb_tlv).unwrap();
                assert_eq!(request.sub_type, CryptoBindingTlv::SUBTYPE_REQUEST);
                assert_eq!(request.version, 1);
                assert_eq!(request.received_version, 1, "the version we negotiated");
                assert_eq!(request.flags, CryptoBindingTlv::FLAGS_MSK);
                assert_eq!(request.nonce[31] & 1, 0, "request nonce LSB is 0");
                assert_eq!(request.emsk_compound_mac, [0u8; 20]);

                // Verify the server's MSK Compound-MAC with our own CMK, then
                // answer with ours over the response nonce.
                let (hash, imck) = self.compound_key_material();
                let cmk = &imck[40..];
                assert!(
                    CryptoBinding::verify_compound_mac(
                        hash,
                        cmk,
                        &request.mac_buffer(&[], &[]),
                        &request.msk_compound_mac
                    ),
                    "server Compound-MAC verifies with the peer's CMK"
                );
                let mut response = CryptoBindingTlv::new(
                    CryptoBindingTlv::SUBTYPE_RESPONSE,
                    CryptoBindingTlv::FLAGS_MSK,
                    request.version,
                    CryptoBinding::response_nonce(&request.nonce),
                );
                response.msk_compound_mac =
                    CryptoBinding::compound_mac(hash, cmk, &response.mac_buffer(&[], &[]));
                self.server_result = Some(TeapResult::Success);
                self.peer_result_sent = true;
                return vec![
                    TeapResult::Success.to_intermediate_result_tlv(),
                    response.to_tlv(),
                    TeapResult::Success.to_result_tlv(),
                ];
            }

            if let Some(result_tlv) = find(TlvType::Result) {
                // The server's final Result=Failure (RFC 9930 §3.6.6) comes
                // alone; the peer acknowledges it with its own Result.
                let result = TeapResult::from_result_tlv(result_tlv).unwrap();
                self.server_result = Some(result);
                self.peer_result_sent = true;
                return vec![result.to_result_tlv()];
            }

            panic!("unexpected server TLVs {types:?}");
        }

        /// Answer one EAP-Request/TEAP with the peer's EAP-Response/TEAP.
        fn respond(&mut self, request: &EapPacket) -> EapPacket {
            assert_eq!(request.code, EapCode::Request);
            assert_eq!(request.eap_type, Some(EapType::Teap), "unexpected EAP type");
            let teap = TeapPacket::from_eap_data(&request.data).unwrap();
            assert_eq!(
                teap.version, 1,
                "server packets carry TEAP version 1 (RFC 9930 §3.1)"
            );
            assert!(teap.outer_tlvs.is_empty());
            let pkt = teap.tls;

            if pkt.flags.start() {
                let mut client_hello = self.pending_tls();
                assert!(!client_hello.is_empty());
                if self.omit_ems {
                    client_hello = extended_master_secret::without_ems(&client_hello);
                }
                return self.send_message(request.identifier, client_hello);
            }

            // Server ACK of one of our fragments: send the next one.
            if pkt.tls_data.is_empty()
                && !pkt.flags.more_fragments()
                && let Some(next) = self.out_queue.pop_front()
            {
                self.acks_received += 1;
                return Self::teap_response(request.identifier, &next);
            }
            assert!(
                self.out_queue.is_empty(),
                "server sent data while our fragments were pending"
            );

            if self.handshake_done {
                self.phase2_fragments_received += 1;
            }
            self.reassembly.extend_from_slice(&pkt.tls_data);
            if pkt.flags.more_fragments() {
                self.acks_sent += 1;
                return Self::ack(request.identifier);
            }
            let data = std::mem::take(&mut self.reassembly);
            self.conn.read_tls(&mut &data[..]).unwrap();
            match self.conn.process_new_packets() {
                Ok(_) => {}
                Err(rustls::Error::AlertReceived(alert)) => {
                    self.received_alert = Some(alert);
                    return Self::ack(request.identifier);
                }
                Err(e) => panic!("peer TLS error: {e}"),
            }
            if !self.conn.is_handshaking() {
                self.handshake_done = true;
            }

            // Phase 2 TLVs, if any arrived in this message.
            use std::io::Read as _;
            let mut plaintext = Vec::new();
            let _ = self.conn.reader().read_to_end(&mut plaintext);
            let mut out = self.pending_tls();
            if !plaintext.is_empty() {
                let tlvs = TeapTlv::parse_tlvs(&plaintext).unwrap();
                let reply = self.answer_tlvs(&tlvs);
                use std::io::Write as _;
                self.conn
                    .writer()
                    .write_all(&TeapTlv::encode_tlvs(&reply))
                    .unwrap();
                out.extend(self.pending_tls());
            }
            if out.is_empty() {
                Self::ack(request.identifier)
            } else {
                self.send_message(request.identifier, out)
            }
        }
    }

    /// Drive a whole TEAP conversation. Returns the final result and the
    /// Identifier of the peer's last EAP-Response.
    fn run_teap(handler: &EapAuthHandler, peer: &mut TeapPeer) -> (AuthResult, u8) {
        run_teap_as(handler, peer, "alice")
    }

    /// [`run_teap`] with outer identity `outer` (User-Name and
    /// EAP-Response/Identity).
    fn run_teap_as(handler: &EapAuthHandler, peer: &mut TeapPeer, outer: &str) -> (AuthResult, u8) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("debug")
            .with_test_writer()
            .try_init();
        let mut request = access_request_from_nas(
            1,
            &EapPacket::identity_response(1, outer),
            None,
            outer,
            "test-nas",
            None,
        );
        let mut last_response_id = 1u8;
        for _ in 0..512 {
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let mut challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    challenge
                        .add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    let eap_request = eap_from_radius_packet(&challenge).unwrap().unwrap();
                    let eap_response = peer.respond(&eap_request);
                    last_response_id = eap_response.identifier;
                    request = access_request_from_nas(
                        challenge.identifier.wrapping_add(1),
                        &eap_response,
                        Some(
                            &challenge
                                .find_attribute(AttributeType::State as u8)
                                .unwrap()
                                .value,
                        ),
                        outer,
                        "test-nas",
                        None,
                    );
                }
                terminal => {
                    report_accept_sent(handler, &request, &terminal);
                    return (terminal, last_response_id);
                }
            }
        }
        panic!("TEAP conversation did not terminate");
    }

    fn eap_success_identifier(attributes: &[Attribute]) -> u8 {
        let accept = packet_with(Code::AccessAccept, 9, attributes.to_vec());
        let eap = eap_from_radius_packet(&accept).unwrap().unwrap();
        assert_eq!(eap.code, EapCode::Success);
        eap.identifier
    }

    /// Drive a whole TEAP conversation that must end in Access-Reject, and
    /// check that nothing of it is left behind.
    fn assert_teap_rejected(handler: &EapAuthHandler, peer: &mut TeapPeer) {
        let (result, _) = run_teap(handler, peer);
        assert!(
            matches!(result, AuthResult::Reject),
            "expected Reject, got {result:?}"
        );
        assert_eq!(handler.active_session_count(), 0, "session released");
        assert!(
            handler.teap_sessions.read().unwrap().is_empty(),
            "TEAP state released"
        );
    }

    /// A TEAP handler whose inner handler knows the given users.
    fn teap_handler_with_users(pki: &TestPki, users: &[(&str, &str)]) -> EapAuthHandler {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut inner = SimpleAuthHandler::new();
        for (user, password) in users {
            inner.add_user(*user, *password);
        }
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler
            .configure_teap(
                "",
                TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            )
            .unwrap();
        handler
    }

    /// An empty password, taken from runtime data rather than a literal.
    fn empty_password() -> String {
        teap_password()[..0].to_string()
    }

    #[test]
    fn eap_teap_rejects_wrong_password() {
        let pki = gen_pki();
        let handler = teap_handler(&pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.password = Some(format!("{}x", teap_password()));
        assert_teap_rejected(&handler, &mut peer);
        assert_eq!(
            peer.server_result,
            Some(TeapResult::Failure),
            "server sent Result=Failure before EAP-Failure"
        );
    }

    /// A user the inner handler has no password for (every user with a
    /// backend that does not supply cleartext passwords; an unknown user with
    /// the in-memory backend) used to be compared against a substituted empty
    /// password, so an empty supplied password was accepted. The tunnel now
    /// completes with Result=Failure and Access-Reject.
    #[test]
    fn eap_teap_rejects_empty_password_for_user_without_stored_password() {
        let pki = gen_pki();
        // Inner handler knows no users at all: get_user_password → None.
        let handler = teap_handler_with_users(&pki, &[]);
        assert!(handler.get_user_password(TEAP_USER).is_none());
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.password = Some(empty_password());
        assert_teap_rejected(&handler, &mut peer);
        assert_eq!(peer.server_result, Some(TeapResult::Failure));

        // Nor does the right password of some other user help.
        let handler = teap_handler_with_users(&pki, &[("bob", teap_password())]);
        let mut peer = TeapPeer::new(&pki, 4096);
        assert_teap_rejected(&handler, &mut peer);
        assert_eq!(peer.server_result, Some(TeapResult::Failure));
    }

    #[test]
    fn eap_teap_rejects_empty_password_for_known_user() {
        let pki = gen_pki();
        let handler = teap_handler(&pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.password = Some(empty_password());
        assert_teap_rejected(&handler, &mut peer);
        assert_eq!(peer.server_result, Some(TeapResult::Failure));
    }

    /// A user whose stored password is empty never authenticates, with or
    /// without an empty supplied password.
    #[test]
    fn eap_teap_rejects_user_with_empty_stored_password() {
        let pki = gen_pki();
        let empty = empty_password();
        for (case, supplied) in [empty.as_str(), teap_password()].into_iter().enumerate() {
            let handler = teap_handler_with_users(&pki, &[(TEAP_USER, empty.as_str())]);
            let mut peer = TeapPeer::new(&pki, 4096);
            peer.password = Some(supplied.to_string());
            assert_teap_rejected(&handler, &mut peer);
            assert_eq!(peer.server_result, Some(TeapResult::Failure), "case {case}");
        }
    }

    /// A peer that answers Basic-Password-Auth-Req with an Identity-Type TLV
    /// only (no inner-method response) breaks RFC 9930 §4.2.3: it gets the
    /// protected Result=Failure of §3.9.3, then Access-Reject.
    #[test]
    fn eap_teap_rejects_identity_type_without_inner_response() {
        let pki = gen_pki();
        let handler = teap_handler(&pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.answer_password_request_with_identity_type = true;
        assert_teap_rejected(&handler, &mut peer);
        assert_eq!(peer.server_result, Some(TeapResult::Failure));
    }

    // ----- Protected failures in EAP-TEAP Phase 2 (RFC 9930 §3.9.3) -----

    /// Read the TLVs in the server's `request`.
    fn teap_read_tlvs(peer: &mut TeapPeer, request: &EapPacket) -> Vec<u8> {
        use std::io::Read as _;
        let teap = TeapPacket::from_eap_data(&request.data).unwrap();
        peer.conn.read_tls(&mut &teap.tls.tls_data[..]).unwrap();
        peer.conn.process_new_packets().unwrap();
        let mut tlvs = Vec::new();
        // `WouldBlock` ends the plaintext of an open connection.
        let _ = peer.conn.reader().read_to_end(&mut tlvs);
        tlvs
    }

    /// Answer `request` with `tlvs`; the server's next EAP-Request and State,
    /// or its final result.
    fn teap_send_tlvs(
        handler: &EapAuthHandler,
        peer: &mut TeapPeer,
        state: &[u8],
        request: &EapPacket,
        tlvs: &[TeapTlv],
    ) -> Result<(EapPacket, Vec<u8>), AuthResult> {
        use std::io::Write as _;
        peer.conn
            .writer()
            .write_all(&TeapTlv::encode_tlvs(tlvs))
            .unwrap();
        let data = peer.pending_tls();
        let response = peer.send_message(request.identifier, data);
        match handler.authenticate_request(&access_request(7, &response, Some(state)), secret()) {
            AuthResult::Challenge {
                state, attributes, ..
            } => {
                let challenge = packet_with(Code::AccessChallenge, 7, attributes);
                Ok((eap_from_radius_packet(&challenge).unwrap().unwrap(), state))
            }
            end => Err(end),
        }
    }

    fn teap_password_tlv(password: &str) -> TeapTlv {
        let mut value = vec![TEAP_USER.len() as u8];
        value.extend_from_slice(TEAP_USER.as_bytes());
        value.push(password.len() as u8);
        value.extend_from_slice(password.as_bytes());
        TeapTlv::new(TlvType::BasicPasswordAuthResp, true, value)
    }

    /// The peer gets the reason inside the tunnel, as octets of RFC 9930
    /// §4.2.4, §4.2.6 and §4.2.11, and then Access-Reject, also when it
    /// answers with Result=Success.
    #[test]
    fn eap_teap_phase2_failures_reach_the_peer_in_the_tunnel() {
        let pki = gen_pki();
        let wrong = teap_password_tlv(&format!("{}x", teap_password()));
        let nak = TeapTlv::new(TlvType::Nak, true, vec![0, 0, 0, 0, 0, 13]);
        for (name, tlvs, expected) in [
            (
                "wrong password",
                vec![wrong, IdentityType::User.to_tlv()],
                "800a00020002800300020002",
            ),
            (
                "password declined",
                vec![nak],
                "80030002000280050004000007d2",
            ),
            (
                "machine identity",
                vec![
                    teap_password_tlv(teap_password()),
                    IdentityType::Machine.to_tlv(),
                ],
                "800300020002",
            ),
        ] {
            let (handler, mut peer, state, request) = teap_into_phase2(&pki, 4096);
            teap_read_tlvs(&mut peer, &request);
            let (request, state) =
                teap_send_tlvs(&handler, &mut peer, &state, &request, &tlvs).unwrap();
            assert_eq!(
                hex::encode(teap_read_tlvs(&mut peer, &request)),
                expected,
                "{name}"
            );
            let answer = [TeapResult::Success.to_result_tlv()];
            let end = teap_send_tlvs(&handler, &mut peer, &state, &request, &answer);
            assert_eq!(end, Err(AuthResult::Reject), "{name}");
            assert_eq!(handler.active_session_count(), 0, "{name}");
            assert!(handler.teap_sessions.read().unwrap().is_empty(), "{name}");
        }
    }

    /// A failure with an Error TLV is in the log as soon as it is sent, so also
    /// when the peer never answers; a wrong Compound-MAC, another TLV error and
    /// a wrong password can be told apart. The answer adds no second line.
    #[test]
    fn eap_teap_phase2_error_is_logged_once_when_it_is_sent() {
        const SENT: &str = "continue_eap_teap: Phase 2 failed";
        let pki = gen_pki();
        for (name, expected) in [
            (
                "wrong Compound-MAC",
                Some("error=TunnelCompromise error_code=2001"),
            ),
            (
                "no Result TLV",
                Some("error=UnexpectedTlvs error_code=2002"),
            ),
            ("wrong password", None),
        ] {
            let (handler, mut peer, state, request) = teap_into_phase2(&pki, 4096);
            if expected.is_none() {
                peer.password = Some(format!("{}x", teap_password()));
            }
            let tlvs = TeapTlv::parse_tlvs(&teap_read_tlvs(&mut peer, &request)).unwrap();
            let mut answer = peer.answer_tlvs(&tlvs);
            let (mut request, mut state) = (request, state);
            if expected.is_some() {
                (request, state) =
                    teap_send_tlvs(&handler, &mut peer, &state, &request, &answer).unwrap();
                let tlvs = TeapTlv::parse_tlvs(&teap_read_tlvs(&mut peer, &request)).unwrap();
                answer = peer.answer_tlvs(&tlvs);
                match name {
                    // The Compound-MAC ends the Crypto-Binding TLV.
                    "wrong Compound-MAC" => *answer[1].value.last_mut().unwrap() ^= 1,
                    _ => drop(answer.pop()),
                }
            }

            let (sent, log) =
                capture_logs(|| teap_send_tlvs(&handler, &mut peer, &state, &request, &answer));
            let (request, state) = sent.expect("the protected failure");
            let lines = lines_with(&log, SENT);
            assert_eq!(lines.len(), usize::from(expected.is_some()), "{name}");
            if let Some(expected) = expected {
                assert!(lines[0].contains("WARN"), "{name}");
                assert!(lines[0].contains(expected), "{name}: {}", lines[0]);
                assert_username_quoted(&log, SENT);
            }

            let answer = [TeapResult::Failure.to_result_tlv()];
            let (end, log) =
                capture_logs(|| teap_send_tlvs(&handler, &mut peer, &state, &request, &answer));
            assert_eq!(end, Err(AuthResult::Reject), "{name}");
            assert!(lines_with(&log, SENT).is_empty(), "{name}");
        }
    }

    /// RFC 9930 §4.2: an unsupported mandatory TLV is answered with a NAK,
    /// after which the peer can still log in.
    #[test]
    fn eap_teap_login_after_a_nak() {
        let pki = gen_pki();
        let (handler, mut peer, state, request) = teap_into_phase2(&pki, 4096);
        let opening = TeapTlv::parse_tlvs(&teap_read_tlvs(&mut peer, &request)).unwrap();
        let password = teap_password_tlv(teap_password());
        let unknown = TeapTlv::new_raw(0x3FFE, true, vec![1]);
        let message = [password, unknown];
        let (request, state) =
            teap_send_tlvs(&handler, &mut peer, &state, &request, &message).unwrap();
        assert_eq!(
            hex::encode(teap_read_tlvs(&mut peer, &request)),
            "80040006000000003ffe"
        );

        let answer = peer.answer_tlvs(&opening);
        let (request, state) =
            teap_send_tlvs(&handler, &mut peer, &state, &request, &answer).unwrap();
        let results = TeapTlv::parse_tlvs(&teap_read_tlvs(&mut peer, &request)).unwrap();
        let answer = peer.answer_tlvs(&results);
        match teap_send_tlvs(&handler, &mut peer, &state, &request, &answer) {
            Err(AuthResult::Accept { msk, .. }) => {
                assert!(msk.expect("MSK") == peer.msk(), "the MSKs differ");
            }
            _ => panic!("expected Accept"),
        }
    }

    /// The Phase 2 round bound ends the conversation: with a bound of one,
    /// the peer's second Phase 2 message (its binding and result
    /// acknowledgement) is rejected even though its password was right.
    #[test]
    fn eap_teap_rejects_past_phase2_round_limit() {
        let pki = gen_pki();
        let mut handler = teap_handler(&pki);
        handler.set_teap_max_phase2_rounds(1);
        let mut peer = TeapPeer::new(&pki, 4096);
        assert_teap_rejected(&handler, &mut peer);

        // The same peer under the default bound authenticates.
        let handler = teap_handler(&pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        let (result, _) = run_teap(&handler, &mut peer);
        assert!(matches!(result, AuthResult::Accept { .. }), "{result:?}");
        assert_eq!(peer.server_result, Some(TeapResult::Success));
    }

    fn lru_seq(handler: &EapAuthHandler, session_id: &str) -> u64 {
        handler
            .session_manager
            .read()
            .unwrap()
            .get_session(session_id)
            .expect("live session")
            .lru_seq
    }

    /// Looking a session up for an inbound packet leaves its LRU position
    /// alone; only a packet that advances the conversation (Challenge)
    /// refreshes it, and a rejected packet releases it.
    #[test]
    fn eap_teap_rejected_packets_do_not_refresh_lru_position() {
        let pki = gen_pki();
        let handler = teap_handler(&pki);
        let (state, start_eap) = teap_start(&handler);
        let session_id = EapAuthHandler::session_id_for_state(Some(&state)).unwrap();
        let seq_after_start = lru_seq(&handler, &session_id);

        assert_eq!(
            handler.resolve_session(Some(&state)),
            Some(session_id.clone())
        );
        assert_eq!(lru_seq(&handler, &session_id), seq_after_start);

        // The peer's ClientHello advances the conversation.
        let mut peer = TeapPeer::new(&pki, 4096);
        let response = peer.respond(&start_eap);
        let result =
            handler.authenticate_request(&access_request(2, &response, Some(&state)), secret());
        assert!(matches!(result, AuthResult::Challenge { .. }));
        assert!(lru_seq(&handler, &session_id) > seq_after_start);

        // A malformed packet is rejected and the session is gone, so it can
        // neither be refreshed nor displace anything.
        let bad = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![0x16; 10]);
        let result = handler.authenticate_request(
            &access_request(
                3,
                &teap_raw_response(outstanding(&handler, &state), bad),
                Some(&state),
            ),
            secret(),
        );
        assert!(matches!(result, AuthResult::Reject));
        assert!(handler.resolve_session(Some(&state)).is_none());
    }

    #[test]
    fn eap_teap_fragments_server_messages_in_both_phases() {
        let pki = gen_pki();
        let mut handler = teap_handler(&pki);
        // Small EAP MTU: the handshake flight and every Phase 2 TLV message
        // the server sends span several fragments.
        handler.set_max_fragment_size(32);
        let mut peer = TeapPeer::new(&pki, 4096);

        let (result, last_id) = run_teap(&handler, &mut peer);
        let (attributes, msk) = match result {
            AuthResult::Accept {
                attributes, msk, ..
            } => (attributes, msk),
            other => panic!("expected Accept, got {other:?}"),
        };
        assert!(msk.expect("MSK") == peer.msk(), "RFC 9930 §6.4 MSK agrees");
        // RFC 3748 §4.2: EAP-Success echoes the peer's last Response.
        assert_eq!(eap_success_identifier(&attributes), last_id);
        assert!(peer.peer_result_sent, "peer acknowledged the Result TLV");
        assert!(
            peer.acks_sent >= 4,
            "server fragments were ACKed: {}",
            peer.acks_sent
        );
        assert!(
            peer.phase2_fragments_received > 4,
            "Phase 2 server messages were fragmented: {}",
            peer.phase2_fragments_received
        );
        // Terminal outcome released the session.
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.teap_sessions.read().unwrap().is_empty());
    }

    #[test]
    fn eap_teap_acks_fragmented_peer_messages_in_both_phases() {
        let pki = gen_pki();
        let handler = teap_handler(&pki);
        // The peer fragments at 100 bytes: its ClientHello (Phase 1) and its
        // padded Identity-Type response (Phase 2) each need several ACKs.
        let mut peer = TeapPeer::new(&pki, 100);
        peer.identity_padding = 1500;

        let (result, last_id) = run_teap(&handler, &mut peer);
        let (attributes, msk) = match result {
            AuthResult::Accept {
                attributes, msk, ..
            } => (attributes, msk),
            other => panic!("expected Accept, got {other:?}"),
        };
        assert!(msk.expect("MSK") == peer.msk(), "the MSKs differ");
        assert_eq!(eap_success_identifier(&attributes), last_id);
        assert!(
            peer.acks_received >= 2 + 15,
            "every non-final peer fragment got an ACK: {}",
            peer.acks_received
        );
    }

    /// Server's Start, peer's first packet built by hand.
    fn teap_start(handler: &EapAuthHandler) -> (Vec<u8>, EapPacket) {
        let (state, attributes) = match handler.authenticate_request(&identity_request(), secret())
        {
            AuthResult::Challenge {
                state, attributes, ..
            } => (state, attributes),
            other => panic!("expected EAP-TEAP Start, got {other:?}"),
        };
        let start = packet_with(Code::AccessChallenge, 1, attributes);
        let start_eap = eap_from_radius_packet(&start).unwrap().unwrap();
        assert_eq!(start_eap.eap_type, Some(EapType::Teap));
        let start_pkt = TeapPacket::from_eap_data(&start_eap.data).unwrap();
        assert!(start_pkt.tls.flags.start());
        assert_eq!(start_pkt.version, 1, "TEAP/Start carries version 1");
        (state, start_eap)
    }

    fn teap_raw_response(id: u8, pkt: EapTlsPacket) -> EapPacket {
        TeapPeer::teap_response(id, &pkt)
    }

    #[test]
    fn eap_teap_phase1_rejects_malformed_fragments() {
        let pki = gen_pki();
        let cases: Vec<(&str, EapTlsPacket)> = vec![
            (
                "first fragment with M but no L",
                EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![0x16; 50]),
            ),
            (
                "announced length above the 64 KiB bound",
                EapTlsPacket::new(
                    TlsFlags::new(true, true, false),
                    Some(TlsFragmentAssembler::MAX_MESSAGE_LENGTH as u32 + 1),
                    vec![0x16; 50],
                ),
            ),
            (
                "empty non-final fragment",
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(100), Vec::new()),
            ),
            (
                "peer set the S bit",
                EapTlsPacket::new(TlsFlags::new(false, true, true), None, vec![0x16; 50]),
            ),
        ];
        for (name, pkt) in cases {
            let handler = teap_handler(&pki);
            let (state, start_eap) = teap_start(&handler);
            let request = access_request(
                2,
                &teap_raw_response(start_eap.identifier, pkt),
                Some(&state),
            );
            assert!(
                matches!(
                    handler.authenticate_request(&request, secret()),
                    AuthResult::Reject
                ),
                "{name}: expected Reject"
            );
            assert_eq!(
                handler.active_session_count(),
                0,
                "{name}: session released"
            );
        }
    }

    #[test]
    fn eap_teap_phase1_rejects_overrun_before_final_fragment() {
        let pki = gen_pki();
        let handler = teap_handler(&pki);
        let (state, start_eap) = teap_start(&handler);
        let first = EapTlsPacket::new(TlsFlags::new(true, true, false), Some(60), vec![0x16; 40]);
        let request = access_request(
            2,
            &teap_raw_response(start_eap.identifier, first),
            Some(&state),
        );
        let (state, attributes) = match handler.authenticate_request(&request, secret()) {
            AuthResult::Challenge {
                state, attributes, ..
            } => (state, attributes),
            other => panic!("expected ACK, got {other:?}"),
        };
        let ack = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 2, attributes))
            .unwrap()
            .unwrap();
        let ack_pkt = EapTlsPacket::from_eap_data(&ack.data).unwrap();
        assert_eq!(ack_pkt.flags.as_u8(), 0);
        assert!(ack_pkt.tls_data.is_empty());
        assert_ne!(ack.identifier, start_eap.identifier);

        // 40 + 40 > 60 announced: rejected before buffering.
        let overrun = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![0x16; 40]);
        let request = access_request(3, &teap_raw_response(ack.identifier, overrun), Some(&state));
        assert!(matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Reject
        ));
    }

    /// Run a TEAP peer up to the first Phase 2 server message and return the
    /// handler, peer, State and that EAP-Request.
    fn teap_into_phase2(
        pki: &TestPki,
        fragment_size: usize,
    ) -> (EapAuthHandler, TeapPeer, Vec<u8>, EapPacket) {
        let mut handler = teap_handler(pki);
        handler.set_max_fragment_size(fragment_size);
        let mut peer = TeapPeer::new(pki, 4096);
        let mut request = identity_request();
        for _ in 0..64 {
            let (state, attributes) = match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => (state, attributes),
                other => panic!("expected Challenge, got {other:?}"),
            };
            let challenge = packet_with(Code::AccessChallenge, request.identifier, attributes);
            let eap_request = eap_from_radius_packet(&challenge).unwrap().unwrap();
            let pkt = EapTlsPacket::from_eap_data(&eap_request.data).unwrap();
            if peer.handshake_done && !pkt.tls_data.is_empty() {
                return (handler, peer, state, eap_request);
            }
            let eap_response = peer.respond(&eap_request);
            request = access_request(
                challenge.identifier.wrapping_add(1),
                &eap_response,
                Some(&state),
            );
        }
        panic!("never reached Phase 2");
    }

    #[test]
    fn eap_teap_phase2_rejects_malformed_fragments() {
        let pki = gen_pki();
        let cases: Vec<(&str, EapTlsPacket)> = vec![
            (
                "first fragment with M but no L",
                EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![0x17; 50]),
            ),
            (
                "empty non-final fragment",
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(100), Vec::new()),
            ),
            (
                "peer set the S bit in Phase 2",
                EapTlsPacket::new(TlsFlags::new(false, false, true), None, vec![0x17; 50]),
            ),
            (
                "announced length above the bound",
                EapTlsPacket::new(
                    TlsFlags::new(true, true, false),
                    Some(u32::MAX),
                    vec![0x17; 50],
                ),
            ),
        ];
        for (name, pkt) in cases {
            let (handler, _peer, state, eap_request) = teap_into_phase2(&pki, 4096);
            let request = access_request(
                7,
                &teap_raw_response(eap_request.identifier, pkt),
                Some(&state),
            );
            assert!(
                matches!(
                    handler.authenticate_request(&request, secret()),
                    AuthResult::Reject
                ),
                "{name}: expected Reject"
            );
        }
    }

    #[test]
    fn eap_teap_phase2_rejects_overrun_and_data_during_server_fragments() {
        let pki = gen_pki();

        // Overrun: announced 30, first fragment 20 (ACKed), second 20 → Reject.
        let (handler, _peer, state, eap_request) = teap_into_phase2(&pki, 4096);
        let first = EapTlsPacket::new(TlsFlags::new(true, true, false), Some(30), vec![0x17; 20]);
        let request = access_request(
            7,
            &teap_raw_response(eap_request.identifier, first),
            Some(&state),
        );
        let (state, attributes) = match handler.authenticate_request(&request, secret()) {
            AuthResult::Challenge {
                state, attributes, ..
            } => (state, attributes),
            other => panic!("expected ACK, got {other:?}"),
        };
        let ack = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 7, attributes))
            .unwrap()
            .unwrap();
        assert!(
            EapTlsPacket::from_eap_data(&ack.data)
                .unwrap()
                .tls_data
                .is_empty()
        );
        let overrun = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![0x17; 20]);
        let request = access_request(8, &teap_raw_response(ack.identifier, overrun), Some(&state));
        assert!(matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Reject
        ));

        // Data while server fragments are pending: the server's Phase 2
        // message (MTU 32) is mid-flight; the peer must ACK, not send data.
        let (handler, _peer, state, eap_request) = teap_into_phase2(&pki, 32);
        assert!(
            EapTlsPacket::from_eap_data(&eap_request.data)
                .unwrap()
                .flags
                .more_fragments(),
            "server message is fragmented at MTU 32"
        );
        let data = EapTlsPacket::new(TlsFlags::new(true, false, false), Some(10), vec![0x17; 10]);
        let request = access_request(
            7,
            &teap_raw_response(eap_request.identifier, data),
            Some(&state),
        );
        assert!(matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Reject
        ));
    }

    // =====================================================================
    // Session store: eviction (capacity LRU, idle), terminal release, and
    // fail-closed handling of State for sessions that no longer exist.
    // =====================================================================

    /// Start an EAP-TLS conversation (Identity → Start) and return its State.
    fn start_conversation(handler: &EapAuthHandler, id: u8) -> Vec<u8> {
        let request = access_request(id, &EapPacket::identity_response(id, "alice"), None);
        match handler.authenticate_request(&request, secret()) {
            AuthResult::Challenge { state, .. } => state,
            other => panic!("expected Start, got {other:?}"),
        }
    }

    /// Identifier of the EAP-Request outstanding in conversation `state`
    /// (the one a valid EAP-Response must carry), or 0 when the State names
    /// no live conversation.
    fn outstanding(handler: &EapAuthHandler, state: &[u8]) -> u8 {
        EapAuthHandler::session_id_for_state(Some(state))
            .and_then(|id| {
                handler
                    .session_manager
                    .read()
                    .unwrap()
                    .get_session(&id)
                    .and_then(|s| s.outstanding_identifier)
            })
            .unwrap_or(0)
    }

    /// Continue conversation `state` with an empty EAP-TLS Response to its
    /// outstanding Request, in an Access-Request with RADIUS Identifier `id`.
    fn continue_conversation(handler: &EapAuthHandler, state: &[u8], id: u8) -> AuthResult {
        let response = EapTlsPacket::new(TlsFlags::new(false, false, false), None, Vec::new())
            .to_eap_response(outstanding(handler, state));
        handler.authenticate_request(&access_request(id, &response, Some(state)), secret())
    }

    /// Advance conversation `state` with the peer's ClientHello: a packet
    /// the server answers with a Challenge, which refreshes the session's
    /// LRU position (merely looking it up does not).
    fn advance_conversation(
        handler: &EapAuthHandler,
        pki: &TestPki,
        state: &[u8],
        id: u8,
    ) -> AuthResult {
        let mut peer = Supplicant::new(pki);
        let start = EapTlsPacket::start().to_eap_request(outstanding(handler, state));
        let response = peer.respond(&start);
        handler.authenticate_request(&access_request(id, &response, Some(state)), secret())
    }

    #[test]
    fn capacity_eviction_drops_least_recently_used_session_which_then_fails_closed() {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler.set_session_limits(600, 2);

        let a = start_conversation(&handler, 1);
        let b = start_conversation(&handler, 2);
        assert_eq!(handler.active_session_count(), 2);
        assert_eq!(handler.tls_sessions.read().unwrap().len(), 2);

        // Advance A so B becomes the least recently used.
        assert!(matches!(
            advance_conversation(&handler, &pki, &a, 10),
            AuthResult::Challenge { .. }
        ));

        // Third conversation: B is evicted.
        let _c = start_conversation(&handler, 3);
        assert_eq!(handler.active_session_count(), 2);
        assert_eq!(handler.tls_sessions.read().unwrap().len(), 2);
        assert_eq!(handler.eviction_counts(), (0, 1));

        // B's next packet is rejected (never accepted) and creates nothing.
        assert!(matches!(
            continue_conversation(&handler, &b, 4),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 2);
        assert!(handler.resolve_session(Some(&b)).is_none());
        assert!(handler.resolve_session(Some(&a)).is_some());
    }

    #[test]
    fn idle_session_is_reaped_and_fails_closed() {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler.set_session_limits(5, 100);
        let a = start_conversation(&handler, 1);
        assert_eq!(handler.active_session_count(), 1);

        let before = EAP_SESSIONS_EVICTED_IDLE.load(Ordering::Relaxed);
        let now = EapAuthHandler::now_secs();
        assert_eq!(
            handler.reap_at(now + 5),
            0,
            "not idle yet at exactly the timeout"
        );
        assert_eq!(handler.reap_at(now + 6), 1);
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.tls_sessions.read().unwrap().is_empty());
        assert_eq!(handler.eviction_counts(), (1, 0));
        assert!(EAP_SESSIONS_EVICTED_IDLE.load(Ordering::Relaxed) > before);

        assert!(matches!(
            continue_conversation(&handler, &a, 2),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 0);
    }

    /// RFC 3748 §4.1: the first Request of a conversation continues the
    /// NAS's Identifier sequence (Identity Response id + 1) instead of
    /// starting at 0, so it never repeats the Identity Request's Identifier.
    #[test]
    fn first_request_identifier_follows_the_nas_identity_request() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        for identity_id in [0u8, 1, 0x2A, 0xFE, 0xFF] {
            let request =
                access_request(7, &EapPacket::identity_response(identity_id, "alice"), None);
            let AuthResult::Challenge { attributes, .. } =
                handler.authenticate_request(&request, secret())
            else {
                panic!("expected EAP-TLS Start for identity id {identity_id}");
            };
            let challenge = packet_with(Code::AccessChallenge, 7, attributes);
            let start = eap_from_radius_packet(&challenge).unwrap().unwrap();
            assert_eq!(start.code, EapCode::Request);
            assert_eq!(start.eap_type, Some(EapType::Tls));
            assert_ne!(
                start.identifier, identity_id,
                "first Request reused the Identity Request's Identifier"
            );
            assert_eq!(start.identifier, identity_id.wrapping_add(1));
        }
    }

    /// The idle timeout is enforced by every incoming EAP packet, not only
    /// when a new conversation runs the reaper: an unrelated packet (here
    /// one with a forged State, which creates nothing) evicts the idle
    /// conversation, and its own late packet then fails closed.
    #[test]
    fn idle_session_is_evicted_by_any_incoming_packet() {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler.set_session_limits(5, 100);
        let a = start_conversation(&handler, 1);
        let a_id = EapAuthHandler::session_id_for_state(Some(&a)).unwrap();
        assert_eq!(handler.active_session_count(), 1);

        // Backdate A past the idle timeout without touching the LRU order.
        {
            let mut manager = handler.session_manager.write().unwrap();
            let session = manager.get_session_mut(&a_id).unwrap();
            session.last_activity -= 10;
        }

        // A packet for no live session: not a new conversation, still
        // evicts A before its own State is looked up.
        assert!(matches!(
            continue_conversation(&handler, b"nobody-0-0", 2),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.tls_sessions.read().unwrap().is_empty());
        assert_eq!(handler.eviction_counts(), (1, 0));

        // A's own late packet fails closed and revives nothing.
        assert!(matches!(
            continue_conversation(&handler, &a, 3),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 0);
        assert_eq!(handler.eviction_counts(), (1, 0));
    }

    /// An idle conversation's own late packet is rejected rather than
    /// touching (and reviving) the session, even when no other traffic ran
    /// the reaper in between.
    #[test]
    fn idle_session_cannot_be_revived_by_its_own_late_packet() {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler.set_session_limits(5, 100);
        let a = start_conversation(&handler, 1);
        let a_id = EapAuthHandler::session_id_for_state(Some(&a)).unwrap();
        handler
            .session_manager
            .write()
            .unwrap()
            .get_session_mut(&a_id)
            .unwrap()
            .last_activity -= 10;

        assert!(matches!(
            continue_conversation(&handler, &a, 2),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.tls_sessions.read().unwrap().is_empty());
        assert_eq!(handler.eviction_counts(), (1, 0));
    }

    /// A continuation of a live conversation at capacity evicts nothing: the
    /// per-packet reaper handles idle sessions only.
    #[test]
    fn per_packet_reaper_does_not_evict_for_capacity() {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler.set_session_limits(600, 2);
        let a = start_conversation(&handler, 1);
        let _b = start_conversation(&handler, 2);
        assert_eq!(handler.active_session_count(), 2);

        // A bogus-State packet while the store is full displaces nobody.
        assert!(matches!(
            continue_conversation(&handler, b"nobody-0-0", 3),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 2);
        assert!(handler.resolve_session(Some(&a)).is_some());
        assert_eq!(handler.eviction_counts(), (0, 0));
    }

    #[test]
    fn unknown_state_is_rejected_without_creating_a_session() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        assert!(matches!(
            continue_conversation(&handler, b"alice-0-forged", 1),
            AuthResult::Reject
        ));
        // Non-UTF-8 State too.
        assert!(matches!(
            continue_conversation(&handler, &[0xFF, 0xFE, 0x00], 2),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.tls_sessions.read().unwrap().is_empty());
    }

    #[test]
    fn terminal_outcomes_release_session_state() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);

        // Accept releases everything.
        let mut request = identity_request();
        loop {
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    assert_eq!(handler.active_session_count(), 1);
                    let mut challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    challenge
                        .add_attribute(Attribute::new(AttributeType::State as u8, state).unwrap());
                    request = answer_challenge(&mut peer, &challenge);
                }
                AuthResult::Accept { .. } => break,
                other @ (AuthResult::Reject | AuthResult::Discard) => {
                    panic!("EAP-TLS rejected: {other:?}")
                }
            }
        }
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.tls_sessions.read().unwrap().is_empty());

        // Reject releases everything too.
        let state = start_conversation(&handler, 1);
        assert_eq!(handler.active_session_count(), 1);
        let bad = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![1, 2, 3]);
        let request = access_request(
            2,
            &bad.to_eap_response(outstanding(&handler, &state)),
            Some(&state),
        );
        assert!(matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Reject
        ));
        assert_eq!(handler.active_session_count(), 0);
        assert!(handler.tls_sessions.read().unwrap().is_empty());
    }

    #[test]
    fn eap_tls_rejects_peer_start_bit() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let state = start_conversation(&handler, 1);
        let pkt = EapTlsPacket::new(TlsFlags::new(false, false, true), None, vec![0x16; 10]);
        let request = access_request(
            2,
            &pkt.to_eap_response(outstanding(&handler, &state)),
            Some(&state),
        );
        assert!(matches!(
            handler.authenticate_request(&request, secret()),
            AuthResult::Reject
        ));
    }

    // =====================================================================
    // Conversation correlation: random State bound to the NAS and the user,
    // RFC 3748 §4.1 Identifier matching, and RFC 5080 §2.2.2 replay
    // of the cached reply to a retransmitted Access-Request.
    // =====================================================================

    /// Everything about a conversation that a refused packet must not change.
    fn session_snapshot(
        handler: &EapAuthHandler,
        state: &[u8],
    ) -> (u64, u64, Option<u8>, EapState) {
        let id = EapAuthHandler::session_id_for_state(Some(state)).unwrap();
        let manager = handler.session_manager.read().unwrap();
        let s = manager.get_session(&id).expect("live session");
        (
            s.lru_seq,
            s.last_activity,
            s.outstanding_identifier,
            s.state,
        )
    }

    /// Start an EAP-TLS conversation for `peer` from `client` and return its
    /// State and the peer's ClientHello Response (not yet sent).
    fn start_tls(
        handler: &EapAuthHandler,
        peer: &mut Supplicant,
        client: IpAddr,
    ) -> (Vec<u8>, EapPacket) {
        let identity = identity_request();
        let AuthResult::Challenge {
            state, attributes, ..
        } = handler.authenticate_request_from(&identity, secret(), client)
        else {
            panic!("expected EAP-TLS Start");
        };
        let start = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 1, attributes))
            .unwrap()
            .unwrap();
        (state, peer.respond(&start))
    }

    /// Drive the conversation from `request` to its Access-Accept and return
    /// the MSK; every Challenge must name the same conversation.
    fn finish_tls(
        handler: &EapAuthHandler,
        peer: &mut Supplicant,
        mut request: Packet,
        state: &[u8],
        client: IpAddr,
    ) -> Zeroizing<Vec<u8>> {
        loop {
            assert!(request.identifier < 64, "EAP-TLS did not converge");
            match handler.authenticate_request_from(&request, secret(), client) {
                AuthResult::Challenge {
                    state: s,
                    attributes,
                    ..
                } => {
                    assert_eq!(
                        EapAuthHandler::session_id_for_state(Some(&s)),
                        EapAuthHandler::session_id_for_state(Some(state)),
                    );
                    let mut c = packet_with(Code::AccessChallenge, request.identifier, attributes);
                    c.add_attribute(Attribute::new(AttributeType::State as u8, s).unwrap());
                    request = answer_challenge(peer, &c);
                }
                AuthResult::Accept { msk, .. } => return msk.expect("MSK"),
                other => panic!("conversation failed: {other:?}"),
            }
        }
    }

    /// RFC 2865 §5.24 / §5: the State is a fixed 16 octets from the CSPRNG,
    /// unique per conversation (even for one user within the same
    /// millisecond), unrelated to the User-Name, and encodable for any
    /// User-Name length (the old `username-millis-seq` State overflowed the
    /// 253-octet limit for long names).
    #[test]
    fn state_is_sixteen_random_octets_unrelated_to_the_user() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let long_user = "u".repeat(253);
        let mut seen = std::collections::HashSet::new();
        for (i, user) in ["alice", "alice", "alice", long_user.as_str()]
            .into_iter()
            .enumerate()
        {
            let id = i as u8;
            let request = access_request_from_nas(
                id,
                &EapPacket::identity_response(id, user),
                None,
                user,
                "test-nas",
                None,
            );
            let AuthResult::Challenge { state, .. } =
                handler.authenticate_request(&request, secret())
            else {
                panic!("expected a Challenge for user {user:.8}…");
            };
            assert_eq!(state.len(), STATE_LEN);
            assert!(Attribute::new(AttributeType::State as u8, state.clone()).is_ok());
            assert!(!state.windows(5).any(|w| w == b"alice"));
            assert!(state.iter().any(|b| *b != 0));
            assert!(seen.insert(state), "State repeated across conversations");
        }
        assert_eq!(handler.active_session_count(), 4);
    }

    /// A State is honoured only from the RADIUS client, NAS-Identifier /
    /// NAS-IP-Address and User-Name that started the conversation. Any other
    /// presenter gets an Access-Reject and the live conversation is left
    /// exactly as it was, so its own NAS still completes it.
    #[test]
    fn state_from_another_nas_or_user_is_rejected_without_touching_the_conversation() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let nas: IpAddr = "192.0.2.10".parse().unwrap();
        let mut peer = Supplicant::alice(&pki);
        let (state, client_hello) = start_tls(&handler, &mut peer, nas);
        let before = session_snapshot(&handler, &state);

        let other: IpAddr = "192.0.2.11".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.11".parse().unwrap();
        let hello = |id, user, nas_id, nas_ip| {
            access_request_from_nas(id, &client_hello, Some(&state), user, nas_id, nas_ip)
        };
        let attempts = [
            (
                hello(2, "alice", "test-nas", None),
                other,
                "another client address",
            ),
            (
                hello(3, "alice", "test-nas", None),
                mapped,
                "another client (v4-mapped)",
            ),
            (
                hello(4, "alice", "other-nas", None),
                nas,
                "another NAS-Identifier",
            ),
            (
                hello(5, "alice", "test-nas", Some([192, 0, 2, 99])),
                nas,
                "an added NAS-IP-Address",
            ),
            (
                hello(6, "mallory", "test-nas", None),
                nas,
                "another User-Name",
            ),
        ];
        for (request, client, what) in attempts {
            assert_eq!(
                handler.authenticate_request_from(&request, secret(), client),
                AuthResult::Reject,
                "{what}"
            );
            assert_eq!(
                session_snapshot(&handler, &state),
                before,
                "{what} touched the conversation"
            );
        }
        // Without the client address the binding differs as well.
        assert_eq!(
            handler.authenticate_request(&hello(7, "alice", "test-nas", None), secret()),
            AuthResult::Reject
        );
        assert_eq!(session_snapshot(&handler, &state), before);
        assert_eq!(handler.tls_sessions.read().unwrap().len(), 1);

        // The NAS that started it finishes it.
        let msk = finish_tls(
            &handler,
            &mut peer,
            hello(8, "alice", "test-nas", None),
            &state,
            nas,
        );
        assert!(msk == peer.msk(), "the MSKs differ");
    }

    /// RFC 3748 §4.1: a Response whose Identifier is not the outstanding
    /// Request's is silently discarded (no reply), and so is a duplicate of
    /// a Response already processed, forwarded under a new RADIUS
    /// Identifier. Neither changes the conversation.
    #[test]
    fn response_to_a_request_not_outstanding_is_silently_discarded() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let nas: IpAddr = "192.0.2.10".parse().unwrap();
        let mut peer = Supplicant::alice(&pki);
        let (state, client_hello) = start_tls(&handler, &mut peer, nas);
        let before = session_snapshot(&handler, &state);
        assert_eq!(before.2, Some(client_hello.identifier));

        for wrong in (0..=255u8).filter(|id| *id != client_hello.identifier) {
            let mut forged = client_hello.clone();
            forged.identifier = wrong;
            let request = access_request(2, &forged, Some(&state));
            assert_eq!(
                handler.authenticate_request_from(&request, secret(), nas),
                AuthResult::Discard,
                "Identifier {wrong}"
            );
        }
        assert_eq!(session_snapshot(&handler, &state), before);

        // The matching Response is processed …
        let first = access_request(3, &client_hello, Some(&state));
        let AuthResult::Challenge { attributes, .. } =
            handler.authenticate_request_from(&first, secret(), nas)
        else {
            panic!("the matching Response must advance the conversation");
        };
        let after = session_snapshot(&handler, &state);
        assert_ne!(after.2, before.2, "a new Request is outstanding");

        // … and a copy of it under a new RADIUS Identifier is a duplicate.
        let duplicate = access_request(4, &client_hello, Some(&state));
        assert_eq!(
            handler.authenticate_request_from(&duplicate, secret(), nas),
            AuthResult::Discard
        );
        assert_eq!(session_snapshot(&handler, &state), after);

        let mut c = packet_with(Code::AccessChallenge, 3, attributes);
        c.add_attribute(Attribute::new(AttributeType::State as u8, state.clone()).unwrap());
        let next = answer_challenge(&mut peer, &c);
        assert!(
            finish_tls(&handler, &mut peer, next, &state, nas) == peer.msk(),
            "the MSKs differ"
        );
    }

    /// An EAP-Response/Identity, or an EAP-Start, always starts a new
    /// conversation: presenting a live conversation's State with it neither
    /// resumes nor restarts that conversation.
    #[test]
    fn identity_response_never_resumes_or_restarts_a_live_conversation() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let a = start_conversation(&handler, 1);
        let before = session_snapshot(&handler, &a);

        let identity = access_request(2, &EapPacket::identity_response(9, "alice"), Some(&a));
        let AuthResult::Challenge { state: b, .. } =
            handler.authenticate_request(&identity, secret())
        else {
            panic!("expected a new conversation");
        };
        assert_ne!(b, a);

        // RFC 3579 §2.1 EAP-Start (an EAP-Message of length 2): a new
        // conversation as well.
        let mut p = Packet::new(Code::AccessRequest, 3, generate_request_authenticator());
        p.add_attribute(Attribute::string(AttributeType::UserName as u8, "alice").unwrap());
        p.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "test-nas").unwrap());
        p.add_attribute(Attribute::new(AttributeType::State as u8, a.clone()).unwrap());
        p.add_attribute(Attribute::new(AttributeType::EapMessage as u8, vec![]).unwrap());
        let AuthResult::Challenge { state: c, .. } = handler.authenticate_request(&p, secret())
        else {
            panic!("expected a new conversation");
        };
        assert!(c != a && c != b);

        assert_eq!(handler.active_session_count(), 3);
        assert_eq!(session_snapshot(&handler, &a), before);
    }

    /// RFC 3579 §2.6.2: an Access-Request carrying an EAP-Request (role
    /// reversal), or an EAP-Success / EAP-Failure, is rejected without
    /// starting, consuming or touching a conversation, even when it carries
    /// a live State and the outstanding Identifier.
    #[test]
    fn eap_packets_other_than_responses_are_rejected_without_touching_anything() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let nas: IpAddr = "192.0.2.10".parse().unwrap();
        let mut peer = Supplicant::alice(&pki);
        let (state, client_hello) = start_tls(&handler, &mut peer, nas);
        let before = session_snapshot(&handler, &state);
        let id = client_hello.identifier;

        let packets = [
            EapPacket::new(
                EapCode::Request,
                9,
                Some(EapType::Identity),
                b"alice".to_vec(),
            ),
            EapPacket::new(
                EapCode::Request,
                id,
                Some(EapType::Tls),
                client_hello.data.clone(),
            ),
            EapPacket::success(id),
            EapPacket::failure(id),
        ];
        for (n, eap) in packets.iter().enumerate() {
            let request = access_request(10 + n as u8, eap, Some(&state));
            assert_eq!(
                handler.authenticate_request_from(&request, secret(), nas),
                AuthResult::Reject,
                "{:?}",
                eap.code
            );
            assert_eq!(session_snapshot(&handler, &state), before);
        }
        assert_eq!(handler.active_session_count(), 1);

        let request = access_request(20, &client_hello, Some(&state));
        assert!(
            finish_tls(&handler, &mut peer, request, &state, nas) == peer.msk(),
            "the MSKs differ"
        );
    }

    /// RFC 5080 §2.2.2: packets with an invalid Message-Authenticator do not
    /// affect the duplicate cache in any way, and RFC 3579 §2.6.2: the
    /// Access-Reject for an encapsulated EAP-Request carries an
    /// EAP-Response/Nak, not an EAP-Failure.
    #[tokio::test]
    async fn unverified_packets_leave_the_cache_alone_and_role_reversal_gets_a_nak() {
        let pki = gen_pki();
        let handler = Arc::new(eap_handler(&pki));
        let cfg = server_config(Arc::clone(&handler));
        let nas: std::net::SocketAddr = "10.0.0.1:1812".parse().unwrap();

        let identity = identity_request().encode().unwrap();
        let reply = send(&cfg, nas, &identity).await.unwrap().unwrap();
        let cached = cfg.request_cache.len();

        for n in 0..20u8 {
            let mut forged = access_request(100 + n, &EapPacket::identity_response(1, "x"), None);
            forged.attributes.last_mut().unwrap().value = vec![n; 16];
            assert!(send(&cfg, nas, &forged.encode().unwrap()).await.is_err());
        }
        // Same Identifier and Request Authenticator as the answered request,
        // invalid Message-Authenticator: no Conflict entry, no effect.
        let mut forged = Packet::decode(&identity).unwrap();
        forged.attributes.last_mut().unwrap().value = vec![0xEE; 16];
        assert!(send(&cfg, nas, &forged.encode().unwrap()).await.is_err());
        assert_eq!(cfg.request_cache.len(), cached);
        assert_eq!(send(&cfg, nas, &identity).await.unwrap().unwrap(), reply);

        let role_reversed = EapPacket::new(EapCode::Request, 7, Some(EapType::Identity), vec![]);
        let reject = send(
            &cfg,
            nas,
            &access_request(50, &role_reversed, None).encode().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let reject = Packet::decode(&reject).unwrap();
        assert_eq!(reject.code, Code::AccessReject);
        let nak = eap_from_radius_packet(&reject).unwrap().unwrap();
        assert_eq!(
            (nak.code, nak.identifier, nak.eap_type, nak.data),
            (EapCode::Response, 7, Some(EapType::Nak), vec![0])
        );
    }

    fn server_config(handler: Arc<EapAuthHandler>) -> Arc<ServerConfig> {
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        Arc::new(ServerConfig::from_config(config, handler).unwrap())
    }

    async fn send(
        cfg: &Arc<ServerConfig>,
        from: std::net::SocketAddr,
        bytes: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::server::ServerError> {
        RadiusServer::process_request(bytes, from, secret(), PortRole::Auth, cfg).await
    }

    /// RFC 5080 §2.2.2: a NAS that lost a reply retransmits the identical
    /// Access-Request and must get the identical reply, not a second
    /// processing of the request (which would start a second conversation,
    /// or be discarded or rejected mid-conversation). Every Challenge (each
    /// with the conversation's random State) and the final Access-Accept,
    /// MS-MPPE keys included, are replayed byte for byte, also after the
    /// conversation has ended, without advancing or recreating it.
    #[tokio::test]
    async fn retransmitted_requests_get_the_cached_reply_byte_for_byte() {
        let pki = gen_pki();
        let handler = Arc::new(eap_handler(&pki));
        let cfg = server_config(Arc::clone(&handler));
        let nas: std::net::SocketAddr = "10.0.0.1:1812".parse().unwrap();
        let mut peer = Supplicant::alice(&pki);

        let mut request = identity_request();
        let mut exchanges = Vec::new();
        let accept = loop {
            assert!(request.identifier < 64, "EAP-TLS did not converge");
            let bytes = request.encode().unwrap();
            let reply = send(&cfg, nas, &bytes).await.unwrap().expect("a reply");
            let live = handler.active_session_count();
            let again = send(&cfg, nas, &bytes)
                .await
                .unwrap()
                .expect("the cached reply");
            assert_eq!(again, reply, "retransmission answered differently");
            assert_eq!(handler.active_session_count(), live);
            exchanges.push((bytes, reply.clone(), request.authenticator));
            let response = Packet::decode(&reply).unwrap();
            match response.code {
                Code::AccessChallenge => request = answer_challenge(&mut peer, &response),
                Code::AccessAccept => break response,
                other => panic!("unexpected {other:?}"),
            }
        };
        assert!(exchanges.len() > 3);
        assert_eq!(handler.active_session_count(), 0, "the Accept ended it");

        // Within the cache TTL every request of the finished conversation
        // still gets its own reply, the final Access-Accept included.
        for (bytes, reply, _) in &exchanges {
            assert_eq!(&send(&cfg, nas, bytes).await.unwrap().unwrap(), reply);
        }
        assert_eq!(handler.active_session_count(), 0, "nothing was recreated");

        // The replayed Accept still decrypts to the supplicant's MSK under
        // the authenticator of the request it answers.
        let (_, reply, authenticator) = exchanges.last().unwrap();
        let replayed = Packet::decode(reply).unwrap();
        assert_eq!(reply, &accept.encode().unwrap());
        let keys = MppeKeys::from_packet(&replayed, secret(), authenticator)
            .unwrap()
            .expect("MS-MPPE keys");
        assert!(
            keys.recv_key[..] == peer.msk()[..32],
            "Recv-Key = MSK[0..32]"
        );
    }

    #[tokio::test]
    async fn committed_ack_requires_a_live_prepared_reply_and_enough_space() {
        let pki = gen_pki();
        for outcome in ["oversized", "expired", "missing decision"] {
            let handler = Arc::new(eap_handler(&pki));
            let cfg = server_config(handler.clone());
            let nas = "10.0.0.1:1812".parse().unwrap();
            let mut peer = Supplicant::alice(&pki);
            let mut request = identity_request();
            while peer.app_data.is_empty() {
                assert!(request.identifier < 64);
                let reply = send(&cfg, nas, &request.encode().unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                request = answer_challenge(&mut peer, &Packet::decode(&reply).unwrap());
            }
            assert_eq!(handler.prepared_replies.lock().unwrap().len(), 1);
            if outcome == "expired" {
                assert_eq!(handler.reap_idle_at(EapAuthHandler::now_secs() + 3600), 1);
            } else if outcome == "missing decision" {
                handler.prepared_replies.lock().unwrap().clear();
            } else {
                let mut oversized = request.clone();
                oversized.identifier = 200;
                let auth = oversized.attributes.pop().unwrap();
                for _ in 0..16 {
                    oversized.add_attribute(
                        Attribute::new(AttributeType::ProxyState as u8, vec![0; 243]).unwrap(),
                    );
                }
                oversized.add_attribute(auth);
                let wire = resign(oversized).encode().unwrap();
                assert!(send(&cfg, nas, &wire).await.unwrap().is_none());
                assert_eq!(handler.prepared_replies.lock().unwrap().len(), 1);
            }
            let reply = send(&cfg, nas, &request.encode().unwrap()).await.unwrap();
            if outcome == "oversized" {
                assert_eq!(
                    Packet::decode(&reply.unwrap()).unwrap().code,
                    Code::AccessAccept
                );
            } else {
                assert!(reply.is_none(), "{outcome}");
            }
            assert_eq!(handler.active_session_count(), 0, "{outcome}");
            assert!(handler.prepared_replies.lock().unwrap().is_empty());
            assert!(handler.undecided_accepts.lock().unwrap().is_empty());
        }
    }

    /// The final Access-Reject is replayed like any reply; an EAP-Response
    /// the handler discards gets no reply, and neither do its
    /// retransmissions; a packet that reuses an answered request's
    /// Identifier and Request Authenticator with other content is dropped,
    /// never answered from the cache; and the conversation is bound to the
    /// address the server received it from.
    #[tokio::test]
    async fn final_reject_is_replayed_and_discards_stay_silent() {
        let pki = gen_pki();
        let handler = Arc::new(eap_handler(&pki));
        let cfg = server_config(Arc::clone(&handler));
        let nas: std::net::SocketAddr = "10.0.0.1:1812".parse().unwrap();
        let other_nas: std::net::SocketAddr = "10.0.0.2:1812".parse().unwrap();

        let start = |reply: &[u8]| {
            let p = Packet::decode(reply).unwrap();
            assert_eq!(p.code, Code::AccessChallenge);
            let state = p
                .find_attribute(AttributeType::State as u8)
                .unwrap()
                .value
                .clone();
            (state, eap_from_radius_packet(&p).unwrap().unwrap())
        };

        // A conversation ending in Access-Reject (a malformed EAP-TLS packet).
        let first = send(&cfg, nas, &identity_request().encode().unwrap())
            .await
            .unwrap()
            .unwrap();
        let (state, start_eap) = start(&first);
        let bad = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![1, 2, 3])
            .to_eap_response(start_eap.identifier);
        let bad = access_request(2, &bad, Some(&state)).encode().unwrap();
        let reject = send(&cfg, nas, &bad).await.unwrap().unwrap();
        assert_eq!(Packet::decode(&reject).unwrap().code, Code::AccessReject);
        assert_eq!(handler.active_session_count(), 0);
        assert_eq!(send(&cfg, nas, &bad).await.unwrap().unwrap(), reject);

        // A new conversation; a Response with the wrong EAP Identifier is
        // silently discarded, and so are its retransmissions.
        let first = send(&cfg, nas, &identity_request().encode().unwrap())
            .await
            .unwrap()
            .unwrap();
        let (state, start_eap) = start(&first);
        let mut peer = Supplicant::alice(&pki);
        let hello = peer.respond(&start_eap);
        let mut wrong = hello.clone();
        wrong.identifier = hello.identifier.wrapping_add(1);
        let wrong = access_request(3, &wrong, Some(&state)).encode().unwrap();
        assert!(send(&cfg, nas, &wrong).await.unwrap().is_none());
        assert!(matches!(
            send(&cfg, nas, &wrong).await,
            Err(crate::server::ServerError::DuplicateRequest)
        ));

        // The right Response from another NAS address is rejected and the
        // conversation survives for its own NAS.
        let request = access_request(4, &hello, Some(&state));
        let reply = send(&cfg, other_nas, &request.encode().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(Packet::decode(&reply).unwrap().code, Code::AccessReject);
        let request = access_request(5, &hello, Some(&state));
        let bytes = request.encode().unwrap();
        let reply = send(&cfg, nas, &bytes).await.unwrap().unwrap();
        assert_eq!(Packet::decode(&reply).unwrap().code, Code::AccessChallenge);

        // Same RADIUS Identifier and Request Authenticator as that answered
        // request, different content: dropped, not answered from the cache.
        let mut altered = request.clone();
        altered
            .attributes
            .retain(|a| a.attr_type != AttributeType::NasIdentifier as u8);
        altered.attributes.insert(
            0,
            Attribute::string(AttributeType::NasIdentifier as u8, "x").unwrap(),
        );
        let altered = resign(altered).encode().unwrap();
        assert_ne!(altered, bytes);
        assert!(matches!(
            send(&cfg, nas, &altered).await,
            Err(crate::server::ServerError::DuplicateRequest)
        ));
        assert_eq!(handler.active_session_count(), 1);
    }

    // ---- EAP-TEAP identity binding (inner identity, Phase 1 certificate) ----

    /// A TEAP handler whose tunnel verifies client certificates against the
    /// test CA (`required` recorded as the config's `require_client_cert`)
    /// and whose inner handler knows `users`.
    fn teap_client_auth_handler(
        pki: &TestPki,
        users: &[(&str, &str)],
        required: bool,
        allow_anonymous: bool,
    ) -> EapAuthHandler {
        use radius_proto::eap::eap_tls::{
            build_client_cert_verifier, build_server_config_with_client_verifier,
        };

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let verifier = build_client_cert_verifier(&pki.ca_path).unwrap();
        let server_config = build_server_config_with_client_verifier(
            &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            Some(verifier),
        )
        .unwrap();
        let mut inner = SimpleAuthHandler::new();
        for (user, password) in users {
            inner.add_user(*user, *password);
        }
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler.configure_teap_with_client_auth("", Arc::new(server_config), required);
        handler
            .set_teap_allow_anonymous_identity("", allow_anonymous)
            .unwrap();
        handler
    }

    /// A server-authenticated TEAP handler (no client certificates).
    fn teap_anonymous_handler(users: &[(&str, &str)], pki: &TestPki) -> EapAuthHandler {
        let mut handler = teap_handler_with_users(pki, users);
        handler.set_teap_allow_anonymous_identity("", true).unwrap();
        handler
    }

    /// RFC 9930 §3.7 / RFC 5216 §5.2: a Phase 1 certificate whose SAN names
    /// the inner identity is accepted on the named path; the outer User-Name
    /// is authorized (it equals the inner identity) and the MSK matches.
    #[test]
    fn eap_teap_binds_phase1_cert_to_inner_identity() {
        let pki = gen_pki();
        let user = user_identity("sanuser");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, false);
        let (cert, key) = client_cert(&pki, "usg teap device", vec![email_san(&user)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());

        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, &user));
        match result {
            AuthResult::Accept {
                msk,
                authorized_identity,
                ..
            } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
                assert!(authorized_identity.is_none());
            }
            _ => panic!("expected Access-Accept"),
        }
        let verified = lines_with(&log, "continue_eap_teap: peer identity verified");
        assert_eq!(verified.len(), 1);
        assert!(verified[0].contains("rfc822_name"));
        assert_username_quoted(&log, "continue_eap_teap: success (MSK emitted)");
    }

    /// A Phase 1 certificate naming another user is rejected although the
    /// inner password is right; the reject line carries a reason code and no
    /// certificate value or inner identity.
    #[test]
    fn eap_teap_rejects_phase1_cert_naming_other_user() {
        let pki = gen_pki();
        let user = user_identity("teapuser");
        let other = user_identity("certowner");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, false);
        let (cert, key) = client_cert(&pki, "usg teap other device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());

        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert_eq!(peer.server_result, Some(TeapResult::Failure));
        let failed = lines_with(&log, "continue_eap_teap: peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("san_mismatch"));
        assert!(
            !log.contains(other.as_str()),
            "SAN value must not be logged"
        );
        assert!(
            !log.contains("usg teap other device"),
            "CN must not be logged"
        );
    }

    /// The binding runs even when the inner password is wrong, so its
    /// outcome (and its cost) does not depend on password correctness.
    #[test]
    fn eap_teap_binding_runs_on_wrong_password() {
        let pki = gen_pki();
        let user = user_identity("teapuser");
        let other = user_identity("certowner");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, false);
        let (cert, key) = client_cert(&pki, "usg teap other device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        peer.password = Some(format!("{}x", teap_password()));

        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let failed = lines_with(&log, "continue_eap_teap: peer identity verification failed");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("san_mismatch"));
    }

    /// What the peer and the NAS see of a TEAP conversation: the final
    /// result, the EAP-Request Identifiers of Phase 1, and the Identifier
    /// and Type-Data length of each Phase 2 EAP-Request (those that reach
    /// the peer after its handshake completed). Phase 1 lengths are left
    /// out: the server's flight carries an ECDSA signature whose DER length
    /// varies by a few octets per handshake, independently of the inputs.
    struct TeapTranscript {
        result: AuthResult,
        phase1: Vec<u8>,
        phase2: Vec<(u8, usize)>,
    }

    /// [`run_teap_as`], recording a [`TeapTranscript`].
    fn teap_transcript(
        handler: &EapAuthHandler,
        peer: &mut TeapPeer,
        outer: &str,
    ) -> TeapTranscript {
        let mut request = access_request_from_nas(
            1,
            &EapPacket::identity_response(1, outer),
            None,
            outer,
            "test-nas",
            None,
        );
        let (mut phase1, mut phase2) = (Vec::new(), Vec::new());
        for _ in 0..512 {
            match handler.authenticate_request(&request, secret()) {
                AuthResult::Challenge {
                    state, attributes, ..
                } => {
                    let challenge =
                        packet_with(Code::AccessChallenge, request.identifier, attributes);
                    let eap_request = eap_from_radius_packet(&challenge).unwrap().unwrap();
                    if peer.handshake_done {
                        phase2.push((eap_request.identifier, eap_request.data.len()));
                    } else {
                        phase1.push(eap_request.identifier);
                    }
                    let eap_response = peer.respond(&eap_request);
                    request = access_request_from_nas(
                        request.identifier.wrapping_add(1),
                        &eap_response,
                        Some(&state),
                        outer,
                        "test-nas",
                        None,
                    );
                }
                result => {
                    return TeapTranscript {
                        result,
                        phase1,
                        phase2,
                    };
                }
            }
        }
        panic!("TEAP conversation did not terminate");
    }

    /// #113 / RFC 9930 §3.6.6, §3.9: EAP-TEAP sends no TLS alert on an
    /// identity reject. A Phase 1 certificate naming another user (right
    /// password) and a wrong password (matching certificate) give the same
    /// transcript: the same Access-Challenges with the same Identifiers and
    /// EAP lengths, the protected Result=Failure, no TLS alert at the peer,
    /// then Access-Reject. Only the server log tells them apart.
    #[test]
    fn eap_teap_identity_reject_is_indistinguishable_from_wrong_password() {
        let pki = gen_pki();
        // Equal lengths everywhere, so any length difference would come from
        // the server's handling, not from the inputs.
        let user = user_identity("teapusera");
        let other = user_identity("teapuserb");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, false);
        let right = teap_password();
        let last = if right.ends_with('f') { 'e' } else { 'f' };
        let wrong = format!("{}{last}", &right[..right.len() - 1]);
        assert_ne!(wrong.as_str(), right);

        // Identity factor fails, password right.
        let (cert, key) = client_cert(&pki, "usg teap device", vec![email_san(&other)]);
        let mut identity_peer = TeapPeer::with_client_cert(&pki, cert, key);
        identity_peer.inner_username = Some(user.clone());
        let (identity, identity_log) =
            capture_logs(|| teap_transcript(&handler, &mut identity_peer, &user));

        // Identity factor matches, password wrong.
        let (cert, key) = client_cert(&pki, "usg teap device", vec![email_san(&user)]);
        let mut password_peer = TeapPeer::with_client_cert(&pki, cert, key);
        password_peer.inner_username = Some(user.clone());
        password_peer.password = Some(wrong);
        let (password, password_log) =
            capture_logs(|| teap_transcript(&handler, &mut password_peer, &user));

        assert_eq!(identity.result, AuthResult::Reject);
        assert_eq!(password.result, AuthResult::Reject);
        // Phase 1: the same number of Requests with the same Identifiers.
        // Phase 2 (the password request and Result=Failure, protected
        // records of fixed size): the same Identifiers and the same lengths.
        assert!(!identity.phase1.is_empty(), "Phase 1 recorded");
        assert!(identity.phase2.len() >= 2, "Phase 2 exchange recorded");
        assert_eq!(identity.phase1, password.phase1, "same Phase 1 Requests");
        assert_eq!(
            identity.phase2, password.phase2,
            "same Phase 2 Requests, Identifiers and EAP lengths"
        );
        for peer in [&mut identity_peer, &mut password_peer] {
            assert_eq!(peer.server_result, Some(TeapResult::Failure));
            assert!(peer.peer_result_sent, "peer answered the Result TLV");
            // rustls keeps a received alert as the connection's error, so a
            // clean `process_new_packets` proves none arrived.
            assert!(
                peer.conn.process_new_packets().is_ok(),
                "peer received no TLS alert"
            );
        }
        assert_eq!(
            lines_with(
                &identity_log,
                "continue_eap_teap: peer identity verification failed"
            )
            .len(),
            1
        );
        assert!(
            lines_with(
                &password_log,
                "continue_eap_teap: peer identity verification failed"
            )
            .is_empty()
        );
        for log in [&identity_log, &password_log] {
            assert!(!log.contains("TLS alert"), "no alert path on EAP-TEAP");
        }
        assert_eq!(handler.active_session_count(), 0, "sessions released");
    }

    /// Named outer identity: an inner identity that differs is refused even
    /// with that user's correct password.
    #[test]
    fn eap_teap_named_outer_inner_mismatch_rejected() {
        let pki = gen_pki();
        let alice = user_identity("alice");
        let bob = user_identity("bob");
        let handler = teap_handler_with_users(&pki, &[(&bob, teap_password())]);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(bob.clone());

        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, &alice));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let refused = lines_with(&log, "continue_eap_teap: inner identity refused");
        assert_eq!(refused.len(), 1);
        assert!(refused[0].contains("inner_identity_mismatch"));
        assert_username_quoted(&log, "continue_eap_teap: inner identity refused");
        assert!(
            !refused[0].contains(bob.as_str()),
            "inner identity not logged"
        );
    }

    /// RFC 9930 §2 anonymous outer identity (opt-in): the inner identity is
    /// authorized and returned for the Access-Accept User-Name.
    #[test]
    fn eap_teap_anonymous_authorizes_inner_identity() {
        let pki = gen_pki();
        let user = user_identity("teapuser");
        let handler = teap_anonymous_handler(&[(&user, teap_password())], &pki);
        for outer in ["@usg.test", "anonymous@usg.test"] {
            let mut peer = TeapPeer::new(&pki, 4096);
            peer.inner_username = Some(user.clone());
            match run_teap_as(&handler, &mut peer, outer).0 {
                AuthResult::Accept {
                    msk,
                    authorized_identity,
                    ..
                } => {
                    assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
                    assert_eq!(authorized_identity.as_deref(), Some(user.as_str()));
                }
                _ => panic!("expected Access-Accept"),
            }
        }
    }

    /// With a Phase 1 certificate on the anonymous path, the certificate
    /// must name the inner identity.
    #[test]
    fn eap_teap_anonymous_with_cert_binds_inner() {
        let pki = gen_pki();
        let user = user_identity("sanuser");
        let other = user_identity("certowner");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, true);

        let (cert, key) = client_cert(&pki, "usg teap device", vec![email_san(&user)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        match run_teap_as(&handler, &mut peer, "@usg.test").0 {
            AuthResult::Accept {
                authorized_identity,
                ..
            } => assert_eq!(authorized_identity.as_deref(), Some(user.as_str())),
            _ => panic!("expected Access-Accept"),
        }

        let (cert, key) = client_cert(&pki, "usg teap device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        let (result, _) = run_teap_as(&handler, &mut peer, "@usg.test");
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
    }

    /// With the option off, an anonymous-form outer identity never
    /// authenticates, even if a user record is literally named like it; with
    /// it on, such a record is not a valid inner identity.
    #[test]
    fn eap_teap_anonymous_disabled_never_authorizes_outer_name() {
        let pki = gen_pki();
        let outer = "@usg.test";
        let handler = teap_handler_with_users(&pki, &[(outer, teap_password())]);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(outer.to_string());
        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, outer));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let refused = lines_with(&log, "continue_eap_teap: inner identity refused");
        assert_eq!(refused.len(), 1);
        assert!(refused[0].contains("anonymous_identity_disabled"));
        assert_username_quoted(&log, "continue_eap_teap: inner identity refused");

        let handler = teap_anonymous_handler(&[(outer, teap_password())], &pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(outer.to_string());
        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, outer));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let refused = lines_with(&log, "continue_eap_teap: inner identity refused");
        assert_eq!(refused.len(), 1);
        assert!(refused[0].contains("inner_identity_invalid"));
    }

    /// Anonymous path: an inner identity outside the outer realm is refused
    /// even with its correct password (RFC 9930 §4.2.6 code 1021).
    #[test]
    fn eap_teap_anonymous_inner_wrong_realm_rejected() {
        let pki = gen_pki();
        let user = "realmuser@other.test";
        let handler = teap_anonymous_handler(&[(user, teap_password())], &pki);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.to_string());
        let ((result, _), log) = capture_logs(|| run_teap_as(&handler, &mut peer, "@usg.test"));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        let refused = lines_with(&log, "continue_eap_teap: inner identity refused");
        assert_eq!(refused.len(), 1);
        assert!(refused[0].contains("anonymous_realm_mismatch"));
        assert!(!log.contains(user), "inner identity not logged");
    }

    /// The outer/inner identity rule (behaviour table rows 2, 9–15).
    #[test]
    fn teap_identity_rule_admits_per_outer_identity() {
        let named = teap_identity_rule("alice@x.test", true);
        assert_eq!(named.authorized_identity("alice@x.test"), Ok(None));
        assert_eq!(named.admit("bob@x.test"), Err(INNER_IDENTITY_MISMATCH));
        assert_eq!(named.admit(""), Err(INNER_IDENTITY_MISMATCH));

        let anon = teap_identity_rule("@x.test", true);
        assert_eq!(
            anon.authorized_identity("alice@x.test"),
            Ok(Some("alice@x.test".to_string()))
        );
        // Realm compared ASCII case-insensitively; identity kept as sent.
        assert_eq!(
            anon.authorized_identity("alice@X.TEST"),
            Ok(Some("alice@X.TEST".to_string()))
        );
        assert_eq!(anon.admit("alice@y.test"), Err("anonymous_realm_mismatch"));
        assert_eq!(
            anon.admit("alice@sub.x.test"),
            Err("anonymous_realm_mismatch")
        );
        for invalid in [
            "alice",
            "anonymous@x.test",
            "@x.test",
            "a@b@x.test",
            "",
            "al\nice@x.test",
        ] {
            assert_eq!(anon.admit(invalid), Err(INNER_IDENTITY_INVALID));
        }

        let cases = [
            ("@x.test", false, "anonymous_identity_disabled"),
            ("anonymous@x.test", false, "anonymous_identity_disabled"),
            ("anonymous", true, "anonymous_realm_missing"),
            ("@", true, "anonymous_realm_missing"),
            ("anonymous@", true, "anonymous_realm_missing"),
            ("@x_bad", true, "anonymous_realm_invalid"),
            ("@x", true, "anonymous_realm_invalid"),
        ];
        for (outer, allow, reason) in cases {
            let rule = teap_identity_rule(outer, allow);
            assert_eq!(rule.admit("alice@x.test"), Err(reason));
            assert_eq!(rule.admit(outer), Err(reason));
        }
    }

    /// `configure_from_config` wiring for TEAP: `require_client_cert` follows
    /// the block in use; the anonymous flag comes from `eap.teap_tls` only.
    #[test]
    fn configure_from_config_records_teap_client_cert_and_anonymous() {
        use crate::config::{EapConfig, EapTlsConfig};

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let block = |require: bool, allow: bool| EapTlsConfig {
            cert_path: pki.cert_path.clone(),
            key_path: pki.key_path.clone(),
            ca_path: Some(pki.ca_path.clone()),
            require_client_cert: require,
            revocation: None,
            allow_anonymous_identity: allow,
        };
        for require in [true, false] {
            for allow in [true, false] {
                // teap_tls present: both flags come from it; eap.tls's
                // anonymous option (on) is not inherited.
                let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
                let cfg = EapConfig {
                    server_status: None,
                    enable_tls: false,
                    enable_teap: true,
                    session_idle_timeout_secs: 120,
                    max_sessions: 4096,
                    tls_session_resumption: true,
                    tls: block(true, true),
                    teap_tls: Some(block(require, allow)),
                };
                handler.configure_from_config(&cfg).unwrap();
                let configs = handler.tls_configs.read().unwrap();
                assert_eq!(configs["teap_"].client_cert_required, require);
                assert_eq!(configs["teap_"].allow_anonymous_identity, allow);
            }
        }
        // teap_tls absent: eap.tls.allow_anonymous_identity never sets it.
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        let cfg = EapConfig {
            server_status: None,
            enable_tls: false,
            enable_teap: true,
            session_idle_timeout_secs: 120,
            max_sessions: 4096,
            tls_session_resumption: true,
            tls: block(true, true),
            teap_tls: None,
        };
        handler.configure_from_config(&cfg).unwrap();
        let configs = handler.tls_configs.read().unwrap();
        assert!(configs["teap_"].client_cert_required);
        assert!(!configs["teap_"].allow_anonymous_identity);
    }

    #[test]
    fn set_teap_allow_anonymous_identity_requires_registration() {
        let pki = gen_pki();
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        assert!(handler.set_teap_allow_anonymous_identity("", true).is_err());
        // An EAP-TLS registration is not a TEAP one.
        let mut handler_tls = eap_handler(&pki);
        assert!(
            handler_tls
                .set_teap_allow_anonymous_identity("", true)
                .is_err()
        );
        handler = teap_handler(&pki);
        handler.set_teap_allow_anonymous_identity("", true).unwrap();
        assert!(handler.tls_configs.read().unwrap()["teap_"].allow_anonymous_identity);
    }

    /// SEC-001 / RFC-002: the config a new conversation uses is the default
    /// entry, else the sole entry of the method's kind; never one of the
    /// other kind, and never an arbitrary pick among several.
    #[test]
    fn select_realm_config_is_deterministic_and_kind_scoped() {
        let is_teap = |k: &str| k.starts_with(TEAP_KEY_PREFIX);
        let is_tls = |k: &str| !k.starts_with(TEAP_KEY_PREFIX);
        let map = |entries: &[(&str, u8)]| -> HashMap<String, u8> {
            entries.iter().map(|(k, v)| (k.to_string(), *v)).collect()
        };

        // The default wins over any other entry.
        let configs = map(&[("teap_", 1), ("teap_a.test", 2), ("", 3), ("b.test", 4)]);
        assert_eq!(select_realm_config(&configs, "teap_", is_teap), Ok(&1));
        assert_eq!(select_realm_config(&configs, "", is_tls), Ok(&3));

        // No default: a sole entry of the kind is used.
        let configs = map(&[("teap_a.test", 2), ("b.test", 4)]);
        assert_eq!(select_realm_config(&configs, "teap_", is_teap), Ok(&2));
        assert_eq!(select_realm_config(&configs, "", is_tls), Ok(&4));

        // EAP-TLS never falls back to a TEAP entry, nor TEAP to an EAP-TLS one.
        let configs = map(&[("teap_", 1), ("teap_a.test", 2)]);
        assert_eq!(
            select_realm_config(&configs, "", is_tls),
            Err("not_registered")
        );
        let configs = map(&[("a.test", 2)]);
        assert_eq!(
            select_realm_config(&configs, "teap_", is_teap),
            Err("not_registered")
        );

        // No default and several candidates: fail closed, whatever the order.
        let configs = map(&[("teap_a.test", 2), ("teap_b.test", 5), ("", 3)]);
        assert_eq!(
            select_realm_config(&configs, "teap_", is_teap),
            Err("ambiguous_without_default")
        );
        let configs = map(&[("a.test", 2), ("b.test", 5), ("teap_", 1)]);
        assert_eq!(
            select_realm_config(&configs, "", is_tls),
            Err("ambiguous_without_default")
        );
    }

    /// SEC-001: EAP-TLS with only a TEAP registration (anonymous on) is
    /// rejected at Start instead of running under the TEAP config and flag.
    #[test]
    fn start_eap_tls_never_uses_a_teap_config() {
        let pki = gen_pki();
        let mut handler = teap_handler(&pki);
        handler.set_teap_allow_anonymous_identity("", true).unwrap();
        assert!(matches!(
            handler.start_eap_tls("@usg.test", "sec001"),
            AuthResult::Reject
        ));
        assert!(handler.tls_sessions.read().unwrap().is_empty());
    }

    /// RFC-002: two TEAP realms and no default fail closed; one realm and
    /// no default still works.
    #[test]
    fn new_teap_server_without_default_requires_a_sole_registration() {
        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let server_config = Arc::new(
            radius_proto::eap::eap_tls::build_server_config(&TlsCertificateConfig::simple(
                pki.cert_path.clone(),
                pki.key_path.clone(),
            ))
            .unwrap(),
        );
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler.configure_teap_with_client_auth("a.test", Arc::clone(&server_config), false);
        assert!(handler.new_teap_server("@a.test", "rfc002-1").is_some());

        handler.configure_teap_with_client_auth("b.test", Arc::clone(&server_config), true);
        assert!(handler.new_teap_server("@b.test", "rfc002-2").is_none());
        assert!(matches!(
            handler.start_eap_teap("@b.test", "rfc002-3"),
            AuthResult::Reject
        ));

        // A default restores a deterministic choice.
        handler.configure_teap_with_client_auth("", server_config, true);
        let teap = handler.new_teap_server("@b.test", "rfc002-4").unwrap();
        assert!(teap.client_cert_required());
    }

    // ---- EAP-TEAP identity binding: QA additions (plan §8, U6) ----

    /// A TEAP handler whose tunnel uses `verifier` (none: server-only TLS)
    /// and records `required` as `require_client_cert`; the inner handler
    /// knows `users`. Lets a test pair a verifier with a requirement flag
    /// the shipped config never combines (rows 6 and 7).
    fn teap_handler_with_verifier(
        pki: &TestPki,
        users: &[(&str, &str)],
        verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
        required: bool,
    ) -> EapAuthHandler {
        use radius_proto::eap::eap_tls::build_server_config_with_client_verifier;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let server_config = build_server_config_with_client_verifier(
            &TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            verifier,
        )
        .unwrap();
        let mut inner = SimpleAuthHandler::new();
        for (user, password) in users {
            inner.add_user(*user, *password);
        }
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler.configure_teap_with_client_auth("", Arc::new(server_config), required);
        handler
    }

    /// A WebPKI client verifier over the test CA that lets a peer without a
    /// certificate through (a library caller's optional client auth).
    fn optional_client_verifier(
        pki: &TestPki,
    ) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .allow_unauthenticated()
            .build()
            .unwrap()
    }

    /// Run one TEAP conversation as `outer` and return the result with the
    /// captured log.
    fn run_teap_logged(
        handler: &EapAuthHandler,
        peer: &mut TeapPeer,
        outer: &str,
    ) -> (AuthResult, String) {
        let ((result, _), log) = capture_logs(|| run_teap_as(handler, peer, outer));
        (result, log)
    }

    /// `result` is an Accept whose MSK equals the peer's; returns its
    /// authorized identity.
    fn expect_teap_accept(result: AuthResult, peer: &TeapPeer) -> Option<String> {
        match result {
            AuthResult::Accept {
                msk,
                authorized_identity,
                ..
            } => {
                assert!(msk.expect("MSK on Accept") == peer.msk(), "the MSKs differ");
                authorized_identity
            }
            _ => panic!("expected Access-Accept"),
        }
    }

    /// `result` is a Reject after a protected Result=Failure, with all
    /// conversation state released and exactly one `marker` log line that
    /// carries `reason`.
    fn expect_teap_reject(
        handler: &EapAuthHandler,
        result: &AuthResult,
        peer: &TeapPeer,
        log: &str,
        marker: &str,
        reason: &str,
    ) {
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert_eq!(peer.server_result, Some(TeapResult::Failure));
        assert_eq!(handler.active_session_count(), 0, "session released");
        assert!(
            handler.teap_sessions.read().unwrap().is_empty(),
            "TEAP state released"
        );
        let lines = lines_with(log, marker);
        assert_eq!(lines.len(), 1, "one {marker} line");
        assert!(lines[0].contains(reason), "reason code {reason} logged");
    }

    const BINDING_FAILED: &str = "continue_eap_teap: peer identity verification failed";
    const INNER_REFUSED: &str = "continue_eap_teap: inner identity refused";

    /// Known-answer decisions: a Phase 1 certificate that names the inner
    /// identity only by a UPN otherName (CN differs), or only by its CN (no
    /// SAN), is accepted and logged with the matching `matched_by`.
    #[test]
    fn eap_teap_accepts_upn_and_cn_only_certs() {
        let pki = gen_pki();
        let user = user_identity("teapcert");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, false);
        let cases = [
            (
                client_cert(&pki, "usg teap upn device", vec![upn_san(&user)]),
                "\"upn\"",
            ),
            (client_cert(&pki, &user, Vec::new()), "\"subject_cn\""),
        ];
        for ((cert, key), matched_by) in cases {
            let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
            peer.inner_username = Some(user.clone());
            let (result, log) = run_teap_logged(&handler, &mut peer, &user);
            assert!(expect_teap_accept(result, &peer).is_none());
            let verified = lines_with(&log, "continue_eap_teap: peer identity verified");
            assert_eq!(verified.len(), 1);
            assert!(verified[0].contains(matched_by) || verified[0].contains(&matched_by[1..]));
            assert!(verified[0].contains("anonymous=false"));
            assert!(
                !log.contains("usg teap upn device"),
                "CN must not be logged"
            );
        }
    }

    /// Row 17: on the anonymous path a Phase 1 certificate naming another
    /// user is rejected although the inner identity and password are right;
    /// the reject line carries `san_mismatch` and neither the SAN value nor
    /// the inner identity.
    #[test]
    fn eap_teap_anonymous_cert_naming_other_user_rejected() {
        let pki = gen_pki();
        let user = user_identity("sanuser");
        let other = user_identity("certowner");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, true);
        let (cert, key) = client_cert(&pki, "usg teap other device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());

        let (result, log) = run_teap_logged(&handler, &mut peer, "@usg.test");
        expect_teap_reject(
            &handler,
            &result,
            &peer,
            &log,
            BINDING_FAILED,
            "san_mismatch",
        );
        assert!(
            !log.contains(other.as_str()),
            "SAN value must not be logged"
        );
        assert!(!log.contains(user.as_str()), "inner identity not logged");
        assert!(lines_with(&log, "success (MSK emitted)").is_empty());
    }

    /// Gap 1 on the fallback path: with `eap.teap_tls` absent, TEAP uses
    /// `eap.tls` and its `require_client_cert`; the Phase 1 certificate is
    /// bound to the inner identity (mismatch → Reject, match → Accept), and
    /// a peer without a certificate never completes Phase 1.
    #[test]
    fn eap_teap_eap_tls_fallback_binds_phase1_cert() {
        use crate::config::{EapConfig, EapTlsConfig};

        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let user = user_identity("fallback");
        let other = user_identity("certowner");
        let mut inner = SimpleAuthHandler::new();
        inner.add_user(&user, teap_password());
        let mut handler = EapAuthHandler::new(Arc::new(inner));
        handler
            .configure_from_config(&EapConfig {
                server_status: None,
                enable_tls: true,
                enable_teap: true,
                session_idle_timeout_secs: 120,
                max_sessions: 4096,
                tls_session_resumption: true,
                tls: EapTlsConfig {
                    cert_path: pki.cert_path.clone(),
                    key_path: pki.key_path.clone(),
                    ca_path: Some(pki.ca_path.clone()),
                    require_client_cert: true,
                    revocation: None,
                    allow_anonymous_identity: false,
                },
                teap_tls: None,
            })
            .unwrap();

        let (cert, key) = client_cert(&pki, "usg fallback device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &user);
        expect_teap_reject(
            &handler,
            &result,
            &peer,
            &log,
            BINDING_FAILED,
            "san_mismatch",
        );

        let (cert, key) = client_cert(&pki, "usg fallback device", vec![email_san(&user)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        let (result, _) = run_teap_logged(&handler, &mut peer, &user);
        assert!(expect_teap_accept(result, &peer).is_none());
    }

    /// Row 6: `require_client_cert` recorded but the tunnel completed without
    /// a client certificate (here: a server config without a verifier,
    /// standing in for a verifier or resumption regression). The binding
    /// fails closed with `no_peer_certificate`; no server-only fallback.
    #[test]
    fn eap_teap_required_cert_missing_rejected() {
        let pki = gen_pki();
        let user = user_identity("nocert");
        let handler = teap_handler_with_verifier(&pki, &[(&user, teap_password())], None, true);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &user);
        expect_teap_reject(
            &handler,
            &result,
            &peer,
            &log,
            BINDING_FAILED,
            "no_peer_certificate",
        );
    }

    /// Row 7: a library caller's optional verifier. A presented certificate
    /// is bound even though none is required (naming another user →
    /// Reject); a peer that presents none authenticates by password alone
    /// and no binding runs.
    #[test]
    fn eap_teap_optional_cert_bound_when_presented() {
        let pki = gen_pki();
        let user = user_identity("optional");
        let other = user_identity("certowner");
        let handler = teap_handler_with_verifier(
            &pki,
            &[(&user, teap_password())],
            Some(optional_client_verifier(&pki)),
            false,
        );

        let (cert, key) = client_cert(&pki, "usg optional device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &user);
        expect_teap_reject(
            &handler,
            &result,
            &peer,
            &log,
            BINDING_FAILED,
            "san_mismatch",
        );

        let (cert, key) = client_cert(&pki, "usg optional device", vec![email_san(&user)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &user);
        assert!(expect_teap_accept(result, &peer).is_none());
        assert_eq!(
            lines_with(&log, "continue_eap_teap: peer identity verified").len(),
            1
        );

        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &user);
        assert!(expect_teap_accept(result, &peer).is_none());
        assert!(lines_with(&log, "continue_eap_teap: peer identity").is_empty());
    }

    /// Row 8: a CA-signed certificate with a malformed UPN otherName passes
    /// the handshake but fails the binding with `upn_malformed` (the
    /// `PeerIdentityError` branch), although its CN equals the identity.
    #[test]
    fn eap_teap_rejects_malformed_phase1_cert() {
        let pki = gen_pki();
        let user = user_identity("upnbad");
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, true);
        for outer in [user.as_str(), "@usg.test"] {
            let (cert, key) = malformed_upn_cert(&pki, &user);
            let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
            peer.inner_username = Some(user.clone());
            let (result, log) = run_teap_logged(&handler, &mut peer, outer);
            expect_teap_reject(
                &handler,
                &result,
                &peer,
                &log,
                BINDING_FAILED,
                "upn_malformed",
            );
        }
    }

    /// Row 15 through the handler: on the anonymous path an inner identity
    /// without a realm, or a second anonymous NAI, is refused with
    /// `inner_identity_invalid` although its password is right.
    #[test]
    fn eap_teap_anonymous_inner_without_realm_rejected() {
        let pki = gen_pki();
        let realmless = "teapuser";
        let anon_inner = "anonymous@usg.test";
        let handler = teap_anonymous_handler(
            &[(realmless, teap_password()), (anon_inner, teap_password())],
            &pki,
        );
        for inner in [realmless, anon_inner] {
            let mut peer = TeapPeer::new(&pki, 4096);
            peer.inner_username = Some(inner.to_string());
            let (result, log) = run_teap_logged(&handler, &mut peer, "@usg.test");
            expect_teap_reject(
                &handler,
                &result,
                &peer,
                &log,
                INNER_REFUSED,
                "inner_identity_invalid",
            );
        }
    }

    /// Row 10 through the handler: anonymous outer forms without a realm
    /// are refused (`anonymous_realm_missing`) with the option on; the inner
    /// identity never authenticates, though it exists with this password.
    #[test]
    fn eap_teap_anonymous_realmless_outer_rejected() {
        let pki = gen_pki();
        let user = user_identity("teapuser");
        let handler = teap_anonymous_handler(&[(&user, teap_password())], &pki);
        for outer in ["anonymous", "@", "anonymous@"] {
            let mut peer = TeapPeer::new(&pki, 4096);
            peer.inner_username = Some(user.clone());
            let (result, log) = run_teap_logged(&handler, &mut peer, outer);
            expect_teap_reject(
                &handler,
                &result,
                &peer,
                &log,
                INNER_REFUSED,
                "anonymous_realm_missing",
            );
        }
    }

    /// Row 11 through the handler: an anonymous outer identity whose realm
    /// is not a valid NAI realm is refused (`anonymous_realm_invalid`),
    /// whatever the inner identity.
    #[test]
    fn eap_teap_anonymous_invalid_realm_rejected() {
        let pki = gen_pki();
        let inner = "teapuser@x_bad";
        let handler = teap_anonymous_handler(&[(inner, teap_password())], &pki);
        for outer in ["@x_bad", "@x"] {
            let mut peer = TeapPeer::new(&pki, 4096);
            peer.inner_username = Some(inner.to_string());
            let (result, log) = run_teap_logged(&handler, &mut peer, outer);
            expect_teap_reject(
                &handler,
                &result,
                &peer,
                &log,
                INNER_REFUSED,
                "anonymous_realm_invalid",
            );
        }
    }

    /// Row 13 through the handler: the realm comparison is ASCII
    /// case-insensitive and the authorized identity is the inner one as
    /// sent (the exact key the user store matched).
    #[test]
    fn eap_teap_anonymous_realm_case_insensitive() {
        let pki = gen_pki();
        let user = format!("{}@{}", "teapuser", "USG.Test");
        let handler = teap_anonymous_handler(&[(&user, teap_password())], &pki);
        for outer in ["@usg.test", "anonymous@USG.TEST"] {
            let mut peer = TeapPeer::new(&pki, 4096);
            peer.inner_username = Some(user.clone());
            let (result, _) = run_teap_logged(&handler, &mut peer, outer);
            assert_eq!(
                expect_teap_accept(result, &peer).as_deref(),
                Some(user.as_str())
            );
        }
    }

    /// A User-Name with an embedded line break cannot forge a log line from
    /// the TEAP refusal or binding-failure warn lines: both are written
    /// with the User-Name escaped.
    #[test]
    fn eap_teap_identity_reject_log_escapes_username() {
        let pki = gen_pki();
        let user = user_identity("teapuser");
        let other = user_identity("certowner");
        let forged = format!("{user}\nFORGED line");

        // Named outer identity with a line break: inner identity mismatch.
        let handler = teap_handler_with_users(&pki, &[(&user, teap_password())]);
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &forged);
        expect_teap_reject(
            &handler,
            &result,
            &peer,
            &log,
            INNER_REFUSED,
            "inner_identity_mismatch",
        );
        assert!(lines_with(&log, INNER_REFUSED)[0].contains(QUOTED_FORGED_LINE));

        // Binding failure line for the same outer identity.
        let handler = teap_client_auth_handler(&pki, &[(&user, teap_password())], true, false);
        let (cert, key) = client_cert(&pki, "usg teap other device", vec![email_san(&other)]);
        let mut peer = TeapPeer::with_client_cert(&pki, cert, key);
        peer.inner_username = Some(user.clone());
        let (result, log) = run_teap_logged(&handler, &mut peer, &forged);
        expect_teap_reject(
            &handler,
            &result,
            &peer,
            &log,
            BINDING_FAILED,
            "san_mismatch",
        );
        assert!(lines_with(&log, BINDING_FAILED)[0].contains(QUOTED_FORGED_LINE));
    }

    /// Drive a whole TEAP conversation with outer User-Name `outer` through
    /// `RadiusServer::process_request` (policy, audit, reply building), with
    /// `policy` installed and an audit log. Returns the final reply, the
    /// Access-Request it answers and the audit records.
    async fn teap_through_server(
        handler: EapAuthHandler,
        peer: &mut TeapPeer,
        outer: &str,
        policy: crate::policy::PolicyConfig,
    ) -> (Packet, Packet, Vec<serde_json::Value>) {
        let audit = tempfile::NamedTempFile::new().unwrap();
        let audit_path = audit.path().to_str().unwrap().to_string();
        let config = Config {
            strict_rfc_compliance: false,
            audit_log_path: Some(audit_path.clone()),
            ..Config::default()
        };
        let cfg = Arc::new(
            ServerConfig::from_config(config, Arc::new(handler))
                .unwrap()
                .with_policy(Arc::new(std::sync::RwLock::new(policy))),
        );
        let nas_ip = "10.0.0.1:1812".parse().unwrap();
        let mut request = access_request_from_nas(
            1,
            &EapPacket::identity_response(1, outer),
            None,
            outer,
            "test-nas",
            None,
        );
        let reply = loop {
            assert!(
                request.identifier < 64,
                "EAP-TEAP conversation did not converge"
            );
            let bytes = RadiusServer::process_request(
                &request.encode().unwrap(),
                nas_ip,
                secret(),
                PortRole::Auth,
                &cfg,
            )
            .await
            .unwrap()
            .expect("Access-Request warrants a reply");
            let reply = Packet::decode(&bytes).unwrap();
            if reply.code != Code::AccessChallenge {
                break reply;
            }
            // No Challenge may carry key material.
            assert!(
                reply
                    .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY)
                    .is_empty()
            );
            let state = reply
                .find_attribute(AttributeType::State as u8)
                .expect("Access-Challenge must carry State")
                .value
                .clone();
            let eap_request = eap_from_radius_packet(&reply).unwrap().unwrap();
            let eap_response = peer.respond(&eap_request);
            request = access_request_from_nas(
                reply.identifier.wrapping_add(1),
                &eap_response,
                Some(&state),
                outer,
                "test-nas",
                None,
            );
        };
        let records = std::fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (reply, request, records)
    }

    fn reply_user_names(reply: &Packet) -> Vec<String> {
        reply
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::UserName as u8)
            .map(|a| String::from_utf8(a.value.clone()).unwrap())
            .collect()
    }

    fn audit_usernames(records: &[serde_json::Value], event: &str) -> Vec<String> {
        records
            .iter()
            .filter(|r| r["event_type"] == event)
            .map(|r| r["username"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// End to end through `ServerConfig` (anonymous outer `@usg.test`, no
    /// client certificate): the policy engine, attribute lookup, audit and
    /// the Access-Accept User-Name use the authenticated inner identity. A
    /// `User-Name == "@usg.test"` reject rule does not fire; a rule on the
    /// inner identity does (accept: its reply attribute; reject: Access-Reject
    /// without keys, audited under the inner identity).
    #[tokio::test]
    async fn eap_teap_anonymous_policy_keys_on_inner_identity() {
        use crate::policy::{Effect, user_name_equals_policy};

        const OUTER: &str = "@usg.test";
        let pki = gen_pki();
        let user = user_identity("teapuser");
        let handler = || teap_anonymous_handler(&[(&user, teap_password())], &pki);

        // Reject rule on the outer anonymous NAI: does not fire.
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.clone());
        let (accept, request, records) = teap_through_server(
            handler(),
            &mut peer,
            OUTER,
            user_name_equals_policy(OUTER, Effect::Reject),
        )
        .await;
        assert_eq!(accept.code, Code::AccessAccept);
        assert!(accept.find_attribute(AttributeType::Class as u8).is_none());
        // RFC 2865 §5.1: exactly one User-Name, the inner identity.
        assert_eq!(reply_user_names(&accept), vec![user.clone()]);
        assert!(verify_response_authenticator(
            &accept,
            &request.authenticator,
            secret()
        ));
        let keys = MppeKeys::from_packet(&accept, secret(), &request.authenticator)
            .unwrap()
            .expect("Access-Accept must carry MS-MPPE keys");
        let msk = peer.msk();
        assert!(keys.recv_key[..] == msk[..32], "Recv-Key = MSK[0..32]");
        assert!(keys.send_key[..] == msk[32..64], "Send-Key = MSK[32..64]");
        assert_eq!(
            audit_usernames(&records, "auth_success"),
            vec![user.clone()]
        );
        assert!(
            audit_usernames(&records, "auth_attempt")
                .iter()
                .all(|u| u == OUTER)
        );

        // Accept rule on the inner identity: fires.
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.clone());
        let (accept, _, _) = teap_through_server(
            handler(),
            &mut peer,
            OUTER,
            user_name_equals_policy(&user, Effect::Accept),
        )
        .await;
        assert_eq!(accept.code, Code::AccessAccept);
        let class = accept
            .find_attribute(AttributeType::Class as u8)
            .expect("policy reply attribute");
        assert_eq!(class.value, b"policy-matched");

        // Reject rule on the inner identity: fires, no keys, no inner
        // identity on the wire, audited under the inner identity.
        let mut peer = TeapPeer::new(&pki, 4096);
        peer.inner_username = Some(user.clone());
        let (reject, _, records) = teap_through_server(
            handler(),
            &mut peer,
            OUTER,
            user_name_equals_policy(&user, Effect::Reject),
        )
        .await;
        assert_eq!(reject.code, Code::AccessReject);
        assert!(reply_user_names(&reject).is_empty());
        assert!(
            reject
                .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY)
                .is_empty()
        );
        assert!(
            reject
                .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_SEND_KEY)
                .is_empty()
        );
        assert_eq!(audit_usernames(&records, "auth_failure"), vec![user]);
    }

    // ---- CWE-117: the request User-Name on the EAP dispatch paths ----

    use crate::log_escape::test_support::{assert_field_escaped_on, forged_value};

    const TEST_NAS: &str = "test-nas";
    const USERNAME_FIELD: &str = "username";

    fn forged_user() -> String {
        forged_value("alice")
    }

    fn forged_request(identifier: u8, eap: &EapPacket, state: Option<&[u8]>) -> Packet {
        access_request_from_nas(identifier, eap, state, &forged_user(), TEST_NAS, None)
    }

    /// The State of an Access-Challenge result.
    fn challenge_state(result: AuthResult) -> Option<Vec<u8>> {
        match result {
            AuthResult::Challenge { state, .. } => Some(state),
            _ => None,
        }
    }

    /// `handle_identity dispatch` (both builds).
    #[test]
    fn eap_identity_dispatch_log_escapes_username() {
        let handler = eap_handler(&gen_pki());
        let request = forged_request(1, &EapPacket::identity_response(1, "alice"), None);
        let (result, log) = capture_logs(|| handler.authenticate_request(&request, secret()));
        assert!(
            matches!(result, AuthResult::Challenge { .. }),
            "EAP-TLS Start"
        );
        assert_field_escaped_on(&log, "handle_identity dispatch", USERNAME_FIELD);
    }

    /// `... EAP packet that is not a Response` (both builds).
    #[test]
    fn eap_request_code_log_escapes_username() {
        let handler = eap_handler(&gen_pki());
        let eap = EapPacket::new(EapCode::Request, 1, Some(EapType::Identity), Vec::new());
        let request = forged_request(1, &eap, None);
        let (result, log) = capture_logs(|| handler.authenticate_request(&request, secret()));
        assert_eq!(result, AuthResult::Reject);
        assert_field_escaped_on(&log, "not a Response", USERNAME_FIELD);
    }

    /// `EAP-Response for no live session` (both builds).
    #[test]
    fn eap_response_without_state_log_escapes_username() {
        let handler = eap_handler(&gen_pki());
        let eap = Supplicant::tls_response(2, vec![0x16, 0x03, 0x03]);
        let request = forged_request(2, &eap, None);
        let (result, log) = capture_logs(|| handler.authenticate_request(&request, secret()));
        assert_eq!(result, AuthResult::Reject);
        assert_field_escaped_on(&log, "EAP-Response for no live session", USERNAME_FIELD);
    }

    /// `EAP State presented by a different NAS or for a different User-Name`
    /// (both builds): a State started for `alice`, replayed for the forged name.
    #[test]
    fn eap_state_binding_mismatch_log_escapes_username() {
        let handler = eap_handler(&gen_pki());
        let state = challenge_state(handler.authenticate_request(&identity_request(), secret()))
            .expect("EAP-TLS Start");
        let eap = Supplicant::tls_response(2, vec![0x16, 0x03, 0x03]);
        let request = forged_request(2, &eap, Some(&state));
        let (result, log) = capture_logs(|| handler.authenticate_request(&request, secret()));
        assert_eq!(result, AuthResult::Reject);
        assert_field_escaped_on(
            &log,
            "EAP State presented by a different NAS",
            USERNAME_FIELD,
        );
    }

    /// SEC-001: a User-Name carrying a space and `=` (here, a forged `client`
    /// field on the line that also logs the real NAS address) stays inside
    /// one quoted `username` value.
    #[test]
    fn eap_username_with_field_syntax_stays_one_quoted_value() {
        const FORGED_FIELD: &str = "client=forged";
        const MISMATCH: &str = "EAP State presented by a different NAS";
        let handler = eap_handler(&gen_pki());
        let state = challenge_state(handler.authenticate_request(&identity_request(), secret()))
            .expect("EAP-TLS Start");
        let user = format!("alice {FORGED_FIELD}");
        let eap = Supplicant::tls_response(2, vec![0x16, 0x03, 0x03]);
        let request = access_request_from_nas(2, &eap, Some(&state), &user, TEST_NAS, None);
        let (result, log) = capture_logs(|| handler.authenticate_request(&request, secret()));
        assert_eq!(result, AuthResult::Reject);
        let lines = lines_with(&log, MISMATCH);
        assert_eq!(lines.len(), 1);
        let quoted = format!("username=\"alice {FORGED_FIELD}\"");
        assert!(lines[0].contains(&quoted), "one quoted username value");
        assert!(
            !lines[0].contains(&format!(" {FORGED_FIELD} ")),
            "no bare forged field"
        );
    }

    /// `EAP-Response of a Type the outstanding Request does not allow`.
    #[test]
    fn eap_nak_after_start_log_escapes_username() {
        let pki = gen_pki();
        let handler = eap_handler(&pki);
        let mut peer = Supplicant::alice(&pki);
        let (result, log) = capture_logs(|| {
            let start = forged_request(1, &EapPacket::identity_response(1, "alice"), None);
            let state = challenge_state(handler.authenticate_request(&start, secret()))
                .expect("EAP-TLS Start");
            let hello = forged_request(
                2,
                &Supplicant::tls_response(2, peer.pending_tls()),
                Some(&state),
            );
            let AuthResult::Challenge { attributes, .. } =
                handler.authenticate_request(&hello, secret())
            else {
                panic!("expected the server flight");
            };
            let flight = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 2, attributes))
                .unwrap()
                .unwrap();
            let nak = EapPacket::new(
                EapCode::Response,
                flight.identifier,
                Some(EapType::Nak),
                vec![EapType::Teap.as_u8()],
            );
            handler.authenticate_request(&forged_request(3, &nak, Some(&state)), secret())
        });
        assert!(challenge_state(result).is_some(), "the login goes on");
        assert_field_escaped_on(&log, "of a Type the outstanding Request", USERNAME_FIELD);
    }

    /// An EAP-TEAP + EAP-TLS handler: it proposes TEAP and can fall back.
    fn teap_and_tls_handler() -> EapAuthHandler {
        let pki = gen_pki();
        let mut handler = eap_handler(&pki);
        handler
            .configure_teap(
                "",
                TlsCertificateConfig::simple(pki.cert_path.clone(), pki.key_path.clone()),
            )
            .unwrap();
        handler
    }

    /// The State and the EAP Identifier of an Access-Challenge result.
    fn open_challenge(result: AuthResult) -> (Vec<u8>, u8) {
        let AuthResult::Challenge {
            state, attributes, ..
        } = result
        else {
            panic!("expected an Access-Challenge");
        };
        let eap = eap_from_radius_packet(&packet_with(Code::AccessChallenge, 1, attributes))
            .unwrap()
            .unwrap();
        (state, eap.identifier)
    }

    /// Start a conversation under the forged User-Name on a TEAP + TLS
    /// handler, answer each Request with the next `(type, data)`, and return
    /// the last result with the log.
    fn forged_conversation(answers: &[(EapType, u8)]) -> (AuthResult, String) {
        let handler = teap_and_tls_handler();
        capture_logs(|| {
            let start = forged_request(1, &EapPacket::identity_response(1, "alice"), None);
            let first = handler.authenticate_request(&start, secret());
            answers.iter().fold(first, |last, (eap_type, data)| {
                let (state, id) = open_challenge(last);
                let eap = EapPacket::new(EapCode::Response, id, Some(*eap_type), vec![*data]);
                handler.authenticate_request(&forged_request(2, &eap, Some(&state)), secret())
            })
        })
    }

    /// `EAP-Nak: switching method`.
    #[test]
    fn eap_nak_switch_log_escapes_username() {
        let (result, log) = forged_conversation(&[(EapType::Nak, EapType::Tls.as_u8())]);
        assert!(
            matches!(result, AuthResult::Challenge { .. }),
            "EAP-TLS Start"
        );
        assert_field_escaped_on(&log, "EAP-Nak: switching method", USERNAME_FIELD);
    }

    /// `EAP-Nak after a method was already renegotiated`.
    #[test]
    fn eap_second_nak_log_escapes_username() {
        let (result, log) = forged_conversation(&[
            (EapType::Nak, EapType::Tls.as_u8()),
            (EapType::Nak, EapType::Teap.as_u8()),
        ]);
        assert_eq!(result, AuthResult::Reject);
        assert_field_escaped_on(
            &log,
            "EAP-Nak after a method was already renegotiated",
            USERNAME_FIELD,
        );
    }

    /// `EAP-Nak: peer accepts no method configured here`.
    #[test]
    fn eap_nak_without_common_method_log_escapes_username() {
        let (result, log) = forged_conversation(&[(EapType::Nak, 0)]);
        assert_eq!(result, AuthResult::Reject);
        assert_field_escaped_on(
            &log,
            "EAP-Nak: peer accepts no method configured here",
            USERNAME_FIELD,
        );
    }

    /// The log line of an EAP-Nak lists at most [`NAK_TYPES_LOGGED`] of the
    /// desired types, with their number.
    #[test]
    fn eap_nak_log_is_bounded() {
        let handler = teap_and_tls_handler();
        let (result, log) = capture_logs(|| {
            let start = forged_request(1, &EapPacket::identity_response(1, "alice"), None);
            let (state, id) = open_challenge(handler.authenticate_request(&start, secret()));
            let nak = EapPacket::new(EapCode::Response, id, Some(EapType::Nak), vec![0; 1_000]);
            handler.authenticate_request(&forged_request(2, &nak, Some(&state)), secret())
        });
        assert_eq!(result, AuthResult::Reject);
        let lines = lines_with(&log, "EAP-Nak: peer accepts no method configured here");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("desired_len=1000"));
        assert_eq!(lines[0].matches("0, ").count(), NAK_TYPES_LOGGED - 1);
    }

    /// `continue_eap_tls: TLS processing error`: the error embeds the CRL
    /// Distribution Point URI of the client certificate when it cannot be
    /// used. It stays inside one quoted field and is cut at the bound. The
    /// URI does not parse, so nothing is fetched.
    #[cfg(feature = "revocation")]
    #[test]
    fn eap_tls_error_log_is_quoted_and_bounded() {
        use crate::config::{CrlSettings, EapConfig, EapTlsConfig, RevocationConfig};
        use crate::log_escape::test_support::{assert_hostile_field_contained, hostile_value};
        use crate::log_escape::{LOG_FIELD_MAX_BYTES, TRUNCATION_MARKER};
        use rcgen::{CertificateParams, CrlDistributionPoint, DnType, KeyPair};

        const FAILED: &str = "continue_eap_tls: TLS processing error";
        let pki = gen_pki();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut handler = EapAuthHandler::new(Arc::new(SimpleAuthHandler::new()));
        handler
            .configure_from_config(&EapConfig {
                server_status: None,
                enable_tls: true,
                enable_teap: false,
                session_idle_timeout_secs: 120,
                max_sessions: 4096,
                tls_session_resumption: true,
                tls: EapTlsConfig {
                    cert_path: pki.cert_path.clone(),
                    key_path: pki.key_path.clone(),
                    ca_path: Some(pki.ca_path.clone()),
                    require_client_cert: true,
                    revocation: Some(RevocationConfig {
                        crl: CrlSettings {
                            fetch: true,
                            ..CrlSettings::default()
                        },
                        ..RevocationConfig::default()
                    }),
                    allow_anonymous_identity: false,
                },
                teap_tls: None,
            })
            .unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "usg long uri device");
        params.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![hostile_value("crl") + &"u".repeat(2_000)],
        }];
        let cert = params.signed_by(&key, &pki.ca_issuer).unwrap();
        let mut peer = Supplicant::with_client_cert(
            &pki,
            cert.der().clone(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        );

        let user = user_identity("longuri");
        let (result, log) = capture_logs(|| run_eap_tls_as(&handler, &mut peer, &user));
        assert!(matches!(result, AuthResult::Reject), "expected Reject");
        assert_hostile_field_contained(&log, FAILED, "error");
        let lines = lines_with(&log, FAILED);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ends_with(TRUNCATION_MARKER), "cut at the bound");
        assert!(lines[0].len() < 2 * LOG_FIELD_MAX_BYTES);
    }
}
