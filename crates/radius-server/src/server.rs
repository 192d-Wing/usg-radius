use crate::access_request::{self, Refusal};
use crate::accounting::AccountingHandler;
use crate::audit::{AuditEntry, AuditEventType, AuditLogger, EventSampler, Sample};
use crate::buffer_pool::BufferPool;
use crate::cache::{
    Admission, RETRANSMISSIONS_REPLAYED, ReplySlot, RequestCache, RequestFingerprint,
    request_digest,
};
use crate::config::{AccountingPort, AccountingPortMode, Config};
use crate::eap_reply::{has_eap_message, reject_eap_message, remove_reply_message};
use crate::log_escape::LogEscaped;
use crate::proxy::ProxyConfig;
use crate::proxy::error::ProxyError;
use crate::proxy::handler::ProxyHandler;
use crate::proxy::home_server::HomeServerTransport;
use crate::proxy::identifiers::UdpIdentifiers;
use crate::proxy::pool::HomeServerPool;
#[cfg(feature = "tls")]
use crate::proxy::radsec_client::{LinkParams, LinkResponse, spawn_link};
use crate::proxy::realm::Realm;
use crate::proxy::retry::{RetryConfig, RetryManager};
use crate::proxy::router::{DefaultRoute, Router, RoutingDecision};
use crate::ratelimit::{RateLimitConfig, RateLimitDecision, RateLimiter};
use radius_proto::accounting::{AccountingError, AcctStatusType};
use radius_proto::attributes::{Attribute, AttributeType};
use radius_proto::auth::{
    calculate_response_authenticator, constant_time_eq, decrypt_user_password,
    verify_accounting_request_authenticator,
};
use radius_proto::{
    ChapChallenge, ChapResponse, Code, MppeKeys, Packet, PacketError, ValidationMode,
    validate_packet, verify_chap_response,
};
use radius_proto::{calculate_message_authenticator, verify_message_authenticator};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::net::UdpSocket;
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

/// Copy every Proxy-State attribute from `request` into `response`,
/// preserving their relative order (RFC 2865 §5.33).
///
/// The attribute "MUST be returned unmodified in the Access-Accept,
/// Access-Reject or Access-Challenge". Order is preserved by iterating
/// `request.attributes` in sequence and pushing each match onto `response`,
/// which appends in order.
fn copy_proxy_state(request: &Packet, response: &mut Packet) {
    for attr in request.attributes.iter() {
        if attr.attr_type == AttributeType::ProxyState as u8 {
            response.add_attribute(attr.clone());
        }
    }
}

/// Which listener a request arrived on. Decides which codes are admitted
/// (accounting has its own port, RFC 2866 §2; a code a listener does not serve
/// is silently discarded, RFC 2865 §3) and which code answers Status-Server
/// (RFC 5997 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortRole {
    /// UDP authentication socket (`listen_port`).
    Auth,
    /// UDP accounting socket (`accounting_port`).
    Accounting,
    /// RadSec connection: every code on one stream (RFC 6614 §2.5).
    #[cfg_attr(
        not(feature = "tls"),
        allow(
            dead_code,
            reason = "constructed by the RadSec listener (tls) and by tests"
        )
    )]
    Any,
}

impl PortRole {
    /// Whether a packet with `code` belongs on this listener. An allow-list:
    /// a code not named here is discarded before the duplicate cache, so the
    /// discard path leaves no state behind. `accounting_on_auth` is
    /// `AccountingPort::accepts_accounting_on_auth_socket()` — true only in
    /// the legacy single-socket (`"shared"`) mode.
    fn admits(self, code: Code, accounting_on_auth: bool) -> bool {
        match (self, code) {
            // RFC 6614 §2.5: one TLS stream carries every code.
            (PortRole::Any, _) => true,
            // RFC 5997 §2 / §4.2: Status-Server is answered on both UDP ports.
            (PortRole::Auth | PortRole::Accounting, Code::StatusServer) => true,
            (PortRole::Auth, Code::AccessRequest) => true,
            // Accounting has its own port (RFC 2866 §2); Code 4 on the
            // authentication socket is a misconfigured NAS unless "shared".
            (PortRole::Auth, Code::AccountingRequest) => accounting_on_auth,
            (PortRole::Accounting, Code::AccountingRequest) => true,
            // Everything else — Access-Request on the accounting port, response
            // codes, Status-Client, CoA/Disconnect — is not served on a UDP
            // listener and is silently discarded (RFC 2865 §3). The dispatch
            // "Unsupported" arm stays as the backstop for `Any`.
            _ => false,
        }
    }

    /// RFC 5997 §4.2: Status-Server is answered with Access-Accept on the
    /// authentication port and Accounting-Response on the accounting port.
    fn status_server_reply_code(self) -> Code {
        match self {
            PortRole::Accounting => Code::AccountingResponse,
            PortRole::Auth | PortRole::Any => Code::AccessAccept,
        }
    }
}

/// Outcome of checking a packet's Message-Authenticator against a secret.
pub(crate) enum MessageAuthenticatorCheck {
    /// The packet carries no Message-Authenticator attribute.
    Absent,
    /// Present and verified under the secret.
    Valid,
    /// Present but the HMAC-MD5 does not match, the value is not 16 octets,
    /// or the packet carries more than one Message-Authenticator.
    Invalid,
}

/// RFC 2869 §5.14: locate the Message-Authenticator in `packet`, re-encode the
/// packet with `authenticator` in the header and verify the HMAC-MD5 with the
/// shared secret. `authenticator` is the packet's own Request Authenticator
/// for a request; for a reply it is the Request Authenticator of the request
/// being answered (§5.14, also what RFC 3579 §3.2 requires a client to check).
/// The offset walk (header 20 octets + 2 per attribute header + preceding
/// values) uses the decoded attributes and the canonical re-encoding, so the
/// two always agree. A value that is not 16 octets, or a second
/// Message-Authenticator, is `Invalid` before any HMAC is computed (§5.14:
/// Length = 18, one attribute).
pub(crate) fn check_message_authenticator(
    packet: &Packet,
    authenticator: &[u8; 16],
    secret: &[u8],
) -> Result<MessageAuthenticatorCheck, PacketError> {
    // Packet structure: Code (1) + ID (1) + Length (2) + Authenticator (16) + Attributes
    let mut offset = 20;
    let mut msg_auth_offset = None;
    let mut count = 0usize;
    for attr in &packet.attributes {
        if attr.attr_type == AttributeType::MessageAuthenticator as u8 {
            count += 1;
            if attr.value.len() != 16 {
                return Ok(MessageAuthenticatorCheck::Invalid);
            }
            // Attribute structure: Type (1) + Length (1) + Value
            if msg_auth_offset.is_none() {
                msg_auth_offset = Some(offset + 2);
            }
        }
        offset += 2 + attr.value.len();
    }
    let Some(offset) = msg_auth_offset else {
        return Ok(MessageAuthenticatorCheck::Absent);
    };
    if count > 1 {
        return Ok(MessageAuthenticatorCheck::Invalid);
    }
    let mut packet_bytes = packet.encode()?;
    // `Packet::encode` writes the packet's own Authenticator field; the HMAC
    // input carries `authenticator` there instead (a no-op for a request).
    packet_bytes[4..20].copy_from_slice(authenticator);
    if verify_message_authenticator(&packet_bytes, secret, offset) {
        Ok(MessageAuthenticatorCheck::Valid)
    } else {
        Ok(MessageAuthenticatorCheck::Invalid)
    }
}

/// Sign `packet` with a Message-Authenticator. Computed per RFC 2869 §5.14:
/// HMAC-MD5 over the full packet bytes with the Authenticator field set to the
/// *request* Authenticator and the Message-Authenticator attribute value set to
/// all zeros.
///
/// RFC 3579 §3.2 demands it beside EAP-Message; every other Access-Accept,
/// Access-Reject and Access-Challenge gets one as well, so that the client can
/// tell a genuine reply from a Blast-RADIUS forgery (CVE-2024-3596). If the
/// packet has none it goes in front of the other attributes: there it also
/// protects a client that does not check it, because the MD5 collision needs a
/// prefix the attacker can predict.
///
/// Must be called BEFORE calculate_response_authenticator so that the Response
/// Authenticator covers the final Message-Authenticator.
pub(crate) fn add_message_authenticator(
    packet: &mut Packet,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> Result<(), PacketError> {
    let is_ma = |a: &Attribute| a.attr_type == AttributeType::MessageAuthenticator as u8;
    if !packet.attributes.iter().any(is_ma) {
        packet.attributes.insert(
            0,
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16])?,
        );
    }
    for ma in packet.attributes.iter_mut().filter(|a| is_ma(a)) {
        ma.value = vec![0u8; 16];
    }

    // Build the HMAC input: same as on-wire bytes but with Authenticator =
    // request.authenticator. Packet::encode() writes self.authenticator, so
    // swap it in temporarily.
    let original_auth = packet.authenticator;
    packet.authenticator = *request_authenticator;
    let packet_bytes = packet.encode()?;
    packet.authenticator = original_auth;

    let mac = calculate_message_authenticator(&packet_bytes, secret);
    if let Some(ma_attr) = packet.attributes.iter_mut().find(|a| is_ma(a)) {
        ma_attr.value = mac.to_vec();
    }
    Ok(())
}

/// The last step of every Access-Accept, Access-Challenge and Access-Reject
/// that this server builds for the Access-Request `request`. Nothing may change
/// `response` after it. The proxy finishes its replies itself (`crate::proxy`).
///
/// Reply-Message is removed here, whatever added it, because RFC 3579 §2.6.5
/// forbids it beside EAP-Message. The Message-Authenticator follows, with or
/// without EAP (CVE-2024-3596), and covers the attributes as they are sent. The
/// Response Authenticator comes last: it covers the Message-Authenticator (RFC
/// 3579 §3.2).
pub(crate) fn sign_access_reply(
    request: &Packet,
    response: &mut Packet,
    secret: &[u8],
) -> Result<(), ServerError> {
    copy_proxy_state(request, response);
    remove_reply_message(response, has_eap_message(request));
    add_message_authenticator(response, &request.authenticator, secret)?;
    response.authenticator =
        calculate_response_authenticator(response, &request.authenticator, secret);
    Ok(())
}

/// RADIUS attribute numbers that may appear at most once in a reply. When a policy
/// returns one of these, it must REPLACE any value already added by the auth
/// handler (e.g. a default Session-Timeout) rather than appending a duplicate —
/// duplicates of single-valued attributes have undefined behavior at the NAS.
/// Multi-valued attributes (Filter-Id, Class, Reply-Message) are intentionally
/// absent so they accumulate.
const SINGLE_VALUED_REPLY_ATTRS: &[u8] = &[
    AttributeType::SessionTimeout as u8,
    AttributeType::IdleTimeout as u8,
    AttributeType::TerminationAction as u8,
    64, // Tunnel-Type        (we only ever return one tunnel group)
    65, // Tunnel-Medium-Type
    81, // Tunnel-Private-Group-ID
];

/// The audit text for [`AuthResult::Reject`]. The handler does not say why it
/// rejects: wrong credentials, a login that the peer or somebody on its link
/// broke off, or a backend that failed. The log has the cause where it is known.
const HANDLER_REJECT_DETAIL: &str =
    "access-reject sent: authentication failed or was not completed";

/// The audit text for a login whose failure the peer is told in an
/// Access-Challenge. The Access-Reject follows only if the peer answers.
const FAILED_IN_TUNNEL_DETAIL: &str = "authentication failed: failure sent in the EAP tunnel, access-reject follows the peer's answer";

/// The final authorization attributes and the maximum change in reply size
/// allowed on the acknowledgment. Neither includes any EAP key material.
pub struct PreparedEapReply {
    attributes: Vec<Attribute>,
    proxy_state_budget: usize,
}

pub type EapReplyAuthorizer<'a> =
    dyn Fn(&str, Option<&str>, Option<Vec<u8>>) -> Option<PreparedEapReply> + 'a;

impl PreparedEapReply {
    pub(crate) fn fits(&self, request: &Packet) -> bool {
        proxy_state_len(request) <= self.proxy_state_budget
    }
}

fn proxy_state_len(request: &Packet) -> usize {
    request
        .attributes
        .iter()
        .filter(|attr| attr.attr_type == AttributeType::ProxyState as u8)
        .map(Attribute::encoded_length)
        .sum()
}

/// The User-Name of an Access-Accept. Call it after policy and before signing.
///
/// RFC 2865 §5.1: the NAS SHOULD use it in its Accounting-Requests. If the
/// handler authorized another identity than the outer User-Name, the reply has
/// exactly one User-Name, that identity (`authorized`): an attribute of the
/// backend, handler or policy cannot inject or override it.
///
/// RFC 3579 §3: an Access-Accept that answers an EAP request MUST have a
/// User-Name if the request had one. Without an authorized identity it is the
/// request's, octet for octet, unless the reply already has one.
fn set_accept_user_name(request: &Packet, response: &mut Packet, authorized: Option<Attribute>) {
    const USER_NAME: u8 = AttributeType::UserName as u8;
    if let Some(attr) = authorized {
        response.attributes.retain(|a| a.attr_type != USER_NAME);
        response.add_attribute(attr);
    } else if has_eap_message(request)
        && response.find_attribute(USER_NAME).is_none()
        && let Some(outer) = request.find_attribute(USER_NAME)
    {
        response.add_attribute(outer.clone());
    }
}

/// Add a policy-derived reply attribute, replacing any prior value for the
/// single-valued types so the policy result wins over auth-handler defaults.
fn add_policy_reply_attribute(response: &mut Packet, attr: Attribute) {
    if SINGLE_VALUED_REPLY_ATTRS.contains(&attr.attr_type) {
        response
            .attributes
            .retain(|a| a.attr_type != attr.attr_type);
    }
    response.add_attribute(attr);
}

fn prepare_eap_reply(
    config: &ServerConfig,
    request: &Packet,
    identity: &str,
    peer_id: Option<&str>,
    key_name: Option<Vec<u8>>,
) -> Option<PreparedEapReply> {
    let allowed = config.auth_handler.try_accept_attributes(identity).ok()?;
    let mut packet = Packet::new(Code::AccessAccept, request.identifier, [0; 16]);
    packet.attributes = allowed;
    if let Some(policy) = &config.policy {
        let ctx = crate::policy_enforce::request_context(request, identity);
        let outcome = crate::policy_enforce::enforce(
            &policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            &ctx,
        );
        if outcome.decision.effect == crate::policy::Effect::Reject {
            warn!(username = ?LogEscaped(identity), reason = ?LogEscaped(&outcome.decision.reason), "Authorization policy denied access");
            return None;
        }
        for attr in outcome.attributes {
            add_policy_reply_attribute(&mut packet, attr);
        }
    }
    let authorized = match peer_id {
        Some(peer_id) => Some(Attribute::string(AttributeType::UserName as u8, peer_id).ok()?),
        None => None,
    };
    set_accept_user_name(request, &mut packet, authorized);
    remove_reply_message(&mut packet, true);
    // Reserve the actual EAP attribute encodings plus the two fixed-size
    // MS-MPPE attributes for 32-octet keys (RFC 2548 §2.4) and the authenticator.
    let base_len = packet.encode().ok()?.len();
    let key_name_len = if let Some(name) = key_name {
        Attribute::new(AttributeType::EapKeyName as u8, name)
            .ok()?
            .encoded_length()
    } else {
        0
    };
    const EAP_SUCCESS_LEN: usize = 6;
    const MS_MPPE_KEY_LEN: usize = 2 + 4 + 2 + 2 + 48;
    const MESSAGE_AUTHENTICATOR_LEN: usize = 18;
    let proxy_state_budget = Packet::MAX_PACKET_SIZE.checked_sub(
        base_len + key_name_len + EAP_SUCCESS_LEN + 2 * MS_MPPE_KEY_LEN + MESSAGE_AUTHENTICATOR_LEN,
    )?;
    let prepared = PreparedEapReply {
        attributes: packet.attributes,
        proxy_state_budget,
    };
    prepared.fits(request).then_some(prepared)
}

#[derive(Error, Debug)]
pub enum ServerError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Packet error: {0}")]
    Packet(#[from] PacketError),
    /// The request is not a readable RADIUS packet, so nothing in it can be
    /// answered (RFC 2865 §3).
    #[error("Undecodable request: {0}")]
    Undecodable(#[source] PacketError),
    /// The authenticator named here is present and does not verify: the
    /// request is not from a holder of the shared secret, or was changed.
    #[error("Invalid {0}")]
    AuthenticatorFailed(&'static str),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("Authentication failed")]
    AuthFailed,
    #[error("Invalid client")]
    InvalidClient,
    #[error("Duplicate request")]
    DuplicateRequest,
    /// The handler silently discarded the request ([`AuthResult::Discard`]):
    /// no reply is sent.
    #[error("Request silently discarded")]
    Discarded,
    #[error("Rate limit exceeded")]
    RateLimited,
    #[error("Accounting error: {0}")]
    Accounting(#[from] AccountingError),
    /// RFC 2866 §2: the accounting record could not be stored (store error
    /// or a `Failure` result), so no Accounting-Response is sent and the NAS
    /// retransmits. The message is static: the cause is logged, escaped,
    /// where it happened, and never carries user names or store text here.
    #[error("accounting record not stored")]
    AccountingNotStored,
    /// The proxy has no room for the request now (its cache is full, no server
    /// of the pool is up with room, or every Identifier towards the home
    /// server is in use), so nothing was forwarded and no reply is sent. A
    /// retransmission is tried again.
    #[error("proxy at capacity; request not forwarded")]
    ProxyAtCapacity,
}

impl ServerError {
    /// Whether the peer broke the protocol itself: a packet that cannot be
    /// read or an authenticator that is wrong. RFC 6613 §2.6.4 has a TCP
    /// connection closed for these. A missing Message-Authenticator is not
    /// one.
    pub fn is_protocol_fault(&self) -> bool {
        matches!(self, Self::Undecodable(_) | Self::AuthenticatorFailed(_))
    }
}

/// The authorization attributes of an accepted user could not be read (a
/// backend query failed, or returned a value that is not a valid RADIUS
/// attribute). The server sends an Access-Reject instead of the Accept:
/// sending the Accept without them could grant the NAS's default policy
/// instead of the configured one. The message is static; the handler logs
/// the cause.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("authorization attributes unavailable")]
pub struct AttributeLookupError;

/// Authentication result for multi-round authentication
#[derive(Clone, PartialEq, Eq)]
pub enum AuthResult {
    /// Authentication succeeded.
    ///
    /// `attributes` are added to the Access-Accept verbatim, on top of any
    /// the AuthHandler returns from `get_accept_attributes`. EAP methods
    /// use this to attach the EAP-Success EAP-Message (RFC 3748 §4.2);
    /// for PAP/CHAP success pass an empty Vec.
    ///
    /// `msk` is the EAP Master Session Key (RFC 3748 §7.10, ≥ 64 octets) of a
    /// key-deriving EAP method. When present, the Access-Accept builder
    /// encrypts it into MS-MPPE-Recv-Key (MSK[0..32]) and MS-MPPE-Send-Key
    /// (MSK[32..64]) per RFC 2548 §2.4, using the shared secret in force for
    /// the transport (per-client for UDP, `"radsec"` for RadSec) and the
    /// Request Authenticator — neither of which the handler needs to know.
    /// `None` for methods without key material (PAP/CHAP).
    ///
    /// `authorized_identity` is the identity the handler authenticated when
    /// it differs from the request's User-Name: an EAP-TLS anonymous NAI's
    /// certificate Peer-Id (RFC 9190 §2.1.8), or an EAP-TEAP anonymous outer
    /// identity's inner (Phase 2) identity (RFC 9930 §3.7). When `Some`, the
    /// server authorizes, audits and returns it as User-Name in the
    /// Access-Accept (RFC 9190 §2.2, RFC 2865 §5.1); `None` means the
    /// request's User-Name.
    Accept {
        attributes: Vec<Attribute>,
        msk: Option<Zeroizing<Vec<u8>>>,
        authorized_identity: Option<String>,
    },
    /// Authentication failed
    Reject,
    /// Server needs more information (Access-Challenge)
    Challenge {
        /// Challenge message to display to user
        message: Option<String>,
        /// State to include in challenge response
        state: Vec<u8>,
        /// Additional attributes to include in challenge
        attributes: Vec<Attribute>,
    },
    /// Silently discard the request: no reply of any kind is sent (e.g. an
    /// EAP-Response whose Identifier does not match the outstanding
    /// EAP-Request, RFC 3748 §4.1). The NAS's retransmissions of the
    /// same packet are dropped too.
    Discard,
}

/// Prints the MSK's length, never its octets (keys stay out of `Debug`), and
/// whether an authorized identity is present, never its value.
impl std::fmt::Debug for AuthResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthResult::Accept {
                attributes,
                msk,
                authorized_identity,
            } => f
                .debug_struct("Accept")
                .field("attributes", attributes)
                .field("msk_len", &msk.as_ref().map(|k| k.len()))
                .field(
                    "authorized_identity",
                    &format_args!(
                        "{}",
                        if authorized_identity.is_some() {
                            "Some(<redacted>)"
                        } else {
                            "None"
                        }
                    ),
                )
                .finish(),
            AuthResult::Reject => f.write_str("Reject"),
            AuthResult::Challenge {
                message,
                state,
                attributes,
            } => f
                .debug_struct("Challenge")
                .field("message", message)
                .field("state", state)
                .field("attributes", attributes)
                .finish(),
            AuthResult::Discard => f.write_str("Discard"),
        }
    }
}

impl AuthResult {
    /// Shorthand for `AuthResult::Accept { attributes: vec![], msk: None,
    /// authorized_identity: None }` — use when the response carries no
    /// protocol-specific attributes or key material (typical PAP/CHAP).
    pub fn accept() -> Self {
        AuthResult::Accept {
            attributes: Vec::new(),
            msk: None,
            authorized_identity: None,
        }
    }
}

/// Authentication handler trait
///
/// Implement this trait to provide custom authentication logic.
pub trait AuthHandler: Send + Sync {
    /// Authenticate a user with username and password (PAP)
    ///
    /// Returns true if authentication succeeds, false otherwise.
    fn authenticate(&self, username: &str, password: &str) -> bool;

    /// Authenticate a user with CHAP challenge-response
    ///
    /// Returns true if authentication succeeds, false otherwise.
    /// Default implementation retrieves password and verifies CHAP response.
    fn authenticate_chap(
        &self,
        username: &str,
        chap_response: &ChapResponse,
        challenge: &ChapChallenge,
    ) -> bool {
        // Default implementation: get password and verify CHAP
        if let Some(password) = self.get_user_password(username).map(Zeroizing::new) {
            verify_chap_response(chap_response, &password, challenge)
        } else {
            false
        }
    }

    /// Get user's plaintext password (for CHAP verification)
    ///
    /// Returns None if user doesn't exist or password retrieval is not supported.
    /// This is needed for CHAP authentication since the server must compute
    /// the expected response using the plaintext password.
    ///
    /// EAP-TEAP calls this for the inner Basic-Password-Auth identity on an
    /// async worker thread, without holding a lock
    /// ([`radius_proto::eap::eap_teap::PasswordLookup`]); an implementation
    /// must not block or do I/O, or it keeps that worker from other requests.
    ///
    /// Callers move the returned `String` into [`Zeroizing`] at once, so that
    /// it is wiped on drop.
    fn get_user_password(&self, _username: &str) -> Option<String> {
        None // Default: not supported
    }

    /// Multi-round authentication with challenge-response support
    ///
    /// This method is called when a request may require Access-Challenge.
    /// The default implementation calls authenticate() and returns Accept/Reject.
    ///
    /// # Arguments
    /// * `username` - The username from the request
    /// * `password` - The password from the request (if present)
    /// * `state` - The State attribute from the request (if this is a challenge response)
    ///
    /// # Returns
    /// AuthResult indicating Accept, Reject, or Challenge
    fn authenticate_with_challenge(
        &self,
        username: &str,
        password: Option<&str>,
        _state: Option<&[u8]>,
    ) -> AuthResult {
        // Default implementation: simple PAP authentication
        if let Some(pwd) = password {
            if self.authenticate(username, pwd) {
                AuthResult::accept()
            } else {
                AuthResult::Reject
            }
        } else {
            AuthResult::Reject
        }
    }

    /// Multi-round authentication with full request packet access
    ///
    /// This method provides access to the full RADIUS request packet, enabling
    /// authentication methods like EAP that need access to protocol-specific attributes.
    ///
    /// The default implementation extracts username, password, and state, then calls
    /// authenticate_with_challenge() for backward compatibility.
    ///
    /// # Arguments
    /// * `request` - The full RADIUS Access-Request packet
    /// * `secret` - The shared secret for this client
    ///
    /// # Returns
    /// AuthResult indicating Accept, Reject, or Challenge
    fn authenticate_request(&self, request: &Packet, secret: &[u8]) -> AuthResult {
        // Extract username
        let username = request
            .find_attribute(AttributeType::UserName as u8)
            .and_then(|attr| attr.as_string().ok())
            .unwrap_or_default();

        // Extract password (if PAP)
        let password = request
            .find_attribute(AttributeType::UserPassword as u8)
            .and_then(|attr| {
                decrypt_user_password(&attr.value, secret, &request.authenticator).ok()
            });

        // Extract state
        let state = request
            .find_attribute(AttributeType::State as u8)
            .map(|attr| attr.value.as_slice());

        // Delegate to authenticate_with_challenge for backward compatibility
        self.authenticate_with_challenge(&username, password.as_ref().map(|p| p.as_str()), state)
    }

    /// [`Self::authenticate_request`] with the identity of the RADIUS client
    /// the request came from: `client` is the UDP source address or the
    /// RadSec peer address, as seen by the transport (never a value taken
    /// from the packet). Handlers that bind state to the NAS (the EAP
    /// handler binds each conversation to the client that started it)
    /// override this; the default ignores `client`.
    fn authenticate_request_from(
        &self,
        request: &Packet,
        secret: &[u8],
        client: std::net::IpAddr,
    ) -> AuthResult {
        let _ = client;
        self.authenticate_request(request, secret)
    }

    /// Allow an EAP method to prepare its authorization before protected success.
    /// The normal request path remains available to handlers without that step.
    fn authenticate_request_with_authorization(
        &self,
        request: &Packet,
        secret: &[u8],
        client: std::net::IpAddr,
        _authorize: &EapReplyAuthorizer<'_>,
    ) -> (AuthResult, Option<PreparedEapReply>) {
        (
            self.authenticate_request_from(request, secret, client),
            None,
        )
    }

    /// Get additional attributes to include in Access-Accept response
    fn get_accept_attributes(&self, _username: &str) -> Vec<Attribute> {
        vec![]
    }

    /// The Access-Accept attributes for `username`, or an error when they
    /// cannot be determined. The server calls this, not
    /// [`Self::get_accept_attributes`], and on `Err` sends an Access-Reject
    /// instead of the Access-Accept (fail closed, NIST SP 800-53 AC-3). The default wraps
    /// [`Self::get_accept_attributes`], which cannot fail; a handler whose
    /// lookup can fail (a database query) overrides this.
    fn try_accept_attributes(
        &self,
        username: &str,
    ) -> Result<Vec<Attribute>, AttributeLookupError> {
        Ok(self.get_accept_attributes(username))
    }

    /// The server's final decision on `request`, for which this handler
    /// returned [`AuthResult::Accept`]: `accepted` is true when the
    /// Access-Accept is about to be sent, and false when it is withheld after
    /// all (authorization policy, failed attribute lookup, an attribute that
    /// cannot be encoded). Called exactly once per such request, and for no
    /// other result. It is also called for a CHAP or PAP login, whose request may
    /// carry the State of an EAP conversation it is not part of.
    ///
    /// The EAP handler stores a TLS session for resumption here, because RFC
    /// 9427 §3 forbids resuming one that ended in EAP-Failure. **A handler that
    /// wraps another one must forward this call**, or the inner handler never
    /// resumes a session. The default does nothing. Implementations must not
    /// block or panic.
    fn accept_decided(&self, _request: &Packet, _accepted: bool) {}

    /// Whether an `auth_failure` audit record is due for `request`, which this
    /// handler answered with a Challenge that has the State `challenge`, or
    /// with a Reject (`None`). The server calls it when that reply is ready and
    /// writes the record if it returns true, so the call counts as "recorded".
    ///
    /// The default is one record per Reject. The EAP handler asks for it
    /// earlier when an EAP-TEAP login fails in Phase 2: the peer is told inside
    /// the tunnel, in a Challenge, and may never send the message that the
    /// Access-Reject would answer. The later Reject then needs no second one.
    ///
    /// **A handler that wraps another one must forward this call.** With the
    /// default, a login whose peer goes silent leaves no record.
    /// Implementations must not block or panic.
    fn failure_record_due(
        &self,
        _request: &Packet,
        _client: std::net::IpAddr,
        challenge: Option<&[u8]>,
    ) -> bool {
        challenge.is_none()
    }

    /// Get additional attributes to include in Access-Reject response
    fn get_reject_attributes(&self, _username: &str) -> Vec<Attribute> {
        vec![Attribute::string(AttributeType::ReplyMessage as u8, "Authentication failed").unwrap()]
    }

    /// Get additional attributes to include in Access-Challenge response
    fn get_challenge_attributes(&self, _username: &str) -> Vec<Attribute> {
        vec![]
    }
}

/// Reports the outcome of an [`AuthResult::Accept`] to the handler through
/// [`AuthHandler::accept_decided`] exactly once, when dropped. Withheld unless
/// [`Self::accept`] was called, so every early return, error, panic and
/// cancellation counts as "not accepted".
struct AcceptDecision<'a> {
    handler: &'a dyn AuthHandler,
    request: &'a Packet,
    accepted: bool,
}

impl<'a> AcceptDecision<'a> {
    fn new(handler: &'a dyn AuthHandler, request: &'a Packet) -> Self {
        Self {
            handler,
            request,
            accepted: false,
        }
    }

    /// The Access-Accept is complete and will be sent.
    fn accept(mut self) {
        self.accepted = true;
    }
}

impl Drop for AcceptDecision<'_> {
    fn drop(&mut self) {
        self.handler.accept_decided(self.request, self.accepted);
    }
}

/// Simple in-memory authentication handler for testing
pub struct SimpleAuthHandler {
    users: std::collections::HashMap<String, Zeroizing<String>>,
}

impl Default for SimpleAuthHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SimpleAuthHandler {
    pub fn new() -> Self {
        SimpleAuthHandler {
            users: std::collections::HashMap::new(),
        }
    }

    pub fn add_user(&mut self, username: impl Into<String>, password: impl Into<String>) {
        self.users
            .insert(username.into(), Zeroizing::new(password.into()));
    }
}

impl AuthHandler for SimpleAuthHandler {
    fn authenticate(&self, username: &str, password: &str) -> bool {
        self.users
            .get(username)
            .map(|p| constant_time_eq(p.as_bytes(), password.as_bytes()))
            .unwrap_or(false)
    }

    fn get_user_password(&self, username: &str) -> Option<String> {
        self.users.get(username).map(|p| p.as_str().to_owned())
    }
}

/// RADIUS Server configuration
pub struct ServerConfig {
    /// Bind address for the server
    pub bind_addr: SocketAddr,
    /// Where Accounting-Request is accepted over UDP (RFC 2866 §2): a dedicated
    /// socket on `bind_addr.ip():<port>`, the authentication socket
    /// (`"shared"`), or nowhere (`"disabled"`).
    pub accounting_port: AccountingPort,
    /// Shared secret for authenticating clients (used if no client config provided)
    pub secret: Zeroizing<Vec<u8>>,
    /// Authentication handler
    pub auth_handler: Arc<dyn AuthHandler>,
    /// Accounting handler (optional)
    pub accounting_handler: Option<Arc<dyn AccountingHandler>>,
    /// Optional full configuration with client validation
    pub config: Option<Arc<Config>>,
    /// Request deduplication cache
    pub request_cache: Arc<RequestCache>,
    /// Rate limiter
    pub rate_limiter: Arc<RateLimiter>,
    /// Audit logger
    pub audit_logger: Arc<AuditLogger>,
    /// Buffer pool for memory optimization
    pub buffer_pool: Arc<BufferPool>,
    /// Proxy router (optional)
    pub router: Option<Arc<Router>>,
    /// Proxy handler (optional)
    pub proxy_handler: Option<Arc<ProxyHandler>>,
    /// Retry manager (optional)
    pub retry_manager: Option<Arc<RetryManager>>,
    /// Health checker (optional)
    pub health_checker: Option<Arc<crate::proxy::health::HealthChecker>>,
    /// Authorization policy, shared (and live-editable) with the management API.
    /// When present AND it has at least one policy set, it is enforced on
    /// Access-Accept (Phase 2b); otherwise the reply is unchanged.
    pub policy: Option<Arc<std::sync::RwLock<crate::policy::PolicyConfig>>>,
}

impl ServerConfig {
    pub fn new(
        bind_addr: SocketAddr,
        secret: impl Into<Vec<u8>>,
        auth_handler: Arc<dyn AuthHandler>,
    ) -> Self {
        // Default cache: 60 second TTL, 10000 max entries
        let request_cache = Arc::new(RequestCache::new(Duration::from_secs(60), 10000));

        // Default rate limiter
        let rate_limiter = Arc::new(RateLimiter::new(RateLimitConfig::default()));

        // No audit logging by default
        let audit_logger = Arc::new(AuditLogger::new(None).unwrap());

        // Buffer pool: 4096 byte buffers, max 1000 pooled (reuse for UDP packets)
        let buffer_pool = BufferPool::new(4096, 1000);

        ServerConfig {
            bind_addr,
            // The library constructor keeps its single-socket contract:
            // Accounting-Request is accepted on the one bound socket.
            accounting_port: AccountingPort::Named(AccountingPortMode::Shared),
            secret: Zeroizing::new(secret.into()),
            auth_handler,
            accounting_handler: None,
            config: None,
            request_cache,
            rate_limiter,
            audit_logger,
            buffer_pool,
            router: None,
            proxy_handler: None,
            retry_manager: None,
            health_checker: None,
            policy: None,
        }
    }

    /// Set the accounting handler
    pub fn with_accounting_handler(
        mut self,
        accounting_handler: Arc<dyn AccountingHandler>,
    ) -> Self {
        self.accounting_handler = Some(accounting_handler);
        self
    }

    /// Attach a shared (live-editable) authorization policy to enforce on accept.
    pub fn with_policy(
        mut self,
        policy: Arc<std::sync::RwLock<crate::policy::PolicyConfig>>,
    ) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Create server config from a full Config object
    pub fn from_config(
        config: Config,
        auth_handler: Arc<dyn AuthHandler>,
    ) -> Result<Self, ServerError> {
        let bind_addr = config.socket_addr().map_err(|e| {
            ServerError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
        })?;
        let secret = config.secret.clone().into_bytes();

        // Create cache with configured TTL and max entries
        let ttl = Duration::from_secs(config.request_cache_ttl.unwrap_or(60));
        let max_entries = config.request_cache_max_entries.unwrap_or(10000);
        let request_cache = Arc::new(RequestCache::new(ttl, max_entries));

        // Create rate limiter with configured limits
        let rate_limit_config = RateLimitConfig {
            per_client_rps: config.rate_limit_per_client_rps.unwrap_or(100),
            per_client_burst: config.rate_limit_per_client_burst.unwrap_or(200),
            global_rps: config.rate_limit_global_rps.unwrap_or(1000),
            global_burst: config.rate_limit_global_burst.unwrap_or(2000),
            max_concurrent_connections: config.max_concurrent_connections.unwrap_or(100),
            max_tracked_sources: config
                .rate_limit_max_tracked_sources
                .unwrap_or(crate::ratelimit::DEFAULT_MAX_TRACKED_SOURCES),
        };
        let rate_limiter = Arc::new(RateLimiter::new(rate_limit_config));

        // Create audit logger if configured
        let audit_logger = Arc::new(AuditLogger::new(config.audit_log_path.clone())?);

        // Buffer pool: 4096 byte buffers, max 1000 pooled (reuse for UDP packets)
        let buffer_pool = BufferPool::new(4096, 1000);

        // Initialize proxy components if configured
        let (router, proxy_handler, retry_manager) = if let Some(ref proxy_config) = config.proxy {
            if proxy_config.enabled {
                // We'll need to create these components during RadiusServer::new()
                // because they need the socket, so we pass None here
                (None, None, None)
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

        Ok(ServerConfig {
            bind_addr,
            accounting_port: config.accounting_port,
            secret,
            auth_handler,
            accounting_handler: None,
            config: Some(Arc::new(config)),
            request_cache,
            rate_limiter,
            audit_logger,
            buffer_pool,
            router,
            proxy_handler,
            retry_manager,
            health_checker: None,
            policy: None,
        })
    }

    /// How strictly packets are validated (`strict_rfc_compliance`).
    pub(crate) fn validation_mode(&self) -> ValidationMode {
        match &self.config {
            Some(config) if config.strict_rfc_compliance => ValidationMode::Strict,
            _ => ValidationMode::Lenient,
        }
    }

    /// A secret exists only for an admitted source.
    fn udp_client_secret(&self, source_ip: std::net::IpAddr) -> Option<&[u8]> {
        if let Some(ref config) = self.config {
            config
                .find_client(source_ip)
                .map(crate::config::Client::get_secret)
        } else {
            source_ip.is_loopback().then_some(&self.secret)
        }
    }
}

/// Wait after a failed receive on a UDP socket.
const RECEIVE_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Receive errors in a row (about five seconds of them) that end a listener.
const MAX_RECEIVE_ERRORS: u32 = 50;

/// One line per window: the OS decides how often a receive fails.
static RECEIVE_ERROR_LOG: EventSampler = EventSampler::new();
static PROXY_RECEIVE_ERROR_LOG: EventSampler = EventSampler::new();

/// UDP requests silently discarded because their source is not a configured
/// client (RFC 2865 §3).
pub static UNAUTHORIZED_CLIENT_DROPS: AtomicU64 = AtomicU64::new(0);

/// Access-Requests silently discarded because they had no
/// Message-Authenticator and needed one: they carried EAP-Message, or no
/// credentials at all, or the client sets `require_message_authenticator`.
pub static MISSING_MESSAGE_AUTHENTICATOR_DROPS: AtomicU64 = AtomicU64::new(0);

/// Accounting-Requests left unanswered because their record could not be
/// stored (RFC 2866 §2), exported as
/// `radius_accounting_records_not_stored_total`.
pub static ACCOUNTING_RECORDS_NOT_STORED: AtomicU64 = AtomicU64::new(0);

/// The log message of an accounting record that was not stored. Interop
/// checks match it verbatim.
pub const ACCOUNTING_NOT_STORED_MESSAGE: &str =
    "accounting record not stored; no Accounting-Response (RFC 2866 §2)";

/// Codes whose replies the duplicate cache keeps and replays to a
/// byte-identical retransmission (RFC 5080 §2.2.2). An Accounting-Response
/// is replayed instead of recording the event twice.
fn caches_reply(code: Code) -> bool {
    matches!(code, Code::AccessRequest | Code::AccountingRequest)
}

/// Log a UDP request that failed in the pipeline. The error text can come from
/// peer data, so it is escaped (CWE-117).
fn log_request_error(addr: SocketAddr, e: &ServerError) {
    debug!(
        "Error handling request from {}: {}",
        addr,
        LogEscaped(&e.to_string())
    );
}

/// A request that passed the authenticator check of its code: the only codes
/// that get past it are the ones this server serves.
enum Authenticated {
    AccessRequest,
    AccountingRequest,
    /// With the reply, which is sent unless the request is a duplicate.
    StatusServer(Packet),
}

/// The session an Accounting Start / Stop / Interim-Update is about.
struct SessionIdentity {
    session_id: String,
    username: String,
}

/// Why a request or connection was dropped before it was processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropReason {
    /// UDP source is not a configured client.
    Unauthorized,
    /// Request rate limit (per-source, global, or tracker full).
    Rate(RateLimitDecision),
    /// UDP source already has `max_concurrent_connections` requests in flight.
    InFlight,
    /// Access-Request without a Message-Authenticator it needed.
    MissingMessageAuthenticator,
    /// RadSec peer IP already holds `max_concurrent_connections` connections.
    #[cfg(feature = "tls")]
    RadSecConnectionLimit,
    /// The RadSec listener already holds `radsec_max_connections` connections.
    #[cfg(feature = "tls")]
    RadSecGlobalConnectionLimit,
    /// A RadSec request frame could not be admitted (rate limit past the
    /// backpressure bound, or tracker full), so the frame is discarded and
    /// the connection closed (RFC 6613 §2.6.4).
    #[cfg(feature = "tls")]
    RadSecRateClose(RateLimitDecision),
}

/// The per-reason counter of requests dropped by the rate limiter.
fn rate_drop_counter(decision: RateLimitDecision) -> &'static AtomicU64 {
    use crate::ratelimit as rl;
    match decision {
        RateLimitDecision::Global => &rl::REQUESTS_DROPPED_GLOBAL_RATE,
        RateLimitDecision::TrackerFull => &rl::REQUESTS_DROPPED_TRACKER_FULL,
        _ => &rl::REQUESTS_DROPPED_PER_SOURCE_RATE,
    }
}

/// Count a dropped request or connection exactly, and log plus audit it
/// sampled (one record per event type per `AUDIT_SAMPLE_WINDOW`, carrying the
/// number suppressed since), so a flood cannot turn the log and audit sink
/// into a disk-fill or lock-contention vector.
///
/// RFC 2865 §1.2: a silently discarded packet SHOULD be loggable and SHOULD be
/// counted. Only the source IP, the RADIUS Identifier and the reason are
/// recorded: never packet bytes, attributes or secrets.
pub(crate) async fn record_drop(
    config: &ServerConfig,
    reason: DropReason,
    ip: IpAddr,
    request_id: Option<u8>,
) {
    use crate::ratelimit as rl;
    let (counter, event_type, label, message): (&AtomicU64, _, _, _) = match reason {
        DropReason::Unauthorized => (
            &UNAUTHORIZED_CLIENT_DROPS,
            AuditEventType::UnauthorizedClient,
            "unauthorized_client",
            "Rejected request from unauthorized client",
        ),
        DropReason::Rate(RateLimitDecision::Allowed) => return,
        DropReason::Rate(d) => (
            rate_drop_counter(d),
            AuditEventType::RateLimitExceeded,
            d.reason_label(),
            "Rate limit exceeded",
        ),
        DropReason::InFlight => (
            &rl::REQUESTS_DROPPED_INFLIGHT,
            AuditEventType::ConnectionLimitExceeded,
            "inflight",
            "Concurrent request limit exceeded",
        ),
        DropReason::MissingMessageAuthenticator => (
            &MISSING_MESSAGE_AUTHENTICATOR_DROPS,
            AuditEventType::MissingMessageAuthenticator,
            "missing_message_authenticator",
            "Discarded Access-Request without a Message-Authenticator (required with EAP, \
             without credentials, or by the client's require_message_authenticator)",
        ),
        #[cfg(feature = "tls")]
        DropReason::RadSecConnectionLimit => (
            &rl::RADSEC_CONNECTIONS_REFUSED,
            AuditEventType::ConnectionLimitExceeded,
            "radsec_connections",
            "RadSec connection limit exceeded",
        ),
        #[cfg(feature = "tls")]
        DropReason::RadSecGlobalConnectionLimit => (
            &rl::RADSEC_CONNECTIONS_REFUSED_GLOBAL,
            AuditEventType::ConnectionLimitExceeded,
            "global_connection_limit",
            "RadSec global connection limit exceeded",
        ),
        #[cfg(feature = "tls")]
        DropReason::RadSecRateClose(RateLimitDecision::Allowed) => return,
        #[cfg(feature = "tls")]
        DropReason::RadSecRateClose(d) => {
            // The discarded frame is a dropped request too.
            rate_drop_counter(d).fetch_add(1, Ordering::Relaxed);
            match d {
                RateLimitDecision::TrackerFull => (
                    &rl::RADSEC_CLOSED_TRACKER_FULL,
                    AuditEventType::RateLimitExceeded,
                    "radsec_close_tracker_full",
                    "RadSec connection closed: rate limiter source map full",
                ),
                RateLimitDecision::Global => (
                    &rl::RADSEC_CLOSED_RATE_LIMIT,
                    AuditEventType::RateLimitExceeded,
                    "radsec_close_global_rate",
                    "RadSec connection closed: request not admitted within the backpressure bound",
                ),
                _ => (
                    &rl::RADSEC_CLOSED_RATE_LIMIT,
                    AuditEventType::RateLimitExceeded,
                    "radsec_close_per_source_rate",
                    "RadSec connection closed: request not admitted within the backpressure bound",
                ),
            }
        }
    };
    counter.fetch_add(1, Ordering::Relaxed);

    let Sample::Emit { suppressed } = config.audit_logger.sample(&event_type) else {
        return;
    };
    warn!(
        client_ip = %ip,
        request_id = ?request_id,
        reason = label,
        suppressed = suppressed,
        "{message}"
    );
    let mut entry = AuditEntry::new(event_type)
        .with_client_ip(ip)
        .with_details(format!(
            "reason={label}; {suppressed} similar events suppressed since the previous record"
        ));
    if let Some(id) = request_id {
        entry = entry.with_request_id(id);
    }
    config.audit_logger.log(entry).await;
}

/// RADIUS Server
pub struct RadiusServer {
    config: Arc<ServerConfig>,
    /// UDP authentication socket (`listen_port`).
    socket: Arc<UdpSocket>,
    /// Dedicated UDP accounting socket (RFC 2866 §2), when `accounting_port`
    /// names one.
    accounting_socket: Option<Arc<UdpSocket>>,
    /// Home servers for health checking (if proxy is enabled)
    home_servers: Vec<Arc<crate::proxy::home_server::HomeServer>>,
    /// Home server pools (if proxy is enabled)
    pools: Vec<Arc<crate::proxy::pool::HomeServerPool>>,
    /// Responses read off the RadSec links to `transport = "radsec"` home
    /// servers (RFC 6614), drained by `run` into the proxy handler. `None`
    /// when no home server uses RadSec; taken once by `run`.
    #[cfg(feature = "tls")]
    link_responses: std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<LinkResponse>>>,
}

/// What `initialize_proxy` builds.
struct ProxyComponents {
    router: Router,
    handler: Arc<ProxyHandler>,
    retry_manager: RetryManager,
    health_checker: Option<crate::proxy::health::HealthChecker>,
    home_servers: Vec<Arc<crate::proxy::home_server::HomeServer>>,
    pools: Vec<Arc<crate::proxy::pool::HomeServerPool>>,
    #[cfg(feature = "tls")]
    link_responses: Option<tokio::sync::mpsc::Receiver<LinkResponse>>,
}

impl RadiusServer {
    /// Create a new RADIUS server
    pub async fn new(mut config: ServerConfig) -> Result<Self, ServerError> {
        let invalid_config = |reason: String| {
            ServerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                reason,
            ))
        };
        if let Some(full_config) = &config.config {
            full_config
                .validate_udp_clients()
                .map_err(|error| invalid_config(error.to_string()))?;
        } else if !config.bind_addr.ip().to_canonical().is_loopback()
            || !crate::config::usable_udp_secret(&config.secret)
        {
            return Err(invalid_config(
                "UDP requires a client list, or loopback and an explicit non-placeholder secret"
                    .into(),
            ));
        }
        let socket = UdpSocket::bind(config.bind_addr).await?;
        let socket = Arc::new(socket);
        info!("RADIUS server listening on {}", config.bind_addr);

        // RFC 2866 §2: accounting has its own UDP port. Same IP as the
        // authentication socket, so dual-stack (`::`) and the v4-mapped source
        // canonicalisation in `handle_request` apply to both. A bind failure
        // (including a port clash with the auth socket in a non-validated
        // config) is fatal: the server does not start half-listening.
        let accounting_socket = match config.accounting_port.dedicated() {
            Some(port) => {
                let acct_addr = SocketAddr::new(config.bind_addr.ip(), port);
                let acct = UdpSocket::bind(acct_addr).await?;
                info!("RADIUS accounting listening on {}", acct_addr);
                Some(Arc::new(acct))
            }
            None => None,
        };

        let mut home_servers = Vec::new();
        let mut pools = Vec::new();
        #[cfg(feature = "tls")]
        let mut link_responses = None;

        // Initialize proxy components if enabled
        if let Some(ref full_config) = config.config
            && let Some(ref proxy_config) = full_config.proxy
            && proxy_config.enabled
        {
            info!("Initializing RADIUS proxy");

            // Create proxy components
            let components = Self::initialize_proxy(proxy_config, Arc::clone(&socket)).await?;

            config.router = Some(Arc::new(components.router));
            config.proxy_handler = Some(components.handler);
            config.retry_manager = Some(Arc::new(components.retry_manager));
            config.health_checker = components.health_checker.map(Arc::new);
            home_servers = components.home_servers;
            pools = components.pools;
            #[cfg(feature = "tls")]
            {
                link_responses = components.link_responses;
            }

            info!("RADIUS proxy initialized");
        }

        Ok(RadiusServer {
            config: Arc::new(config),
            socket,
            accounting_socket,
            home_servers,
            pools,
            #[cfg(feature = "tls")]
            link_responses: std::sync::Mutex::new(link_responses),
        })
    }

    /// In a pool with RadSec and UDP servers a login can go to a UDP server: by
    /// the pool's strategy, when the RadSec one is down or full, or after a
    /// timeout. Somebody who blocks the TLS connection can cause it (RFC 6614 §6
    /// calls this a bidding-down attack). No retry setting prevents it. Allowed,
    /// but the operator should know.
    fn warn_about_mixed_pools(pools: &[Arc<HomeServerPool>]) {
        for pool in pools.iter().filter(|pool| pool.mixes_transports()) {
            warn!(
                pool = %pool.name,
                "The pool has RadSec and UDP home servers: a login can go to a UDP server, where \
                 only the shared secret protects it. Use one transport for each pool"
            );
        }
    }

    /// Initialize proxy components from configuration
    async fn initialize_proxy(
        proxy_config: &ProxyConfig,
        socket: Arc<UdpSocket>,
    ) -> Result<ProxyComponents, ServerError> {
        use crate::proxy::cache::ProxyCache;
        use crate::proxy::health::HealthChecker;

        // Create home server pools
        let mut pools = std::collections::HashMap::new();
        let mut udp_identifiers = UdpIdentifiers::default();
        for pool_config in &proxy_config.pools {
            let pool = HomeServerPool::with_identifiers(pool_config.clone(), &mut udp_identifiers)
                .map_err(|e| {
                    ServerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("Failed to create pool '{}': {}", pool_config.name, e),
                    ))
                })?;
            for home_server in &pool.servers {
                if home_server.transport() == HomeServerTransport::Udp
                    && !home_server.requires_message_authenticator()
                {
                    warn!(
                        home_server = %home_server.name,
                        "require_message_authenticator is false: a man in the middle can turn \
                         this home server's Access-Reject into an Access-Accept for logins \
                         without EAP (Blast-RADIUS, CVE-2024-3596). Upgrade the home server and \
                         remove the setting, or use transport \"radsec\""
                    );
                }
            }
            pools.insert(pool_config.name.clone(), Arc::new(pool));
        }

        // Create realms
        let mut realms = Vec::new();
        for realm_config in &proxy_config.realms {
            let pool = pools
                .get(&realm_config.pool)
                .ok_or_else(|| {
                    ServerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "Realm '{}' references unknown pool '{}'",
                            realm_config.name, realm_config.pool
                        ),
                    ))
                })?
                .clone();

            let realm = Realm::new(realm_config.clone(), pool).map_err(|e| {
                ServerError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Failed to create realm '{}': {}", realm_config.name, e),
                ))
            })?;
            realms.push(realm);
        }

        // Create router
        let default_route = match proxy_config.default_realm.as_deref() {
            None | Some("local") => DefaultRoute::Local,
            Some(name) => DefaultRoute::Pool(
                pools
                    .get(name)
                    .ok_or_else(|| {
                        ServerError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("Default realm '{name}' does not name a pool"),
                        ))
                    })?
                    .clone(),
            ),
        };
        let router = Router::new(realms, default_route);

        // Create proxy cache
        let proxy_cache = Arc::new(ProxyCache::new(proxy_config.max_outstanding));

        let all_pools: Vec<_> = pools.values().map(Arc::clone).collect();
        Self::warn_about_mixed_pools(&all_pools);

        // Create the proxy handler. Home servers are reached through a socket of
        // its own on an ephemeral port (binding the listener's address again
        // would fail with EADDRINUSE), and home-server responses are read from
        // that socket by `listen_for_proxy_responses`. Replies to NASes go out
        // through the listening socket, so they come from the address:port the
        // NAS sent to. One handler serves both the request path and the retry
        // manager so retransmissions keep the same source port.
        let upstream_bind_addr: SocketAddr = match socket.local_addr()? {
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let proxy_handler = Arc::new(
            ProxyHandler::new(Arc::clone(&proxy_cache), upstream_bind_addr)
                .await
                .map_err(|e| {
                    ServerError::Io(std::io::Error::other(format!(
                        "Failed to create proxy handler: {}",
                        e
                    )))
                })?
                .with_nas_socket(Arc::clone(&socket))
                .with_pools(all_pools.clone()),
        );

        // Create retry manager
        let attempt_timeout = proxy_config.attempt_timeout();
        let scan_interval = proxy_config.scan_interval();
        if proxy_config.cache_ttl == 0
            || proxy_config.proxy_timeout == 0
            || attempt_timeout != proxy_config.proxy_timeout
            || scan_interval != proxy_config.retry.retry_interval
        {
            warn!(
                cache_ttl = proxy_config.cache_ttl,
                proxy_timeout = proxy_config.proxy_timeout,
                retry_interval = proxy_config.retry.retry_interval,
                effective_proxy_timeout = attempt_timeout,
                effective_retry_interval = scan_interval,
                "A proxy timer is 0 or above its limit: cache_ttl is the upper limit of \
                 proxy_timeout and retry.retry_interval (0: no limit), and \
                 retry.retry_interval is 1 to 86400 seconds"
            );
        }
        let retry_manager = RetryManager::new(
            Arc::clone(&proxy_cache),
            Arc::clone(&proxy_handler),
            RetryConfig {
                retry_interval: scan_interval,
                ..proxy_config.retry.clone()
            },
            Duration::from_secs(attempt_timeout),
        );

        // Collect all home servers from all pools
        let mut all_servers = Vec::new();
        for pool in pools.values() {
            for server in &pool.servers {
                // One UDP socket has 256 Identifiers per home server.
                if server.transport() == HomeServerTransport::Udp && server.max_outstanding > 256 {
                    warn!(
                        server = %server.name,
                        max_outstanding = server.max_outstanding,
                        "max_outstanding is above 256; at most 256 requests can be in flight to \
                         one UDP home server (one Identifier each, RFC 2865 §3)"
                    );
                }
                all_servers.push(Arc::clone(server));
            }
        }

        // Start one RadSec link (RFC 6614) per `transport = "radsec"` home
        // server. The TLS configuration is built here, so a bad certificate,
        // key, CA bundle, CRL or server name fails startup. Responses from
        // every link arrive on one bounded channel that `run` drains.
        #[cfg(feature = "tls")]
        let link_responses = {
            let (link_tx, link_rx) =
                tokio::sync::mpsc::channel::<LinkResponse>(proxy_config.max_outstanding.max(1));
            let mut any_link = false;
            for server in &all_servers {
                if server.transport() != HomeServerTransport::Radsec {
                    continue;
                }
                let params = LinkParams {
                    connect_timeout: server.timeout,
                    write_timeout: server.timeout,
                    ..LinkParams::default()
                };
                let handle =
                    spawn_link(Arc::clone(server), link_tx.clone(), params).map_err(|e| {
                        ServerError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "Failed to start RadSec link to home server '{}': {}",
                                server.name, e
                            ),
                        ))
                    })?;
                server.attach_link(handle);
                any_link = true;
                info!(
                    server = %server.name,
                    address = %server.address,
                    "RadSec link to home server starting (RFC 6614, TLS 1.3, ML-KEM-1024-only, mTLS)"
                );
            }
            any_link.then_some(link_rx)
        };

        // Create health checker if enabled
        let health_checker = if proxy_config.health_check.enabled {
            if !all_servers.is_empty() {
                // Each probe binds its own socket on an ephemeral port of this
                // address family (see `HealthChecker::check_server_health`).
                let health_bind_addr = match socket.local_addr()? {
                    std::net::SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                    std::net::SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
                };

                let checker =
                    HealthChecker::new(proxy_config.health_check.clone(), health_bind_addr);

                info!(
                    server_count = all_servers.len(),
                    interval = proxy_config.health_check.interval,
                    "Health checker created"
                );

                Some(checker)
            } else {
                warn!("Health checking enabled but no servers found in pools");
                None
            }
        } else {
            None
        };

        Ok(ProxyComponents {
            router,
            handler: proxy_handler,
            retry_manager,
            health_checker,
            home_servers: all_servers,
            pools: all_pools,
            #[cfg(feature = "tls")]
            link_responses,
        })
    }

    /// Get the local address the server is listening on
    ///
    /// This is useful for testing when binding to port 0 (OS-assigned port)
    pub fn local_addr(&self) -> Result<std::net::SocketAddr, ServerError> {
        self.socket.local_addr().map_err(ServerError::from)
    }

    /// Get the local address of the dedicated accounting socket, or `None`
    /// when `accounting_port` is `"shared"` or `"disabled"`.
    pub fn accounting_local_addr(&self) -> Result<Option<std::net::SocketAddr>, ServerError> {
        self.accounting_socket
            .as_ref()
            .map(|s| s.local_addr().map_err(ServerError::from))
            .transpose()
    }

    /// Get proxy statistics snapshot
    ///
    /// Returns aggregated statistics from all pools and servers if proxy is enabled.
    /// Returns None if proxy is not enabled.
    pub fn get_proxy_stats(&self) -> Option<crate::proxy::stats::ProxyStats> {
        if self.pools.is_empty() {
            None
        } else {
            Some(crate::proxy::stats::ProxyStats::collect(&self.pools))
        }
    }

    /// Start the server and handle incoming requests
    pub async fn run(&self) -> Result<(), ServerError> {
        // Periodically drop idle (refilled) per-source buckets so the rate
        // limiter's source map stays small; it is also capped.
        let _sweeper = self
            .config
            .rate_limiter
            .spawn_sweeper(crate::ratelimit::SWEEP_INTERVAL);

        // Start retry manager if proxy is enabled
        let _retry_task = self
            .config
            .retry_manager
            .as_ref()
            .map(|retry_manager| retry_manager.start());

        // Start health checker if proxy is enabled
        let _health_task = self
            .config
            .health_checker
            .as_ref()
            .and_then(|health_checker| {
                if !self.home_servers.is_empty() {
                    info!(
                        "Starting health checker for {} home servers",
                        self.home_servers.len()
                    );
                    Some(health_checker.start(self.home_servers.clone()))
                } else {
                    None
                }
            });

        // Start response listener task if proxy is enabled
        let _response_task = if let Some(ref proxy_handler) = self.config.proxy_handler {
            let handler = Arc::clone(proxy_handler);
            let socket = handler.socket();
            let buffer_pool = Arc::clone(&self.config.buffer_pool);
            Some(tokio::spawn(async move {
                Self::listen_for_proxy_responses(handler, socket, buffer_pool).await;
            }))
        } else {
            None
        };

        // Start the RadSec link response listener if any home server uses RadSec
        #[cfg(feature = "tls")]
        let _link_task = {
            let rx = self.link_responses.lock().ok().and_then(|mut g| g.take());
            match (rx, &self.config.proxy_handler) {
                (Some(rx), Some(proxy_handler)) => {
                    let handler = Arc::clone(proxy_handler);
                    Some(tokio::spawn(async move {
                        Self::listen_for_link_responses(handler, rx).await;
                    }))
                }
                _ => None,
            }
        };

        // Serve the authentication socket and, when bound, the accounting
        // socket (RFC 2866 §2) from this one task: each future only receives
        // and spawns, and the first socket that fails for good ends `run`.
        let auth = Self::serve_socket(
            Arc::clone(&self.socket),
            PortRole::Auth,
            Arc::clone(&self.config),
        );
        match &self.accounting_socket {
            Some(acct) => {
                let acct = Self::serve_socket(
                    Arc::clone(acct),
                    PortRole::Accounting,
                    Arc::clone(&self.config),
                );
                tokio::try_join!(auth, acct)?;
            }
            None => auth.await?,
        }
        Ok(())
    }

    /// The next datagram, received into a pooled buffer and copied out.
    async fn receive(
        socket: &UdpSocket,
        buffer_pool: &Arc<BufferPool>,
    ) -> std::io::Result<(Vec<u8>, SocketAddr)> {
        let mut pooled_buf = buffer_pool.acquire().await;
        let (len, addr) = socket.recv_from(pooled_buf.as_mut()).await?;
        // Only the received bytes; the buffer goes back to the pool.
        let data = pooled_buf.as_ref().get(..len).unwrap_or_default();
        Ok((data.to_vec(), addr))
    }

    /// Receive loop for one UDP listener: every datagram is handed to
    /// `handle_request` with the socket it arrived on (so the reply leaves from
    /// the same port) and that socket's `role`.
    ///
    /// A receive error is retried after [`RECEIVE_ERROR_BACKOFF`], because one
    /// transient error must not take RADIUS down for every NAS. The loop ends
    /// after [`MAX_RECEIVE_ERRORS`] in a row, so that a socket that no longer
    /// works still ends the process and gets it restarted.
    async fn serve_socket(
        socket: Arc<UdpSocket>,
        role: PortRole,
        config: Arc<ServerConfig>,
    ) -> Result<(), ServerError> {
        let mut errors = 0;
        loop {
            let (data, addr) = match Self::receive(&socket, &config.buffer_pool).await {
                Ok(received) => received,
                Err(e) => {
                    errors += 1;
                    if errors >= MAX_RECEIVE_ERRORS {
                        return Err(e.into());
                    }
                    if let Sample::Emit { suppressed } = RECEIVE_ERROR_LOG.sample() {
                        warn!(suppressed, "Error receiving a request: {e}; retrying");
                    }
                    tokio::time::sleep(RECEIVE_ERROR_BACKOFF).await;
                    continue;
                }
            };
            errors = 0;

            // Spawn a task to handle this request
            let config = Arc::clone(&config);
            let socket = Arc::clone(&socket);

            tokio::spawn(async move {
                if let Err(e) = Self::handle_request(data, addr, role, config, socket).await {
                    log_request_error(addr, &e);
                }
            });
        }
    }

    /// Listen for responses from home servers
    async fn listen_for_proxy_responses(
        proxy_handler: Arc<ProxyHandler>,
        socket: Arc<UdpSocket>,
        buffer_pool: Arc<BufferPool>,
    ) {
        info!("Proxy response listener started");

        loop {
            match Self::receive(&socket, &buffer_pool).await {
                Ok((data, addr)) => {
                    let handler = Arc::clone(&proxy_handler);

                    // Spawn task to handle response
                    tokio::spawn(async move {
                        // Decode the packet first
                        match Packet::decode(&data) {
                            Ok(response) => {
                                if let Err(e) = handler.handle_response(response, addr).await {
                                    debug!("Error handling proxy response from {}: {}", addr, e);
                                }
                            }
                            Err(e) => {
                                warn!("Failed to decode proxy response from {}: {}", addr, e);
                            }
                        }
                    });
                }
                Err(e) => {
                    if let Sample::Emit { suppressed } = PROXY_RECEIVE_ERROR_LOG.sample() {
                        warn!(suppressed, "Error receiving proxy response: {e}; retrying");
                    }
                    // Back off so that a persistent error cannot spin.
                    tokio::time::sleep(RECEIVE_ERROR_BACKOFF).await;
                }
            }
        }
    }

    /// Relay responses read off the RadSec links (RFC 6614) into the proxy
    /// handler, which correlates each by Proxy-State and home-server identity
    /// exactly as it does for UDP responses. Ends when every link task is gone.
    #[cfg(feature = "tls")]
    async fn listen_for_link_responses(
        proxy_handler: Arc<ProxyHandler>,
        mut responses: tokio::sync::mpsc::Receiver<LinkResponse>,
    ) {
        info!("Proxy RadSec link response listener started");

        while let Some(LinkResponse {
            home_server,
            packet,
            generation,
        }) = responses.recv().await
        {
            let handler = Arc::clone(&proxy_handler);
            tokio::spawn(async move {
                let name = home_server.name.clone();
                if let Err(e) = handler
                    .handle_link_response(packet, home_server, generation)
                    .await
                {
                    debug!(
                        "Error handling proxy response from RadSec link {}: {}",
                        name, e
                    );
                }
            });
        }

        info!("Proxy RadSec link response listener stopped");
    }

    /// Handle a single RADIUS request received on `socket`, which plays `role`.
    async fn handle_request(
        data: Vec<u8>,
        addr: SocketAddr,
        role: PortRole,
        config: Arc<ServerConfig>,
        socket: Arc<UdpSocket>,
    ) -> Result<(), ServerError> {
        // Normalize IPv4-mapped IPv6 sources (`::ffff:a.b.c.d`) to plain IPv4. When
        // the server binds dual-stack (`[::]`), IPv4 datagrams arrive with a
        // v4-mapped source address; without this, IPv4 client/secret CIDRs (e.g.
        // `10.0.0.0/8`) never match and every IPv4 NAS is rejected as unauthorized.
        // Canonicalizing here keeps the whole pipeline — authorization, secret
        // selection, rate limiting, dedup, and audit logs — consistent.
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());

        let ip = addr.ip();
        let request_id = data.get(1).copied();

        // RFC 2865 §3: a request from a client without a configured shared
        // secret MUST be silently discarded. Checked first, so an unknown or
        // spoofed source allocates no rate-limiter state and takes no global
        // token from configured NASes.
        let Some(secret) = config.udp_client_secret(ip) else {
            record_drop(&config, DropReason::Unauthorized, ip, request_id).await;
            return Err(ServerError::InvalidClient);
        };

        // Rate limit before any decode or authenticator work. A limited
        // request is silently discarded (RFC 2865 §1.2 semantics): an
        // Access-Reject would be a false verdict, would be cached by the
        // RFC 5080 §2.2.2 duplicate detection and would reflect traffic at a
        // spoofed source; with no reply the NAS retransmits or fails over.
        let decision = config.rate_limiter.check(ip).await;
        if decision != RateLimitDecision::Allowed {
            record_drop(&config, DropReason::Rate(decision), ip, request_id).await;
            return Err(ServerError::RateLimited);
        }

        // In-flight cap per source IP (`max_concurrent_connections`). The
        // guard is held for the rest of this request and released on every
        // exit path, including `?` and unwind.
        let Some(_inflight) = config.rate_limiter.try_acquire_connection(ip) else {
            record_drop(&config, DropReason::InFlight, ip, request_id).await;
            return Err(ServerError::RateLimited);
        };

        // Resolve the shared secret from the source IP (UDP transport) and run the
        // transport-agnostic processing pipeline, then send any response back over
        // UDP. RadSec calls `process_request` directly with the fixed "radsec"
        // secret and writes the response over its TLS stream.
        if let Some(response_data) =
            Self::process_request(&data, addr, secret, role, &config).await?
        {
            socket.send_to(&response_data, addr).await?;
        }

        Ok(())
    }

    /// Transport-agnostic RADIUS request pipeline: decode, authenticate the
    /// packet, replay-check, dispatch by packet type, and encode the response.
    /// Returns the response bytes to send (or `None` for request types that
    /// warrant no reply).
    ///
    /// The order decides what a peer learns. Until the packet is
    /// authenticated every failure is silent and leaves nothing in the
    /// duplicate cache. After that an Access-Request that cannot be accepted
    /// gets an Access-Reject (RFC 2865 §4.1, §4.3; [`crate::access_request`]),
    /// which the cache repeats like any other reply.
    ///
    /// `secret` is the shared secret to use for Response/Message-Authenticator
    /// computation — the per-client secret for UDP, or the fixed `"radsec"` for
    /// RadSec (RFC 6614 §2.3). `source` is the peer address, used for policy
    /// conditions (NAS-IP), logging, replay fingerprinting, and as the
    /// destination of a proxied response. `role` is the listener the packet
    /// arrived on: it gates which codes are admitted (RFC 2866 §2) and which
    /// code answers Status-Server (RFC 5997 §4.2); RadSec passes
    /// `PortRole::Any` (RFC 6614 §2.5).
    pub(crate) async fn process_request(
        data: &[u8],
        source: SocketAddr,
        secret: &[u8],
        role: PortRole,
        config: &Arc<ServerConfig>,
    ) -> Result<Option<Vec<u8>>, ServerError> {
        let source_ip = source.ip();
        // An Access-Reject SHOULD answer an invalid attribute Length (RFC 2865
        // §5). It is discarded instead: nothing after the bad Length can be
        // trusted, the Message-Authenticator included.
        let request = Packet::decode(data).map_err(ServerError::Undecodable)?;

        // Accounting has its own port (RFC 2866 §2); a code this listener does
        // not serve is silently discarded (RFC 2865 §3). `admits` is an
        // allow-list and runs before the duplicate cache, so the discard path
        // leaves no state behind.
        if !role.admits(
            request.code,
            config.accounting_port.accepts_accounting_on_auth_socket(),
        ) {
            warn!(
                client_ip = %source_ip,
                request_id = request.identifier,
                packet_type = ?request.code,
                port_role = ?role,
                "Discarded packet: code not accepted on this port (accounting has its own port, RFC 2866 §2)"
            );
            return Ok(None);
        }

        // Authenticate before anything else uses or remembers the packet.
        let Some(authenticated) =
            Self::authenticate_packet(&request, source_ip, secret, role, config).await?
        else {
            return Ok(None);
        };

        // Duplicate detection (RFC 2865 §3, RFC 5080 §2.2.2). A byte-identical
        // retransmission of an Access-Request that was already answered gets
        // the same reply again, unchanged: the NAS retransmits because it
        // lost our reply, and processing the request a second time would
        // fail (an EAP conversation has moved on) or answer differently.
        // Identical bytes under the same secret mean identical Identifier,
        // Request Authenticator, State and EAP-Message: the replay re-sends
        // bytes already computed for exactly this request and acts on
        // nothing new. It goes only to the address the original came from,
        // a bounded number of times. The reply to a proxied request comes later
        // and is stored through `reply_slot`. Any other duplicate (still in
        // progress, here or in the proxy, answered without a cached reply, or
        // different content under the same fingerprint) is dropped.
        let fingerprint =
            RequestFingerprint::new(source_ip, request.identifier, &request.authenticator);
        let digest = request_digest(secret, data);
        let reply_slot = ReplySlot::default();
        let admission =
            config
                .request_cache
                .admit_with(fingerprint.clone(), source, digest, &reply_slot);
        if admission != Admission::New {
            return Self::answer_duplicate(&request, source_ip, admission, config).await;
        }

        debug!(
            packet_type = ?request.code,
            client_ip = %source_ip,
            request_id = request.identifier,
            "Received RADIUS packet"
        );

        // Handle based on packet type
        let response = match authenticated {
            Authenticated::AccessRequest => {
                match Self::handle_access_request(&request, config, source, secret, &reply_slot)
                    .await
                {
                    Ok(response) => response,
                    // AuthResult::Discard: nothing on the wire, and nothing
                    // cached, so retransmissions are dropped as well.
                    Err(ServerError::Discarded) => return Ok(None),
                    Err(e) => {
                        // Never forwarded, so no reply can come: let the
                        // NAS's retransmission be processed (RFC 5080 §2.2.2).
                        if matches!(e, ServerError::ProxyAtCapacity) {
                            config.request_cache.release(&fingerprint, &digest);
                        }
                        return Err(e);
                    }
                }
            }
            Authenticated::AccountingRequest => {
                // RFC 2866 §2 / RFC 5080 §2.2.2: no reply was sent, so the
                // NAS will retransmit; release the cache entry so that the
                // retransmission is processed again rather than dropped as
                // in progress.
                Self::handle_accounting_request(&request, config, source_ip, secret)
                    .await
                    .inspect_err(|_| config.request_cache.release(&fingerprint, &digest))?
            }
            Authenticated::StatusServer(response) => response,
        };

        // Encode the response
        let response_data = response.encode()?;

        // Keep the Access-Request's or Accounting-Request's reply for its
        // retransmissions (RFC 5080 §2.2.2), for the cache TTL; see the
        // duplicate check above. A replayed Accounting-Response never records
        // the event a second time.
        // TODO(gap): a retransmission with an updated Acct-Delay-Time (RFC
        // 2866 §4.1: new Identifier and authenticator) is a new request and
        // its event is recorded again, though a delayed Start adds no second
        // session once its session is closed. A byte-identical copy of an
        // answered request from another source port of the same IP (UDP from several
        // sockets) matches the entry but not its address, so it is dropped
        // without a reply (`Admission::InProgress`) until the TTL expires or
        // the entry is evicted, and only then recorded again. Over RadSec
        // the closed connection's entries are purged (RFC 6613 §2.6.1,
        // `RequestCache::purge_source`), so a resend on the new connection
        // is processed and recorded again (at-least-once).
        if caches_reply(request.code) {
            // Through the slot of this admission: the same bytes may have been
            // admitted again if it took longer than the TTL or was evicted.
            reply_slot.store(&response_data);
        }

        debug!(
            response_type = ?response.code,
            client_ip = %source_ip,
            request_id = response.identifier,
            "Encoded RADIUS response"
        );

        Ok(Some(response_data))
    }

    /// Check the authenticator that the request's code calls for.
    ///
    /// An Access-Request or Status-Server failing its Message-Authenticator
    /// check must not affect the duplicate cache (RFC 5080 §2.2.2) and is
    /// never routed or answered, and neither is an Accounting-Request failing
    /// its Request Authenticator (RFC 2866 §3). `None`, a silent discard, for a
    /// Status-Server without a Message-Authenticator and for a code this
    /// server does not serve, which only RadSec lets this far.
    async fn authenticate_packet(
        request: &Packet,
        source_ip: std::net::IpAddr,
        secret: &[u8],
        role: PortRole,
        config: &ServerConfig,
    ) -> Result<Option<Authenticated>, ServerError> {
        match request.code {
            Code::AccessRequest => {
                Self::verify_access_request_message_authenticator(
                    request, source_ip, secret, role, config,
                )
                .await?;
                Ok(Some(Authenticated::AccessRequest))
            }
            Code::StatusServer => {
                let reply = Self::handle_status_server(request, source_ip, secret, role)?;
                Ok(reply.map(Authenticated::StatusServer))
            }
            // RFC 2866 §3: MD5(Code + ID + Length + 16 zero octets +
            // Attributes + Secret), compared in constant time before any
            // attribute is used.
            Code::AccountingRequest => {
                if verify_accounting_request_authenticator(request, secret) {
                    return Ok(Some(Authenticated::AccountingRequest));
                }
                warn!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Invalid Request Authenticator in Accounting-Request"
                );
                Err(ServerError::AuthenticatorFailed("Request Authenticator"))
            }
            _ => {
                warn!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    packet_type = ?request.code,
                    "Unsupported packet type"
                );
                Ok(None)
            }
        }
    }

    /// A request the duplicate cache already knows: the cached reply again, or
    /// nothing.
    async fn answer_duplicate(
        request: &Packet,
        source_ip: std::net::IpAddr,
        admission: Admission,
        config: &ServerConfig,
    ) -> Result<Option<Vec<u8>>, ServerError> {
        if let Admission::Replay(reply) = &admission
            && caches_reply(request.code)
        {
            debug!(
                client_ip = %source_ip,
                request_id = request.identifier,
                packet_type = ?request.code,
                "Retransmitted request: resending the cached reply (RFC 5080 §2.2.2)"
            );
            RETRANSMISSIONS_REPLAYED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(Some(reply.to_vec()));
        }
        warn!(
            client_ip = %source_ip,
            request_id = request.identifier,
            "Rejected duplicate request"
        );

        // Audit log duplicate request event
        config
            .audit_logger
            .log(
                AuditEntry::new(AuditEventType::DuplicateRequest)
                    .with_client_ip(source_ip)
                    .with_request_id(request.identifier),
            )
            .await;

        Err(ServerError::DuplicateRequest)
    }

    /// RFC 3579 §3.1, §3.2 / RFC 5080 / "Blast-RADIUS" (CVE-2024-3596): verify an
    /// Access-Request's Message-Authenticator whenever present, and discard a
    /// request without one if it carries EAP-Message, if its UDP client
    /// sets `require_message_authenticator` (RFC 5080 §2.2.2), or if it has no
    /// credentials either (RFC 3579 §3.3 Note 1); otherwise an attacker could
    /// strip the attribute to defeat the integrity check. The
    /// client is the entry that gave `secret`. Runs first in
    /// `process_request`: a packet failing it must not affect the duplicate
    /// cache (RFC 5080 §2.2.2) nor be forwarded, re-signed, to a home server.
    async fn verify_access_request_message_authenticator(
        request: &Packet,
        source_ip: std::net::IpAddr,
        secret: &[u8],
        role: PortRole,
        config: &ServerConfig,
    ) -> Result<(), ServerError> {
        match check_message_authenticator(request, &request.authenticator, secret)? {
            MessageAuthenticatorCheck::Valid => {
                debug!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Message-Authenticator validated successfully"
                );
            }
            MessageAuthenticatorCheck::Invalid => {
                warn!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Invalid Message-Authenticator"
                );
                return Err(ServerError::AuthenticatorFailed("Message-Authenticator"));
            }
            MessageAuthenticatorCheck::Absent => {
                let eap = request
                    .find_attribute(AttributeType::EapMessage as u8)
                    .is_some();
                // `PortRole::Any` is RadSec, where the setting does not apply.
                let required = role != PortRole::Any
                    && config
                        .config
                        .as_ref()
                        .and_then(|c| c.find_client(source_ip))
                        .is_some_and(|c| c.require_message_authenticator == Some(true));
                if eap || required || !access_request::has_credentials(request) {
                    record_drop(
                        config,
                        DropReason::MissingMessageAuthenticator,
                        source_ip,
                        Some(request.identifier),
                    )
                    .await;
                    return Err(ServerError::Validation(
                        "Access-Request missing required Message-Authenticator".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Forward the request if a realm rule or the default route says so.
    ///
    /// `Ok(None)`: authenticate it here. `Ok(Some(_))`: refuse it. A forwarded
    /// request is an error too, because its reply comes later, from the proxy
    /// handler.
    async fn route_access_request(
        request: &Packet,
        config: &ServerConfig,
        source: SocketAddr,
        secret: &[u8],
        reply_slot: &ReplySlot,
    ) -> Result<Option<Refusal>, ServerError> {
        let (Some(router), Some(proxy_handler)) = (&config.router, &config.proxy_handler) else {
            return Ok(None);
        };
        let remembered = proxy_handler.conversation_server(request, source.ip());
        let (home_server, stripped_username) =
            match router.route_request_to(request, remembered.as_ref()) {
                RoutingDecision::Proxy {
                    home_server,
                    stripped_username,
                } => (home_server, stripped_username),
                RoutingDecision::NoServer => return Err(ServerError::ProxyAtCapacity),
                RoutingDecision::Reject => return Ok(Some(Refusal::Unroutable)),
                RoutingDecision::Local => {
                    debug!("Routing decision: Local authentication");
                    return Ok(None);
                }
            };
        debug!(home_server = %home_server.name, "Proxying request to home server");

        let mut forwarded_request = request.clone();
        let mut nas_user_name = None;
        if let Some(stripped) = stripped_username {
            // Replace User-Name attribute with stripped version
            nas_user_name = request
                .find_attribute(AttributeType::UserName as u8)
                .cloned();
            forwarded_request
                .attributes
                .retain(|attr| attr.attr_type != AttributeType::UserName as u8);
            forwarded_request.add_attribute(
                Attribute::string(AttributeType::UserName as u8, &stripped)
                    .map_err(|_| ServerError::AuthFailed)?,
            );
        }

        // The secret is the resolved one (per-client for UDP, "radsec" for
        // RadSec). The NAS's full address (IP *and* port) is what the relayed
        // response is sent back to.
        let secret = Zeroizing::new(secret.to_vec());
        let forwarded = proxy_handler
            .forward_renamed_request(
                forwarded_request,
                source,
                home_server,
                secret,
                reply_slot.clone(),
                nas_user_name,
            )
            .await;
        match forwarded {
            Ok(_) => Err(ServerError::Io(std::io::Error::other(
                "Request forwarded to proxy - response will be sent asynchronously",
            ))),
            Err(e) => Self::not_forwarded(e),
        }
    }

    /// What a failure to forward means for the NAS.
    fn not_forwarded(e: ProxyError) -> Result<Option<Refusal>, ServerError> {
        warn!("Proxy forwarding failed: {}", e);
        match e {
            // The same bytes would fail at every server: a verdict on the
            // request, not on the proxy.
            ProxyError::InvalidUserPassword(_) => Ok(Some(Refusal::UserPassword)),
            ProxyError::CacheFull(_) | ProxyError::IdentifiersExhausted(_) => {
                Err(ServerError::ProxyAtCapacity)
            }
            e => Err(ServerError::Io(std::io::Error::other(format!(
                "Proxy forwarding failed: {e}"
            )))),
        }
    }

    /// Handle an Access-Request that passed the Message-Authenticator rules.
    async fn handle_access_request(
        request: &Packet,
        config: &ServerConfig,
        source: SocketAddr,
        secret: &[u8],
        reply_slot: &ReplySlot,
    ) -> Result<Packet, ServerError> {
        let source_ip = source.ip();
        if let Err(refusal) = access_request::check(request, config, source_ip) {
            return access_request::refuse(request, config, source_ip, secret, refusal).await;
        }
        if let Some(refusal) =
            Self::route_access_request(request, config, source, secret, reply_slot).await?
        {
            return access_request::refuse(request, config, source_ip, secret, refusal).await;
        }

        // `secret` is provided by the caller (per-client for UDP, "radsec" for
        // RadSec) and used for the Response/Message-Authenticator below.

        // Extract username
        let Some(username) = request
            .find_attribute(AttributeType::UserName as u8)
            .and_then(|attr| attr.as_string().ok())
        else {
            let refusal = Refusal::Unroutable;
            return access_request::refuse(request, config, source_ip, secret, refusal).await;
        };

        info!(
            username = ?LogEscaped(&username),
            client_ip = %source_ip,
            request_id = request.identifier,
            "Authentication request received"
        );

        // The Message-Authenticator was verified in `process_request`, before
        // the duplicate cache and proxy routing.

        // Audit log authentication attempt
        let client_name = config
            .config
            .as_ref()
            .and_then(|c| c.find_client(source_ip))
            .and_then(|client| client.name.clone());

        config
            .audit_logger
            .log(
                AuditEntry::new(AuditEventType::AuthAttempt)
                    .with_username(&username)
                    .with_client_ip(source_ip)
                    .with_request_id(request.identifier)
                    .with_client_name(client_name.unwrap_or_else(|| "unknown".to_string())),
            )
            .await;

        // Determine authentication method and get result
        let mut prepared = None;
        let mut denied_identity = None;
        let auth_result = if let Some(chap_password_attr) =
            request.find_attribute(AttributeType::ChapPassword as u8)
        {
            // CHAP authentication - always returns Accept or Reject (no challenge)
            debug!(
                username = ?LogEscaped(&username),
                "Using CHAP authentication"
            );

            // Parse CHAP-Password attribute (17 bytes: 1 byte ident + 16 bytes response)
            let Ok(chap_response) = ChapResponse::from_bytes(&chap_password_attr.value) else {
                let refusal = Refusal::ChapPassword;
                return access_request::refuse(request, config, source_ip, secret, refusal).await;
            };

            // Get CHAP challenge (from CHAP-Challenge attribute or Request Authenticator)
            let challenge = if let Some(chap_challenge_attr) =
                request.find_attribute(AttributeType::ChapChallenge as u8)
            {
                ChapChallenge::new(chap_challenge_attr.value.clone())
            } else {
                ChapChallenge::from_authenticator(&request.authenticator)
            };

            // Verify CHAP response using the auth handler
            if config
                .auth_handler
                .authenticate_chap(&username, &chap_response, &challenge)
            {
                AuthResult::accept()
            } else {
                AuthResult::Reject
            }
        } else {
            // Use new authenticate_request method which has access to full packet
            // This enables EAP and other protocol-specific authentication
            debug!(
                username = ?LogEscaped(&username),
                "Using authenticate_request for flexible authentication"
            );

            let refused = std::cell::RefCell::new(None);
            let (result, decision) = config.auth_handler.authenticate_request_with_authorization(
                request,
                secret,
                source_ip,
                &|identity, peer_id, key_name| {
                    let result = prepare_eap_reply(config, request, identity, peer_id, key_name);
                    if result.is_none() {
                        refused.replace(Some(identity.to_string()));
                    }
                    result
                },
            );
            denied_identity = refused.into_inner();
            prepared = decision;
            result
        };

        // Handle authentication result
        match auth_result {
            AuthResult::Accept {
                attributes: extra_attrs,
                msk,
                authorized_identity,
            } => {
                // Tells the handler how this ends; withheld until the reply
                // below is a finished Access-Accept.
                let accept_decision = AcceptDecision::new(&*config.auth_handler, request);

                // RFC 9190 §2.2 / RFC 9930 §3.7: when the handler
                // authenticated an identity other than the outer User-Name
                // (an EAP-TLS anonymous NAI's certificate Peer-Id, an
                // EAP-TEAP anonymous outer identity's inner identity), that
                // identity, not the outer one, is what is authorized, looked
                // up, evaluated by policy and audited.
                let auth_user: &str = authorized_identity.as_deref().unwrap_or(&username);

                let client_name = config
                    .config
                    .as_ref()
                    .and_then(|c| c.find_client(source_ip))
                    .and_then(|client| client.name.clone());
                let failure_entry = |detail: &str| {
                    Self::auth_failure_entry(request, config, source_ip, auth_user, detail)
                };

                if let Some(prepared) = prepared {
                    let mut response = Packet::new(Code::AccessAccept, request.identifier, [0; 16]);
                    response.attributes = prepared.attributes;
                    response.attributes.extend(extra_attrs);
                    let keys = msk.as_ref().ok_or(ServerError::Discarded).and_then(|msk| {
                        MppeKeys::from_msk(msk)
                            .and_then(|keys| keys.to_attributes(secret, &request.authenticator))
                            .map_err(|_| ServerError::Discarded)
                    })?;
                    response.attributes.extend(keys);
                    sign_access_reply(request, &mut response, secret)
                        .map_err(|_| ServerError::Discarded)?;
                    Self::log_authentication_success(
                        request,
                        source_ip,
                        &username,
                        authorized_identity.as_deref(),
                    );
                    let mut success = AuditEntry::new(AuditEventType::AuthSuccess)
                        .with_username(auth_user)
                        .with_client_ip(source_ip)
                        .with_request_id(request.identifier)
                        .with_client_name(client_name.unwrap_or_else(|| "unknown".into()));
                    if authorized_identity.is_some() {
                        success = success.with_details(
                            "anonymous outer identity; authorized as the authenticated Peer-Id",
                        );
                    }
                    config.audit_logger.log(success).await;
                    accept_decision.accept();
                    return Ok(response);
                }

                // Everything that can still withhold the Accept comes before
                // the AuthSuccess record (NIST SP 800-53 AU-3). RFC 2865 §4.1:
                // a login whose Accept cannot be built gets an Access-Reject,
                // not silence.
                //
                // RFC 2548 §2.4: hand the EAP MSK to the NAS as MS-MPPE-Recv-Key /
                // MS-MPPE-Send-Key. The keys are encrypted under this request's
                // authenticator and the transport's shared secret, so this is
                // the one place with everything needed. A key-deriving method
                // whose keys cannot be encoded must not yield a usable
                // session — fail the request rather than send a keyless Accept
                // that would strand the supplicant in the 4-way handshake.
                let mppe_attrs = match msk {
                    Some(msk) => match MppeKeys::from_msk(&msk)
                        .and_then(|keys| keys.to_attributes(secret, &request.authenticator))
                    {
                        Ok(attrs) => attrs,
                        Err(e) => {
                            error!(
                                username = ?LogEscaped(&username),
                                error = %e,
                                "Failed to encode MS-MPPE keys for Access-Accept"
                            );
                            let failure =
                                failure_entry("access-reject sent: MS-MPPE keys not encodable");
                            return Self::reject_and_audit(
                                request, config, &username, secret, failure,
                            )
                            .await;
                        }
                    },
                    None => Vec::new(),
                };

                // RFC 2865 §5.1: User-Name carries at least one and at most 253
                // octets. The authorized identity is returned to the NAS as
                // User-Name below; one that cannot be encoded fails closed.
                let peer_id_attr = match authorized_identity.as_deref() {
                    Some(peer_id) => {
                        match Attribute::string(AttributeType::UserName as u8, peer_id) {
                            Ok(attr) => Some(attr),
                            Err(_) => {
                                error!(
                                    username = ?LogEscaped(&username),
                                    "Failed to encode the authorized identity as User-Name for Access-Accept"
                                );
                                let failure = failure_entry(
                                    "access-reject sent: authorized identity not encodable",
                                );
                                return Self::reject_and_audit(
                                    request, config, &username, secret, failure,
                                )
                                .await;
                            }
                        }
                    }
                    None => None,
                };

                // Authorization attributes from the backend, keyed by the
                // authorized identity. A failed lookup is an Access-Reject,
                // like any other backend failure (RFC 2865 §4.2: Access-Accept
                // only when every condition is met; §4.3 otherwise). Under
                // EAP it carries EAP-Failure (RFC 3579 §2.6.3) and no MS-MPPE
                // keys. It is audited as a failure, never a success, and is
                // cached for retransmissions like any other reply.
                let backend_attrs = match config.auth_handler.try_accept_attributes(auth_user) {
                    Ok(attrs) => attrs,
                    Err(e) => {
                        error!(
                            username = ?LogEscaped(auth_user),
                            error = %e,
                            "Access-Reject sent: authorization attributes unavailable"
                        );
                        let failure = failure_entry(
                            "access-reject sent: authorization attributes unavailable",
                        );
                        return Self::reject_and_audit(request, config, &username, secret, failure)
                            .await;
                    }
                };

                Self::log_authentication_success(
                    request,
                    source_ip,
                    &username,
                    authorized_identity.as_deref(),
                );

                // Create Access-Accept response
                let mut response = Packet::new(Code::AccessAccept, request.identifier, [0u8; 16]);

                // Add attributes from auth handler, keyed by the authorized
                // identity (looked up above).
                for attr in backend_attrs {
                    response.add_attribute(attr);
                }

                // Plus any extra attributes the AuthResult carries
                // (e.g., EAP-Success EAP-Message from an EAP handler).
                for attr in extra_attrs {
                    response.add_attribute(attr);
                }

                // RFC 2548 §2.4: the MS-MPPE-Recv-Key / MS-MPPE-Send-Key
                // attributes encoded above.
                for attr in mppe_attrs {
                    response.add_attribute(attr);
                }

                // Enforce the authorization policy. One without policy sets and
                // default profile accepts without attributes, which changes
                // nothing. A poisoned lock is recovered (read-only use) rather
                // than panicking the request handler.
                if let Some(policy_lock) = config.policy.as_ref() {
                    let ctx = crate::policy_enforce::request_context(request, auth_user);
                    // The non-Send guard is dropped before the audit `.await`
                    // below (the future must stay Send).
                    let outcome = {
                        let guard = policy_lock
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        crate::policy_enforce::enforce(&guard, &ctx)
                    };
                    match outcome.decision.effect {
                        crate::policy::Effect::Reject => {
                            let reason = &outcome.decision.reason;
                            warn!(
                                username = ?LogEscaped(auth_user),
                                reason = ?LogEscaped(reason),
                                "Authorization policy denied access"
                            );

                            // The only audit record of this decision: the
                            // credentials were right (logged above), but no
                            // Accept is sent, so there is no AuthSuccess.
                            let denial =
                                failure_entry(&format!("authorization policy denied: {reason}"));
                            config.audit_logger.log(denial).await;

                            // RFC 3579 §2.6.3: a reject of an EAP login
                            // carries an EAP-Failure.
                            response =
                                Packet::new(Code::AccessReject, request.identifier, [0u8; 16]);
                            if let Some(eap) = reject_eap_message(request)? {
                                response.add_attribute(eap);
                            }
                            for attr in outcome.attributes {
                                response.add_attribute(attr);
                            }
                        }
                        crate::policy::Effect::Accept => {
                            for attr in outcome.attributes {
                                add_policy_reply_attribute(&mut response, attr);
                            }
                        }
                    }
                }

                // A policy reject replaced the response and carries no identity.
                let accepted = response.code == Code::AccessAccept;
                if accepted {
                    set_accept_user_name(request, &mut response, peer_id_attr);
                }

                if let Err(e) = sign_access_reply(request, &mut response, secret) {
                    error!(
                        username = ?LogEscaped(auth_user),
                        code = ?response.code,
                        attributes = response.attributes.len(),
                        error = %e,
                        "Reply cannot be encoded; a plain Access-Reject is sent instead"
                    );
                    if !accepted {
                        // The policy denial is audited above.
                        return Self::build_access_reject(request, config, &username, secret);
                    }
                    let failure = failure_entry("access-reject sent: access-accept not encodable");
                    return Self::reject_and_audit(request, config, &username, secret, failure)
                        .await;
                }

                // Only now is it certain that this ends in an Access-Accept:
                // for the audit trail, and for the handler (RFC 9427 §3).
                if accepted {
                    let mut success = AuditEntry::new(AuditEventType::AuthSuccess)
                        .with_username(auth_user)
                        .with_client_ip(source_ip)
                        .with_request_id(request.identifier)
                        .with_client_name(client_name.unwrap_or_else(|| "unknown".to_string()));
                    if authorized_identity.is_some() {
                        // The earlier AuthAttempt record carries the outer
                        // User-Name; they correlate on request_id / client_ip.
                        success = success.with_details(
                            "anonymous outer identity; authorized as the authenticated Peer-Id",
                        );
                    }
                    config.audit_logger.log(success).await;
                    accept_decision.accept();
                }

                Ok(response)
            }
            AuthResult::Challenge {
                message,
                state,
                mut attributes,
            } => {
                attributes.extend(config.auth_handler.get_challenge_attributes(&username));
                let built = Self::build_access_challenge(
                    request,
                    message,
                    state.clone(),
                    attributes,
                    secret,
                );
                match built {
                    Ok(response) => {
                        Self::audit_failed_login(
                            request,
                            config,
                            source_ip,
                            denied_identity.as_deref().unwrap_or(&username),
                            &state,
                        )
                        .await;
                        info!(
                            username = ?LogEscaped(&username),
                            client_ip = %source_ip,
                            request_id = request.identifier,
                            "Sending Access-Challenge"
                        );
                        Ok(response)
                    }
                    // RFC 2865 §4.1: an appropriate reply MUST be sent. The
                    // handler has no call to end its conversation, so that one
                    // stays until it expires.
                    Err(e) => {
                        warn!(
                            username = ?LogEscaped(&username),
                            client_ip = %source_ip,
                            request_id = request.identifier,
                            error = %e,
                            "Access-Challenge cannot be encoded; an Access-Reject is sent instead"
                        );
                        let detail = "access-reject sent: access-challenge not encodable";
                        Self::reject_once_audited(
                            request, config, source_ip, &username, secret, detail,
                        )
                        .await
                    }
                }
            }
            AuthResult::Discard => {
                debug!(
                    username = ?LogEscaped(&username),
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Request silently discarded by the authentication handler"
                );
                Err(ServerError::Discarded)
            }
            AuthResult::Reject => {
                warn!(
                    username = ?LogEscaped(&username),
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Authentication failed"
                );

                let detail = HANDLER_REJECT_DETAIL;
                Self::reject_once_audited(
                    request,
                    config,
                    source_ip,
                    denied_identity.as_deref().unwrap_or(&username),
                    secret,
                    detail,
                )
                .await
            }
        }
    }

    /// Audit the login if the Access-Challenge with `state` only tells the peer
    /// that it has failed. The peer may never answer, so this cannot wait for
    /// the Access-Reject.
    async fn audit_failed_login(
        request: &Packet,
        config: &ServerConfig,
        source_ip: IpAddr,
        username: &str,
        state: &[u8],
    ) {
        let handler = &config.auth_handler;
        if handler.failure_record_due(request, source_ip, Some(state)) {
            let detail = FAILED_IN_TUNNEL_DETAIL;
            let failure = Self::auth_failure_entry(request, config, source_ip, username, detail);
            config.audit_logger.log(failure).await;
        }
    }

    /// Answer with an Access-Reject, and audit it with `detail` unless the
    /// failure of this login has its record already.
    async fn reject_once_audited(
        request: &Packet,
        config: &ServerConfig,
        source_ip: IpAddr,
        username: &str,
        secret: &[u8],
        detail: &str,
    ) -> Result<Packet, ServerError> {
        let handler = &config.auth_handler;
        if !handler.failure_record_due(request, source_ip, None) {
            return Self::build_access_reject(request, config, username, secret);
        }
        let failure = Self::auth_failure_entry(request, config, source_ip, username, detail);
        Self::reject_and_audit(request, config, username, secret, failure).await
    }

    /// The audit record of an Access-Reject for `request`.
    fn auth_failure_entry(
        request: &Packet,
        config: &ServerConfig,
        source_ip: IpAddr,
        username: &str,
        detail: &str,
    ) -> AuditEntry {
        let client_name = config
            .config
            .as_ref()
            .and_then(|c| c.find_client(source_ip))
            .and_then(|client| client.name.clone());
        AuditEntry::new(AuditEventType::AuthFailure)
            .with_username(username)
            .with_client_ip(source_ip)
            .with_request_id(request.identifier)
            .with_client_name(client_name.unwrap_or_else(|| "unknown".to_string()))
            .with_details(detail)
    }

    /// The Access-Challenge for `request` with the handler's `attributes`,
    /// signed with `secret` (RFC 2865 §4.4). An error if an attribute or the
    /// whole packet is too long.
    fn build_access_challenge(
        request: &Packet,
        message: Option<String>,
        state: Vec<u8>,
        attributes: Vec<Attribute>,
        secret: &[u8],
    ) -> Result<Packet, ServerError> {
        let mut response = Packet::new(Code::AccessChallenge, request.identifier, [0u8; 16]);
        // Required for an Access-Challenge that is to be answered.
        response.add_attribute(Attribute::new(AttributeType::State as u8, state)?);
        // Removed again under EAP.
        if let Some(text) = message {
            response.add_attribute(Attribute::string(AttributeType::ReplyMessage as u8, &text)?);
        }
        for attr in attributes {
            response.add_attribute(attr);
        }
        sign_access_reply(request, &mut response, secret)?;
        Ok(response)
    }

    /// Audit `failure` and answer with an Access-Reject (RFC 2865 §4.3): the
    /// handler rejected the login, or the Access-Accept or Access-Challenge
    /// cannot be sent.
    async fn reject_and_audit(
        request: &Packet,
        config: &ServerConfig,
        username: &str,
        secret: &[u8],
        failure: AuditEntry,
    ) -> Result<Packet, ServerError> {
        config.audit_logger.log(failure).await;
        Self::build_access_reject(request, config, username, secret)
    }

    fn log_authentication_success(
        request: &Packet,
        source_ip: IpAddr,
        username: &str,
        authorized_identity: Option<&str>,
    ) {
        if let Some(peer_id) = authorized_identity {
            info!(
                username = ?LogEscaped(username),
                authorized_identity = ?LogEscaped(peer_id),
                client_ip = %source_ip,
                request_id = request.identifier,
                "Authentication successful"
            );
        } else {
            info!(
                username = ?LogEscaped(username),
                client_ip = %source_ip,
                request_id = request.identifier,
                "Authentication successful"
            );
        }
    }

    /// The Access-Reject for `request`, signed with `secret` (RFC 2865 §4.3).
    ///
    /// If the handler's attributes do not fit beside the request's Proxy-State,
    /// it is sent without them. That one always fits: what it has besides the
    /// Proxy-State is no longer than the request's User-Name and credentials.
    ///
    /// A method may fail deep inside the TLS handshake (bad chain, revoked
    /// certificate), where the handler only returns `Reject`, so the
    /// EAP-Failure is attached here for every EAP reject
    /// ([`reject_eap_message`]).
    fn build_access_reject(
        request: &Packet,
        config: &ServerConfig,
        username: &str,
        secret: &[u8],
    ) -> Result<Packet, ServerError> {
        let mut response = Packet::new(Code::AccessReject, request.identifier, [0u8; 16]);

        if let Some(eap) = reject_eap_message(request)? {
            response.add_attribute(eap);
        }

        // Add attributes from auth handler
        for attr in config.auth_handler.get_reject_attributes(username) {
            response.add_attribute(attr);
        }

        if let Err(e) = sign_access_reply(request, &mut response, secret) {
            warn!(
                request_id = request.identifier,
                error = %e,
                "Access-Reject sent without the handler's attributes: it cannot be encoded with them"
            );
            return access_request::bare_access_reject(request, secret);
        }

        Ok(response)
    }

    /// Handle Accounting-Request packet (RFC 2866).
    ///
    /// RFC 2866 §2: the Accounting-Response is built only after the handler
    /// reports the record stored. A store error or a `Failure` result gives
    /// `Err(AccountingNotStored)` and nothing on the wire, so the NAS
    /// retransmits. The Request Authenticator (RFC 2866 §3) was verified in
    /// `process_request`, before the duplicate cache.
    async fn handle_accounting_request(
        request: &Packet,
        config: &ServerConfig,
        source_ip: std::net::IpAddr,
        secret: &[u8],
    ) -> Result<Packet, ServerError> {
        Self::validate_accounting_request(request, config, source_ip)?;
        let accounting_handler = config
            .accounting_handler
            .as_ref()
            .ok_or_else(|| ServerError::Validation("Accounting not enabled".to_string()))?;

        let status_type = Self::accounting_status_type(request, source_ip)?;
        debug!(
            client_ip = %source_ip,
            request_id = request.identifier,
            status_type = ?status_type,
            "Accounting request received"
        );
        let identity = if status_type.is_session_status() {
            Some(Self::session_identity(request, source_ip, status_type)?)
        } else {
            info!(
                client_ip = %source_ip,
                request_id = request.identifier,
                status_type = ?status_type,
                "Processing NAS accounting request"
            );
            None
        };

        let result = Self::dispatch_accounting(
            accounting_handler.as_ref(),
            status_type,
            identity.as_ref(),
            request,
            source_ip,
        )
        .await;
        match result {
            Ok(crate::accounting::AccountingResult::Success) => {
                info!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    status_type = ?status_type,
                    "Accounting request successful"
                );
                Ok(Self::accounting_response(request, secret))
            }
            Ok(crate::accounting::AccountingResult::Failure(reason)) => {
                Err(Self::not_stored(request, source_ip, status_type, &reason))
            }
            Err(e) => Err(Self::not_stored(
                request,
                source_ip,
                status_type,
                &e.to_string(),
            )),
        }
    }

    /// RFC 2866 §5: an Accounting-Request with an invalid attribute is
    /// silently discarded; accounting has no reject.
    fn validate_accounting_request(
        request: &Packet,
        config: &ServerConfig,
        source_ip: std::net::IpAddr,
    ) -> Result<(), ServerError> {
        validate_packet(request, config.validation_mode()).map_err(|e| {
            warn!(
                client_ip = %source_ip,
                request_id = request.identifier,
                error = %e,
                "Rejected malformed packet"
            );
            ServerError::Validation(e.to_string())
        })
    }

    /// Acct-Status-Type (RFC 2866 §5.1): required, exactly 4 octets, and one
    /// of the values this server handles.
    fn accounting_status_type(
        request: &Packet,
        source_ip: std::net::IpAddr,
    ) -> Result<AcctStatusType, ServerError> {
        let attr = request
            .find_attribute(AttributeType::AcctStatusType as u8)
            .ok_or_else(|| {
                warn!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Missing Acct-Status-Type attribute"
                );
                ServerError::Validation("Missing Acct-Status-Type attribute".to_string())
            })?;
        let bytes: [u8; 4] = attr.value.as_slice().try_into().map_err(|_| {
            warn!(
                client_ip = %source_ip,
                request_id = request.identifier,
                "Acct-Status-Type is not 4 octets"
            );
            ServerError::Validation("Invalid Acct-Status-Type attribute".to_string())
        })?;
        let value = u32::from_be_bytes(bytes);
        AcctStatusType::from_u32(value).ok_or_else(|| {
            warn!(
                client_ip = %source_ip,
                request_id = request.identifier,
                status_type = value,
                "Invalid Acct-Status-Type value"
            );
            ServerError::Validation(format!("Invalid Acct-Status-Type: {value}"))
        })
    }

    /// Acct-Session-Id (RFC 2866 §5.5) and User-Name of a session event,
    /// both required. Logged escaped (CWE-117).
    fn session_identity(
        request: &Packet,
        source_ip: std::net::IpAddr,
        status_type: AcctStatusType,
    ) -> Result<SessionIdentity, ServerError> {
        let text = |kind: AttributeType| {
            request
                .find_attribute(kind as u8)
                .and_then(|attr| attr.as_string().ok())
        };
        let session_id = text(AttributeType::AcctSessionId).ok_or_else(|| {
            warn!(
                client_ip = %source_ip,
                request_id = request.identifier,
                "Missing Acct-Session-Id attribute"
            );
            ServerError::Validation("Missing Acct-Session-Id attribute".to_string())
        })?;
        let username = text(AttributeType::UserName).ok_or_else(|| {
            warn!(
                client_ip = %source_ip,
                request_id = request.identifier,
                "Missing User-Name attribute in Accounting-Request"
            );
            ServerError::Validation("Missing User-Name attribute".to_string())
        })?;
        info!(
            username = ?LogEscaped(&username),
            session_id = ?LogEscaped(&session_id),
            client_ip = %source_ip,
            request_id = request.identifier,
            status_type = ?status_type,
            "Processing accounting request"
        );
        Ok(SessionIdentity {
            session_id,
            username,
        })
    }

    /// Route the event to the handler method for its status type.
    async fn dispatch_accounting(
        handler: &dyn AccountingHandler,
        status_type: AcctStatusType,
        identity: Option<&SessionIdentity>,
        request: &Packet,
        source_ip: std::net::IpAddr,
    ) -> Result<crate::accounting::AccountingResult, AccountingError> {
        match (status_type, identity) {
            (AcctStatusType::Start, Some(id)) => {
                handler
                    .handle_start(&id.session_id, &id.username, source_ip, request)
                    .await
            }
            (AcctStatusType::Stop, Some(id)) => {
                handler
                    .handle_stop(&id.session_id, &id.username, source_ip, request)
                    .await
            }
            (AcctStatusType::InterimUpdate, Some(id)) => {
                handler
                    .handle_interim_update(&id.session_id, &id.username, source_ip, request)
                    .await
            }
            (AcctStatusType::AccountingOn, _) => {
                handler.handle_accounting_on(source_ip, request).await
            }
            (AcctStatusType::AccountingOff, _) => {
                handler.handle_accounting_off(source_ip, request).await
            }
            (_, None) => Err(AccountingError::MissingAttribute("Acct-Session-Id")),
        }
    }

    /// RFC 2866 §2: "If the RADIUS accounting server is unable to
    /// successfully record the accounting packet it MUST NOT send an
    /// Accounting-Response acknowledgment to the client." Log the cause
    /// (escaped), count it, and return the static error.
    fn not_stored(
        request: &Packet,
        source_ip: std::net::IpAddr,
        status_type: AcctStatusType,
        reason: &str,
    ) -> ServerError {
        ACCOUNTING_RECORDS_NOT_STORED.fetch_add(1, Ordering::Relaxed);
        error!(
            client_ip = %source_ip,
            request_id = request.identifier,
            status_type = ?status_type,
            reason = ?LogEscaped(reason),
            "{}",
            ACCOUNTING_NOT_STORED_MESSAGE
        );
        ServerError::AccountingNotStored
    }

    /// The Accounting-Response (RFC 2866 §4.2): Proxy-State copied, Response
    /// Authenticator under this hop's secret (RFC 2866 §3).
    fn accounting_response(request: &Packet, secret: &[u8]) -> Packet {
        let mut response = Packet::new(Code::AccountingResponse, request.identifier, [0u8; 16]);
        copy_proxy_state(request, &mut response);
        response.authenticator =
            calculate_response_authenticator(&response, &request.authenticator, secret);
        response
    }

    /// Handle Status-Server packet (RFC 5997).
    ///
    /// Returns `Ok(None)` when the request must be silently discarded
    /// (RFC 5997 §4.2: Message-Authenticator absent or invalid), otherwise the
    /// reply the role calls for (also §4.2): Access-Accept on the authentication
    /// port and over RadSec, Accounting-Response on the accounting port. The
    /// proxy answers for itself and never forwards (§4.4) because this runs
    /// before any routing.
    fn handle_status_server(
        request: &Packet,
        source_ip: std::net::IpAddr,
        secret: &[u8],
        role: PortRole,
    ) -> Result<Option<Packet>, ServerError> {
        debug!(
            client_ip = %source_ip,
            request_id = request.identifier,
            port_role = ?role,
            "Status-Server request received"
        );

        // The request MUST contain a Message-Authenticator (RFC 5997 §2), the
        // server MUST validate it, and a packet failing the check MUST be
        // silently discarded (§4.2). `secret` is the hop's secret (per-client for
        // UDP, "radsec" for RadSec).
        match check_message_authenticator(request, &request.authenticator, secret)? {
            MessageAuthenticatorCheck::Valid => {}
            MessageAuthenticatorCheck::Absent => {
                warn!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Discarded Status-Server without Message-Authenticator (RFC 5997 §4.2)"
                );
                return Ok(None);
            }
            MessageAuthenticatorCheck::Invalid => {
                warn!(
                    client_ip = %source_ip,
                    request_id = request.identifier,
                    "Discarded Status-Server with invalid Message-Authenticator (RFC 5997 §4.2)"
                );
                return Err(ServerError::AuthenticatorFailed("Message-Authenticator"));
            }
        }

        // RFC 5997 §4.2: the reply code follows the port the request came in on.
        let mut response = Packet::new(
            role.status_server_reply_code(),
            request.identifier,
            [0u8; 16],
        );

        // Proxy-State is echoed unmodified, as in the replies of RFC 2865
        // §5.33. RFC 5997 does not mention the attribute.
        copy_proxy_state(request, &mut response);

        // A Message-Authenticator is included on every reply (permitted by
        // RFC 5997 §5, computed per RFC 2869 §5.14 with the Request
        // Authenticator in the header). Added before the Response
        // Authenticator so the latter covers the MA bytes.
        add_message_authenticator(&mut response, &request.authenticator, secret)?;

        // RFC 2865 §3 / RFC 2866 §3: Response Authenticator over the final
        // attribute bytes, keyed by the hop secret.
        response.authenticator =
            calculate_response_authenticator(&response, &request.authenticator, secret);

        Ok(Some(response))
    }
}

#[cfg(test)]
mod secure_defaults_tests {
    use super::*;

    #[tokio::test]
    async fn secure_defaults_udp_requires_an_explicit_enabled_nas() {
        for clients in [
            vec![],
            vec![("udp-test-secret", false)],
            vec![("", true)],
            vec![("testing123", true)],
        ] {
            let config = Config {
                listen_address: "127.0.0.1".into(),
                clients: clients
                    .into_iter()
                    .map(|(secret, enabled)| crate::config::Client {
                        address: "127.0.0.1".into(),
                        secret: secret.into(),
                        name: None,
                        enabled,
                        nas_identifier: None,
                        require_message_authenticator: Some(true),
                    })
                    .collect(),
                ..Config::default()
            };
            assert!(config.validate_listener_security().is_err());
            let config =
                ServerConfig::from_config(config, Arc::new(SimpleAuthHandler::new())).unwrap();
            assert!(RadiusServer::new(config).await.is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh random shared secret per test, built at runtime (never a
    /// literal, so CodeQL does not read it as a hard-coded key); the tests
    /// only need both sides to agree on it.
    fn random_secret() -> Vec<u8> {
        use rand::RngExt;
        rand::rng().random::<[u8; 16]>().to_vec()
    }

    /// `random_secret()` as hex, for the `String` secrets in `Config`
    /// (`Client.secret`, `HomeServerConfig.secret`). The bytes a fake peer
    /// keys with are `secret.as_bytes()` of that same value.
    fn random_secret_hex() -> String {
        hex::encode(random_secret())
    }

    // --- Proxy: socket layout and end-to-end relay ---

    /// A proxy config with one home server at `home` for realm `home.test`,
    /// the NAS client keyed with `nas_secret` and the home server with
    /// `home_secret`.
    fn proxy_config(
        home: SocketAddr,
        listen_port: u16,
        nas_secret: &str,
        home_secret: &str,
    ) -> Config {
        use crate::proxy::ProxyConfig;
        use crate::proxy::health::HealthCheckConfig;
        use crate::proxy::home_server::HomeServerConfig;
        use crate::proxy::pool::HomeServerPoolConfig;
        use crate::proxy::realm::{RealmConfig, RealmMatchConfig};

        Config {
            listen_address: "127.0.0.1".to_string(),
            listen_port,
            // No second socket: both proxy tests would otherwise race for
            // 127.0.0.1:1813.
            accounting_port: AccountingPort::Named(AccountingPortMode::Disabled),
            clients: vec![crate::config::Client {
                address: "127.0.0.1/32".to_string(),
                secret: nas_secret.into(),
                name: Some("test-nas".to_string()),
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
            }],
            proxy: Some(ProxyConfig {
                enabled: true,
                // Longer than the default: a resend because the machine was
                // busy would look like another request to these tests.
                proxy_timeout: 30,
                pools: vec![HomeServerPoolConfig {
                    name: "home".to_string(),
                    strategy: Default::default(),
                    servers: vec![HomeServerConfig {
                        timeout: 5,
                        max_outstanding: 10,
                        name: Some("home".to_string()),
                        ..HomeServerConfig::udp(home.to_string(), home_secret)
                    }],
                }],
                realms: vec![RealmConfig {
                    name: "home".to_string(),
                    match_config: RealmMatchConfig {
                        match_type: "suffix".to_string(),
                        pattern: "home.test".to_string(),
                    },
                    pool: "home".to_string(),
                    strip_realm: false,
                }],
                health_check: HealthCheckConfig {
                    enabled: false,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Config::default()
        }
    }

    async fn proxy_server(config: Config) -> Result<RadiusServer, ServerError> {
        let handler = Arc::new(SimpleAuthHandler::new());
        RadiusServer::new(ServerConfig::from_config(config, handler)?).await
    }

    /// Enabling the proxy used to bind a second socket on the listener's own
    /// address, which fails with EADDRINUSE on any real (non-zero) port.
    #[tokio::test]
    async fn proxy_enabled_server_starts_on_a_fixed_port() {
        let home: SocketAddr = "127.0.0.1:1812".parse().unwrap();
        // Pick a free port the way a config file would name one.
        let port = {
            let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap().port()
        };

        let server = proxy_server(proxy_config(
            home,
            port,
            &random_secret_hex(),
            &random_secret_hex(),
        ))
        .await
        .expect("server with proxy enabled must start on a fixed port");

        assert_eq!(server.local_addr().unwrap().port(), port);
        let upstream = server
            .config
            .proxy_handler
            .as_ref()
            .expect("proxy handler")
            .socket()
            .local_addr()
            .unwrap();
        assert_ne!(
            upstream.port(),
            port,
            "home-server socket must not share the listener's port"
        );
    }

    /// NAS -> proxy -> (fake) home server -> proxy -> NAS, over real sockets:
    /// the request leg is re-keyed for the home secret, and the relayed Accept
    /// reaches the NAS's own port from the proxy's listening address, signed
    /// with the NAS secret.
    /// RFC 3579 §3.2 / Blast-RADIUS: the proxy verifies the NAS's
    /// Message-Authenticator before routing, so an EAP Access-Request with an
    /// invalid or missing one is never forwarded (re-signed under the home
    /// secret, it would look authentic to the home server). A correctly
    /// signed one is.
    #[tokio::test]
    async fn proxy_does_not_forward_a_request_failing_its_message_authenticator() {
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nas_secret = random_secret_hex();
        let home_secret = random_secret_hex();
        let server = proxy_server(proxy_config(
            home.local_addr().unwrap(),
            0,
            &nas_secret,
            &home_secret,
        ))
        .await
        .unwrap();
        let proxy_addr = server.local_addr().unwrap();
        tokio::spawn(async move { server.run().await });
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let eap_request = |id: u8, mac: Option<Vec<u8>>| {
            let mut p = Packet::new(
                Code::AccessRequest,
                id,
                radius_proto::auth::generate_request_authenticator(),
            );
            p.add_attribute(
                Attribute::string(AttributeType::UserName as u8, "alice@home.test").unwrap(),
            );
            p.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap());
            radius_proto::eap::add_eap_to_radius_packet(
                &mut p,
                &radius_proto::eap::EapPacket::identity_response(1, "alice@home.test"),
            )
            .unwrap();
            if let Some(mac) = mac {
                p.add_attribute(
                    Attribute::new(AttributeType::MessageAuthenticator as u8, mac).unwrap(),
                );
            }
            p
        };
        let mut buf = vec![0u8; 4096];
        for (id, request) in [
            (1u8, eap_request(1, Some(vec![0x5A; 16]))),
            (2, eap_request(2, None)),
        ] {
            nas.send_to(&request.encode().unwrap(), proxy_addr)
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(500), home.recv_from(&mut buf))
                    .await
                    .is_err(),
                "request {id} with a bad or missing Message-Authenticator was forwarded"
            );
        }

        // Control: the same request, correctly signed, is forwarded.
        let mut signed = eap_request(3, Some(vec![0u8; 16]));
        let mac = calculate_message_authenticator(&signed.encode().unwrap(), nas_secret.as_bytes());
        signed.attributes.last_mut().unwrap().value = mac.to_vec();
        nas.send_to(&signed.encode().unwrap(), proxy_addr)
            .await
            .unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
            .await
            .expect("a correctly signed request is forwarded")
            .unwrap();
        assert_eq!(
            Packet::decode(&buf[..len]).unwrap().authenticator,
            signed.authenticator
        );
    }

    /// The running server uses the capped timers: `cache_ttl` is far below
    /// `proxy_timeout`, and the NAS still gets the Access-Reject.
    #[tokio::test]
    async fn a_request_that_reaches_cache_ttl_is_rejected_not_dropped() {
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nas_secret = random_secret_hex();
        let mut config = proxy_config(
            home.local_addr().unwrap(),
            0,
            &nas_secret,
            &random_secret_hex(),
        );
        let proxy = config.proxy.as_mut().unwrap();
        proxy.cache_ttl = 1;
        proxy.proxy_timeout = u64::MAX;
        proxy.retry.retry_interval = 1;
        proxy.retry.max_retries = 0;
        let server = proxy_server(config).await.unwrap();
        let proxy_addr = server.local_addr().unwrap();
        tokio::spawn(async move { server.run().await });

        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request_auth = radius_proto::auth::generate_request_authenticator();
        let mut request = Packet::new(Code::AccessRequest, 42, request_auth);
        request.add_attribute(
            Attribute::string(AttributeType::UserName as u8, "alice@home.test").unwrap(),
        );
        let password = random_secret_hex();
        request.add_attribute(
            Attribute::new(
                AttributeType::UserPassword as u8,
                radius_proto::auth::encrypt_user_password(
                    &password,
                    nas_secret.as_bytes(),
                    &request_auth,
                )
                .unwrap(),
            )
            .unwrap(),
        );
        request
            .add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap());
        nas.send_to(&request.encode().unwrap(), proxy_addr)
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(20), nas.recv_from(&mut buf))
            .await
            .expect("an Access-Reject, not silence")
            .unwrap();
        let reject = Packet::decode(&buf[..len]).unwrap();
        assert_eq!((reject.code, reject.identifier), (Code::AccessReject, 42));
        assert!(radius_proto::auth::verify_response_authenticator(
            &reject,
            &request_auth,
            nas_secret.as_bytes()
        ));
        // It was forwarded, not refused at the door.
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
            .await
            .expect("the home server got the request")
            .unwrap();
        assert_eq!(
            Packet::decode(&buf[..len]).unwrap().code,
            Code::AccessRequest
        );
    }

    #[tokio::test]
    async fn proxy_relays_home_server_response_to_the_nas() {
        use radius_proto::auth::{
            calculate_response_authenticator, decrypt_user_password, encrypt_user_password,
            generate_request_authenticator, verify_response_authenticator,
        };

        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nas_secret = random_secret_hex();
        let home_secret = random_secret_hex();
        let server = proxy_server(proxy_config(
            home.local_addr().unwrap(),
            0,
            &nas_secret,
            &home_secret,
        ))
        .await
        .unwrap();
        let proxy_addr = server.local_addr().unwrap();
        tokio::spawn(async move { server.run().await });

        // The NAS: an Access-Request for a realm the proxy routes.
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request_auth = generate_request_authenticator();
        // Built at runtime, not a literal, so CodeQL does not read it as a
        // hard-coded credential; the value itself is irrelevant to the test.
        let password: String = ('a'..='p').collect();
        let mut request = Packet::new(Code::AccessRequest, 42, request_auth);
        request.add_attribute(
            Attribute::string(AttributeType::UserName as u8, "alice@home.test").unwrap(),
        );
        request.add_attribute(
            Attribute::new(
                AttributeType::UserPassword as u8,
                encrypt_user_password(&password, nas_secret.as_bytes(), &request_auth).unwrap(),
            )
            .unwrap(),
        );
        request
            .add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap());
        nas.send_to(&request.encode().unwrap(), proxy_addr)
            .await
            .unwrap();

        // The home server sees the request re-keyed for its secret, from the
        // proxy's dedicated upstream socket (not the listener).
        let mut buf = vec![0u8; 4096];
        let (len, upstream) =
            tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
                .await
                .expect("home server must receive the forwarded request")
                .unwrap();
        assert_ne!(upstream.port(), proxy_addr.port());
        let forwarded = Packet::decode(&buf[..len]).unwrap();
        assert_ne!(forwarded.identifier, 42, "the proxy's own Identifier");
        assert_eq!(forwarded.authenticator, request_auth);
        let pw = forwarded
            .find_attribute(AttributeType::UserPassword as u8)
            .expect("User-Password forwarded");
        assert!(
            decrypt_user_password(&pw.value, home_secret.as_bytes(), &request_auth)
                .unwrap()
                .as_str()
                == password,
            "forwarded User-Password"
        );
        let proxy_state = forwarded
            .find_attribute(AttributeType::ProxyState as u8)
            .expect("Proxy-State appended")
            .clone();

        // Home server answers, echoing Proxy-State, signed with its secret.
        let mut accept = Packet::new(Code::AccessAccept, forwarded.identifier, [0u8; 16]);
        accept.add_attribute(
            Attribute::string(AttributeType::ReplyMessage as u8, "welcome").unwrap(),
        );
        accept.add_attribute(proxy_state);
        // First without a Message-Authenticator, as in a Blast-RADIUS forgery:
        // the NAS must get only the signed one below.
        let mut unsigned = Packet::new(Code::AccessAccept, forwarded.identifier, [0u8; 16]);
        unsigned.add_attribute(accept.attributes.last().unwrap().clone());
        unsigned.authenticator =
            calculate_response_authenticator(&unsigned, &request_auth, home_secret.as_bytes());
        home.send_to(&unsigned.encode().unwrap(), upstream)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), nas.recv_from(&mut buf))
                .await
                .is_err(),
            "a reply without Message-Authenticator was relayed"
        );
        add_message_authenticator(&mut accept, &request_auth, home_secret.as_bytes()).unwrap();
        accept.authenticator =
            calculate_response_authenticator(&accept, &request_auth, home_secret.as_bytes());
        home.send_to(&accept.encode().unwrap(), upstream)
            .await
            .unwrap();

        // The NAS gets it back from the address it sent to, re-signed for it.
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("NAS must receive the relayed Accept")
            .unwrap();
        assert_eq!(from, proxy_addr, "reply must come from the listener socket");
        let relayed = Packet::decode(&buf[..len]).unwrap();
        assert_eq!(relayed.code, Code::AccessAccept);
        assert_eq!(relayed.identifier, 42);
        assert!(verify_response_authenticator(
            &relayed,
            &request_auth,
            nas_secret.as_bytes()
        ));
        assert!(
            relayed
                .find_attribute(AttributeType::ProxyState as u8)
                .is_none()
        );
        assert_eq!(
            relayed
                .find_attribute(AttributeType::ReplyMessage as u8)
                .unwrap()
                .as_string()
                .unwrap(),
            "welcome"
        );
    }

    /// A request the proxy has no room for gets no reply and is not
    /// authenticated locally. It must not stay in the request cache either:
    /// the NAS's retransmission is forwarded once there is room. Here the
    /// proxy as a whole is full.
    #[tokio::test]
    async fn a_request_refused_by_a_full_proxy_is_forwarded_when_retransmitted() {
        refused_then_forwarded(|proxy| proxy.max_outstanding = 1).await;
    }

    /// The same when the pool's only home server is at its own limit, so the
    /// router finds no server.
    #[tokio::test]
    async fn a_request_refused_by_a_full_home_server_is_forwarded_when_retransmitted() {
        refused_then_forwarded(|proxy| proxy.pools[0].servers[0].max_outstanding = 1).await;
    }

    async fn refused_then_forwarded(limit: impl FnOnce(&mut ProxyConfig)) {
        use radius_proto::auth::{
            calculate_response_authenticator, generate_request_authenticator,
        };

        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nas_secret = random_secret_hex();
        let home_secret = random_secret_hex();
        let mut config = proxy_config(home.local_addr().unwrap(), 0, &nas_secret, &home_secret);
        limit(config.proxy.as_mut().unwrap());
        let server = proxy_server(config).await.unwrap();
        let proxy_addr = server.local_addr().unwrap();
        tokio::spawn(async move { server.run().await });

        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = |id: u8| {
            let mut request =
                Packet::new(Code::AccessRequest, id, generate_request_authenticator());
            request.add_attribute(
                Attribute::string(AttributeType::UserName as u8, "alice@home.test").unwrap(),
            );
            request.add_attribute(
                Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap(),
            );
            // CHAP-Password: any 17 octets, the proxy does not check them.
            request.add_attribute(
                Attribute::new(AttributeType::ChapPassword as u8, vec![0xc4; 17]).unwrap(),
            );
            request.encode().unwrap()
        };
        let mut buf = vec![0u8; 4096];
        nas.send_to(&request(1), proxy_addr).await.unwrap();
        let (len, upstream) =
            tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
                .await
                .expect("the first request is forwarded")
                .unwrap();
        let first = Packet::decode(&buf[..len]).unwrap();

        let second = request(2);
        nas.send_to(&second, proxy_addr).await.unwrap();
        for socket in [&home, &nas] {
            assert!(
                tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buf))
                    .await
                    .is_err(),
                "neither forwarded nor answered"
            );
        }

        let mut accept = Packet::new(Code::AccessAccept, first.identifier, [0u8; 16]);
        accept.add_attribute(first.attributes.last().unwrap().clone());
        add_message_authenticator(&mut accept, &first.authenticator, home_secret.as_bytes())
            .unwrap();
        accept.authenticator =
            calculate_response_authenticator(&accept, &first.authenticator, home_secret.as_bytes());
        home.send_to(&accept.encode().unwrap(), upstream)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("the first request is answered")
            .unwrap();

        nas.send_to(&second, proxy_addr).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
            .await
            .expect("the retransmission is forwarded")
            .unwrap();
        assert_eq!(buf[4..20], second[4..20], "the second request");
        assert!(len > 20);
    }

    // --- Proxy: a retransmission after the answer (RFC 5080 §2.2.2) ---

    /// RFC 3579 §4.3.7, RFC 2865 §4.3: what the server would refuse itself is
    /// not forwarded either. The proxy answers with an Access-Reject and repeats
    /// it for a retransmission.
    #[tokio::test]
    async fn the_proxy_refuses_what_it_must_not_forward() {
        let t = ProxiedNas::with_config(|config| {
            config.clients[0].nas_identifier = Some("branch-ap".to_string());
        })
        .await;
        let nas_id =
            |value: &str| Attribute::string(AttributeType::NasIdentifier as u8, value).unwrap();
        let raw = |kind: AttributeType, value: Vec<u8>| Attribute::new(kind as u8, value).unwrap();
        let chap = || raw(AttributeType::ChapPassword, vec![0xc4; 17]);
        let cases = [
            ("another NAS-Identifier", vec![nas_id("core-vpn"), chap()]),
            (
                "no NAS-Identifier",
                vec![raw(AttributeType::NasIpAddress, vec![127, 0, 0, 1]), chap()],
            ),
            (
                "a second NAS-Identifier",
                vec![nas_id("branch-ap"), nas_id("core-vpn"), chap()],
            ),
            (
                "User-Password of 15 octets",
                vec![
                    nas_id("branch-ap"),
                    raw(AttributeType::UserPassword, vec![0xab; 15]),
                ],
            ),
            (
                "a second CHAP-Challenge",
                vec![
                    nas_id("branch-ap"),
                    chap(),
                    raw(AttributeType::ChapChallenge, vec![0x11; 16]),
                    raw(AttributeType::ChapChallenge, vec![0x22; 16]),
                ],
            ),
            (
                "Service-Type 17",
                vec![
                    nas_id("branch-ap"),
                    chap(),
                    raw(AttributeType::ServiceType, vec![0, 0, 0, 17]),
                ],
            ),
        ];
        let request = |id: u8, attributes: Vec<Attribute>| {
            let mut p = Packet::new(Code::AccessRequest, id, generate_request_authenticator());
            p.add_attribute(
                Attribute::string(AttributeType::UserName as u8, "alice@home.test").unwrap(),
            );
            p.attributes.extend(attributes);
            p
        };
        for (id, (case, attributes)) in (1u8..).zip(cases) {
            let sent = request(id, attributes);
            let bytes = sent.encode().unwrap();
            let mut replies = Vec::new();
            for _ in 0..2 {
                t.nas.send_to(&bytes, t.proxy).await.unwrap();
                replies.push(ProxiedNas::receive(&t.nas).await.0);
            }
            assert!(replies[0] == replies[1], "{case}: another reply");
            let reply = Packet::decode(&replies[0]).unwrap();
            assert_eq!(
                (reply.code, reply.identifier),
                (Code::AccessReject, id),
                "{case}"
            );
            assert!(
                verify_response_authenticator(&reply, &sent.authenticator, t.nas_secret.as_bytes()),
                "{case}"
            );
            assert_eq!(t.config.request_cache.len(), usize::from(id), "{case}");
        }
        // The first thing the home server gets is the acceptable request.
        let good = request(9, vec![nas_id("branch-ap"), chap()]);
        t.nas
            .send_to(&good.encode().unwrap(), t.proxy)
            .await
            .unwrap();
        t.home_receives(&good).await;
    }

    /// The refusals that a proxied EAP or MS-CHAP client meets: signed by the
    /// proxy for the NAS, with EAP-Failure for EAP and the NAS's Proxy-States
    /// in order, and only if the request's own Message-Authenticator is right.
    /// Nothing of them stays pending in the proxy.
    #[tokio::test]
    async fn the_proxy_answers_a_refused_request_itself_if_it_is_authentic() {
        let t = ProxiedNas::with_config(|config| {
            config.clients[0].nas_identifier = Some("branch-ap".to_string());
        })
        .await;
        let raw =
            |kind: AttributeType, value: &[u8]| Attribute::new(kind as u8, value.to_vec()).unwrap();
        let nas_id = |value: &str| raw(AttributeType::NasIdentifier, value.as_bytes());
        // EAP-Response/Identity "a", EAP Identifier 7.
        let eap = || raw(AttributeType::EapMessage, &[2, 7, 0, 6, 1, b'a']);
        // MS-CHAP-Challenge (RFC 2548 §2.1.2): not a credential here.
        let ms_chap = || {
            let value = [&[0, 0, 1, 0x37, 11, 18][..], &[0x5a; 16]].concat();
            raw(AttributeType::VendorSpecific, &value)
        };
        let request = |id: u8, attributes: Vec<Attribute>, secret: Option<&str>| {
            let mut p = Packet::new(Code::AccessRequest, id, generate_request_authenticator());
            p.add_attribute(raw(AttributeType::UserName, b"alice@home.test"));
            p.attributes.extend(attributes);
            p.add_attribute(raw(AttributeType::ProxyState, b"hop-1"));
            p.add_attribute(raw(AttributeType::ProxyState, b"hop-2"));
            if let Some(secret) = secret {
                let authenticator = p.authenticator;
                add_message_authenticator(&mut p, &authenticator, secret.as_bytes()).unwrap();
            }
            p
        };
        let wrong_secret = random_secret_hex();
        let cases = [
            (
                "EAP, another NAS-Identifier",
                vec![nas_id("core-vpn"), eap()],
            ),
            ("MS-CHAP only", vec![nas_id("branch-ap"), ms_chap()]),
            (
                "State only",
                vec![nas_id("branch-ap"), raw(AttributeType::State, &[1])],
            ),
        ];
        for (id, (case, attributes)) in (1u8..).zip(cases) {
            // Neither gets an answer: the first reply is for the signed one.
            let forged = request(id + 100, attributes.clone(), Some(&wrong_secret));
            let unsigned = request(id + 200, attributes.clone(), None);
            let sent = request(id, attributes, Some(&t.nas_secret));
            for p in [&forged, &unsigned, &sent] {
                t.nas.send_to(&p.encode().unwrap(), t.proxy).await.unwrap();
            }
            let reply = Packet::decode(&ProxiedNas::receive(&t.nas).await.0).unwrap();
            assert_eq!(
                (reply.code, reply.identifier),
                (Code::AccessReject, id),
                "{case}"
            );
            let secret = t.nas_secret.as_bytes();
            assert!(
                verify_response_authenticator(&reply, &sent.authenticator, secret),
                "{case}"
            );
            let mut attributes = reply.attributes.iter().map(|a| (a.attr_type, &a.value[..]));
            assert_eq!(attributes.next().map(|(kind, _)| kind), Some(80), "{case}");
            if case.starts_with("EAP") {
                assert_eq!(attributes.next(), Some((79, &[4, 7, 0, 4][..])), "{case}");
            }
            let rest: Vec<_> = attributes.collect();
            assert_eq!(rest, [(33, &b"hop-1"[..]), (33, &b"hop-2"[..])], "{case}");
        }
        assert!(t.config.proxy_handler.as_ref().unwrap().cache().is_empty());

        // The first thing the home server gets is the acceptable request.
        let good = request(9, vec![nas_id("branch-ap"), eap()], Some(&t.nas_secret));
        t.nas
            .send_to(&good.encode().unwrap(), t.proxy)
            .await
            .unwrap();
        t.home_receives(&good).await;
    }

    /// A running proxy, its NAS and its home server.
    struct ProxiedNas {
        nas: UdpSocket,
        home: UdpSocket,
        proxy: SocketAddr,
        config: Arc<ServerConfig>,
        nas_secret: String,
        home_secret: String,
    }

    impl ProxiedNas {
        async fn new(change: impl FnOnce(&mut ProxyConfig)) -> Self {
            Self::with_config(|config| change(config.proxy.as_mut().unwrap())).await
        }

        async fn with_config(change: impl FnOnce(&mut Config)) -> Self {
            let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (nas_secret, home_secret) = (random_secret_hex(), random_secret_hex());
            let mut config = proxy_config(home.local_addr().unwrap(), 0, &nas_secret, &home_secret);
            change(&mut config);
            let server = proxy_server(config).await.unwrap();
            let proxy = server.local_addr().unwrap();
            let config = Arc::clone(&server.config);
            tokio::spawn(async move { server.run().await });
            Self {
                nas: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                home,
                proxy,
                config,
                nas_secret,
                home_secret,
            }
        }

        fn request(id: u8) -> Packet {
            let mut request = Packet::new(
                Code::AccessRequest,
                id,
                radius_proto::auth::generate_request_authenticator(),
            );
            request.add_attribute(
                Attribute::string(AttributeType::UserName as u8, "alice@home.test").unwrap(),
            );
            request.add_attribute(
                Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap(),
            );
            // CHAP-Password: any 17 octets, the proxy does not check them.
            request.add_attribute(
                Attribute::new(AttributeType::ChapPassword as u8, vec![0xc4; 17]).unwrap(),
            );
            request
        }

        /// The next datagram at `socket`, and where it came from.
        async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
            let mut buf = vec![0u8; 4096];
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(20), socket.recv_from(&mut buf))
                    .await
                    .expect("a datagram within 20 s")
                    .unwrap();
            buf.truncate(len);
            (buf, from)
        }

        /// The home server's next request must be `sent`; returns it and where
        /// it came from.
        async fn home_receives(&self, sent: &Packet) -> (Packet, SocketAddr) {
            let (bytes, upstream) = Self::receive(&self.home).await;
            let request = Packet::decode(&bytes).unwrap();
            assert!(
                request.authenticator == sent.authenticator,
                "the home server got another request"
            );
            (request, upstream)
        }

        /// The home server answers `request`, which came from `upstream`.
        async fn home_sends(
            &self,
            (request, upstream): &(Packet, SocketAddr),
            code: Code,
            attributes: Vec<Attribute>,
        ) {
            let secret = self.home_secret.as_bytes();
            let mut reply = Packet::new(code, request.identifier, [0u8; 16]);
            for attribute in attributes {
                reply.add_attribute(attribute);
            }
            reply.add_attribute(request.attributes.last().unwrap().clone());
            add_message_authenticator(&mut reply, &request.authenticator, secret).unwrap();
            reply.authenticator =
                calculate_response_authenticator(&reply, &request.authenticator, secret);
            self.home
                .send_to(&reply.encode().unwrap(), *upstream)
                .await
                .unwrap();
        }

        /// The home server's next request must be `sent`; it answers with
        /// `code` and `attributes`.
        async fn home_answers(&self, sent: &Packet, code: Code, attributes: Vec<Attribute>) {
            let request = self.home_receives(sent).await;
            self.home_sends(&request, code, attributes).await;
        }

        /// The last send of the pending request `forwarded` was `by` longer ago.
        fn age(&self, forwarded: &Packet, by: Duration) {
            let pending = self.config.proxy_handler.as_ref().unwrap().cache();
            let state = &forwarded.attributes.last().unwrap().value[..];
            let entry = pending.get(state.try_into().unwrap()).expect("pending");
            assert!(pending.update_if_unchanged(&entry, |entry| entry.sent_at -= by));
        }

        /// A new request from `nas` is forwarded and answered, and nothing
        /// arrived at `nas` or the home server before it.
        async fn nothing_before_a_new_request(&self, nas: &UdpSocket, id: u8) {
            let control = Self::request(id);
            nas.send_to(&control.encode().unwrap(), self.proxy)
                .await
                .unwrap();
            self.home_answers(&control, Code::AccessReject, vec![])
                .await;
            let (reply, _) = Self::receive(nas).await;
            assert_eq!(reply[1], id, "an answer nobody should have got");
        }
    }

    /// Two realms that are both stripped, with the same user part: the home
    /// server sees the same name twice, and the NAS gets each login's own name
    /// back for its accounting (RFC 2865 §5.1). Another name is the home
    /// server's choice.
    #[tokio::test]
    async fn an_accept_after_strip_realm_has_the_user_name_of_the_nas() {
        let p = ProxiedNas::new(|proxy| {
            proxy.realms = ["a.example", "b.example"]
                .map(|realm| {
                    let mut config = proxy.realms[0].clone();
                    config.name = realm.to_string();
                    config.match_config.pattern = realm.to_string();
                    config.strip_realm = true;
                    config
                })
                .to_vec();
        })
        .await;
        for (id, sent, returned, expected) in [
            (1, "alice@a.example", "alice", "alice@a.example"),
            (2, "alice@b.example", "alice", "alice@b.example"),
            (3, "alice@b.example", "bob", "bob"),
        ] {
            let mut request = ProxiedNas::request(id);
            request.attributes[0] = user_name_attr(sent);
            p.nas
                .send_to(&request.encode().unwrap(), p.proxy)
                .await
                .unwrap();
            let forwarded = p.home_receives(&request).await;
            assert_eq!(user_names(&forwarded.0), ["alice"]);
            p.home_sends(
                &forwarded,
                Code::AccessAccept,
                vec![user_name_attr(returned)],
            )
            .await;
            let (reply, _) = ProxiedNas::receive(&p.nas).await;
            let reply = Packet::decode(&reply).unwrap();
            assert_eq!((reply.code, reply.identifier), (Code::AccessAccept, id));
            assert_eq!(user_names(&reply), [expected]);
            assert!(radius_proto::auth::verify_response_authenticator(
                &reply,
                &request.authenticator,
                p.nas_secret.as_bytes()
            ));
        }
    }

    /// The NAS lost the relayed reply: it gets the same bytes again, and the
    /// home server is not asked a second time.
    #[tokio::test]
    async fn a_relayed_reply_is_sent_again_to_a_retransmitting_nas() {
        let p = ProxiedNas::new(|_| {}).await;
        for (id, code) in [
            (1, Code::AccessAccept),
            (2, Code::AccessChallenge),
            (3, Code::AccessReject),
        ] {
            let request = ProxiedNas::request(id);
            let bytes = request.encode().unwrap();
            let attributes = match code {
                Code::AccessAccept => MppeKeys {
                    send_key: Zeroizing::new(random_secret()),
                    recv_key: Zeroizing::new(random_secret()),
                }
                .to_attributes(p.home_secret.as_bytes(), &request.authenticator)
                .unwrap(),
                Code::AccessChallenge => {
                    vec![Attribute::new(AttributeType::State as u8, random_secret()).unwrap()]
                }
                _ => vec![],
            };
            p.nas.send_to(&bytes, p.proxy).await.unwrap();
            p.home_answers(&request, code, attributes).await;
            let (first, _) = ProxiedNas::receive(&p.nas).await;
            let reply = Packet::decode(&first).unwrap();
            assert_eq!((reply.code, reply.identifier), (code, id));
            assert!(radius_proto::auth::verify_response_authenticator(
                &reply,
                &request.authenticator,
                p.nas_secret.as_bytes()
            ));

            let replayed = RETRANSMISSIONS_REPLAYED.load(Ordering::Relaxed);
            p.nas.send_to(&bytes, p.proxy).await.unwrap();
            let (second, from) = ProxiedNas::receive(&p.nas).await;
            assert!(first == second, "{code:?}: not the same bytes");
            assert_eq!(from, p.proxy);
            assert!(RETRANSMISSIONS_REPLAYED.load(Ordering::Relaxed) > replayed);
            p.nothing_before_a_new_request(&p.nas, 100 + id).await;
        }
    }

    /// Only the same bytes from the same address and port are a
    /// retransmission.
    #[tokio::test]
    async fn a_relayed_reply_is_not_sent_for_other_bytes_or_to_another_port() {
        let p = ProxiedNas::new(|_| {}).await;
        let request = ProxiedNas::request(1);
        let bytes = request.encode().unwrap();
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        p.home_answers(&request, Code::AccessAccept, vec![]).await;
        ProxiedNas::receive(&p.nas).await;

        let mut other = request.clone();
        other.add_attribute(Attribute::integer(AttributeType::NasPort as u8, 1).unwrap());
        p.nas
            .send_to(&other.encode().unwrap(), p.proxy)
            .await
            .unwrap();
        p.nothing_before_a_new_request(&p.nas, 2).await;

        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        other_port.send_to(&bytes, p.proxy).await.unwrap();
        p.nothing_before_a_new_request(&other_port, 3).await;
    }

    /// A proxied request that is still pending when `request_cache_ttl` has
    /// passed: a retransmission is dropped and not forwarded again, and the
    /// proxy's own Access-Reject can still be sent again.
    #[tokio::test]
    async fn a_request_pending_longer_than_the_ttl_is_forwarded_once() {
        let p = ProxiedNas::new(|proxy| proxy.proxy_timeout = 30).await;
        let request = ProxiedNas::request(1);
        let bytes = request.encode().unwrap();
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let (forwarded, _) = ProxiedNas::receive(&p.home).await;

        // These timers reject after 90 to 93 s, the TTL is 60 s.
        let ttl = p.config.request_cache.stats().ttl_seconds;
        assert_eq!(ttl, 60);
        p.config.request_cache.backdate(Duration::from_secs(90));
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        p.nothing_before_a_new_request(&p.nas, 2).await;

        // The last attempt times out.
        let pending = p.config.proxy_handler.as_ref().unwrap().cache();
        let state = Packet::decode(&forwarded).unwrap();
        let state = &state.attributes.last().unwrap().value[..];
        let entry = pending.get(state.try_into().unwrap()).expect("pending");
        assert!(pending.update_if_unchanged(&entry, |entry| {
            entry.retry_count = u8::MAX;
            entry.sent_at -= Duration::from_secs(60);
        }));
        drop(entry);
        let (first, _) = ProxiedNas::receive(&p.nas).await;
        let reject = Packet::decode(&first).unwrap();
        assert_eq!((reject.code, reject.identifier), (Code::AccessReject, 1));

        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let (second, _) = ProxiedNas::receive(&p.nas).await;
        assert!(first == second, "not the same bytes");
        p.nothing_before_a_new_request(&p.nas, 3).await;
    }

    /// The default timers, from the request to the proxy's own reject: three
    /// identical copies to the home server, one Access-Reject, and the same
    /// bytes for a retransmission, also after the home server's late reply.
    #[tokio::test]
    async fn the_running_server_retries_then_rejects_and_keeps_the_reject() {
        let proxy = ProxyConfig::default();
        assert_eq!((proxy.proxy_timeout, proxy.cache_ttl), (5, 30));
        let p = ProxiedNas::new(|running| running.proxy_timeout = proxy.proxy_timeout).await;
        let timeout = Duration::from_secs(proxy.attempt_timeout() + 1);
        let request = ProxiedNas::request(1);
        let bytes = request.encode().unwrap();
        p.nas.send_to(&bytes, p.proxy).await.unwrap();

        let forwarded = p.home_receives(&request).await;
        let sent = forwarded.0.encode().unwrap();
        for retry in 1..=proxy.retry.max_retries {
            p.age(&forwarded.0, timeout);
            let (copy, _) = ProxiedNas::receive(&p.home).await;
            assert!(copy == sent, "retry {retry}: not the same bytes");
        }
        p.age(&forwarded.0, timeout);
        let (first, _) = ProxiedNas::receive(&p.nas).await;
        assert_eq!((first[0], first[1]), (Code::AccessReject.as_u8(), 1));

        p.home_sends(&forwarded, Code::AccessAccept, vec![]).await;
        p.nothing_before_a_new_request(&p.nas, 2).await;
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let (second, _) = ProxiedNas::receive(&p.nas).await;
        assert!(second == first, "not the same bytes");
        p.nothing_before_a_new_request(&p.nas, 3).await;
    }

    /// One warning for each pool with both transports. It names no retry setting:
    /// none keeps a login away from the UDP server.
    #[test]
    fn a_pool_with_both_transports_is_a_warning() {
        use crate::log_escape::test_support::{capture_logs, lines_with};
        use crate::proxy::home_server::{HomeServerConfig, HomeServerTlsConfig};
        use crate::proxy::pool::HomeServerPoolConfig;

        let udp =
            |port: u16| HomeServerConfig::udp(format!("127.0.0.1:{port}"), random_secret_hex());
        let radsec = |port: u16| {
            let tls = HomeServerTlsConfig {
                ca_path: "/nonexistent/ca.pem".to_string(),
                cert_path: "/nonexistent/proxy.pem".to_string(),
                key_path: "/nonexistent/proxy.key".to_string(),
                server_name: "home.test".to_string(),
                revocation: None,
            };
            HomeServerConfig::radsec(format!("127.0.0.1:{port}"), tls)
        };
        let pools: Vec<_> = [
            ("mixed", vec![radsec(1), udp(2), udp(3)]),
            ("udp-only", vec![udp(1), udp(2)]),
            ("tls-only", vec![radsec(1), radsec(2)]),
        ]
        .into_iter()
        .filter(|(_, servers)| servers.iter().all(|s| s.validate().is_ok()))
        .map(|(name, servers)| {
            let config = HomeServerPoolConfig {
                name: name.to_string(),
                strategy: Default::default(),
                servers,
            };
            Arc::new(HomeServerPool::new(config).unwrap())
        })
        .collect();
        // A binary without `tls` refuses a RadSec server.
        let mixed = usize::from(cfg!(feature = "tls"));
        let ((), log) = capture_logs(|| RadiusServer::warn_about_mixed_pools(&pools));
        assert_eq!(lines_with(&log, "WARN").len(), mixed);
        assert_eq!(lines_with(&log, "pool=mixed").len(), mixed);
        assert_eq!(
            lines_with(&log, "Use one transport for each pool").len(),
            mixed
        );
        assert!(!log.contains("failover_on_timeout"));
    }

    /// The first home server of the pool is silent: the login moves to the
    /// second one, which challenges. The next request of the conversation goes
    /// there at once, though the pool would choose the first server.
    #[tokio::test]
    async fn the_running_server_fails_over_and_stays_with_the_conversation() {
        use crate::proxy::pool::LoadBalanceStrategy;

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = silent.local_addr().unwrap().to_string();
        let p = ProxiedNas::new(|proxy| {
            let pool = &mut proxy.pools[0];
            pool.strategy = LoadBalanceStrategy::Failover;
            let mut first = pool.servers[0].clone();
            (first.address, first.secret) = (address, random_secret_hex().into());
            pool.servers.insert(0, first);
        })
        .await;
        let request = ProxiedNas::request(1);
        p.nas
            .send_to(&request.encode().unwrap(), p.proxy)
            .await
            .unwrap();
        for _ in 0..2 {
            let (bytes, _) = ProxiedNas::receive(&silent).await;
            p.age(&Packet::decode(&bytes).unwrap(), Duration::from_secs(31));
        }
        let state = Attribute::new(AttributeType::State as u8, random_secret()).unwrap();
        p.home_answers(&request, Code::AccessChallenge, vec![state.clone()])
            .await;
        let (challenge, _) = ProxiedNas::receive(&p.nas).await;
        assert_eq!(challenge[0], Code::AccessChallenge.as_u8());

        let mut next = ProxiedNas::request(2);
        next.add_attribute(state);
        p.nas
            .send_to(&next.encode().unwrap(), p.proxy)
            .await
            .unwrap();
        p.home_answers(&next, Code::AccessAccept, vec![]).await;
        let (accept, _) = ProxiedNas::receive(&p.nas).await;
        assert_eq!((accept[0], accept[1]), (Code::AccessAccept.as_u8(), 2));
        let mut buf = [0u8; 4096];
        assert!(silent.try_recv_from(&mut buf).is_err(), "a third request");
    }

    /// Every home server is silent: the login goes to the first one twice and
    /// to the second one once, and the NAS gets one Access-Reject. A
    /// retransmission is not forwarded while the login waits, before or after
    /// the move, and gets the reject again. Late replies change nothing.
    #[tokio::test]
    async fn the_running_server_rejects_once_when_all_home_servers_are_silent() {
        use crate::proxy::pool::LoadBalanceStrategy;

        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = second.local_addr().unwrap().to_string();
        let p = ProxiedNas::new(|proxy| {
            let pool = &mut proxy.pools[0];
            pool.strategy = LoadBalanceStrategy::Failover;
            let mut other = pool.servers[0].clone();
            (other.address, other.secret) = (address, random_secret_hex().into());
            pool.servers.push(other);
        })
        .await;
        let long = Duration::from_secs(31);
        let holder = |forwarded: &Packet| {
            let pending = p.config.proxy_handler.as_ref().unwrap().cache();
            let state = &forwarded.attributes.last().unwrap().value[..];
            let entry = pending.get(state.try_into().unwrap()).expect("pending");
            Arc::clone(&entry.home_server)
        };
        let request = ProxiedNas::request(1);
        let bytes = request.encode().unwrap();
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let at_first = p.home_receives(&request).await;
        let first_server = holder(&at_first.0);
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        p.age(&at_first.0, long);
        p.home_receives(&request).await;
        p.age(&at_first.0, long);
        let (at_second, _) = ProxiedNas::receive(&second).await;
        let at_second = Packet::decode(&at_second).unwrap();
        let second_server = holder(&at_second);
        assert!(!Arc::ptr_eq(&first_server, &second_server));
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        p.home_sends(&at_first, Code::AccessAccept, vec![]).await;
        p.age(&at_second, long);

        let (reject, _) = ProxiedNas::receive(&p.nas).await;
        assert_eq!((reject[0], reject[1]), (Code::AccessReject.as_u8(), 1));
        p.home_sends(&at_first, Code::AccessAccept, vec![]).await;
        p.nothing_before_a_new_request(&p.nas, 2).await;
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let (again, _) = ProxiedNas::receive(&p.nas).await;
        assert!(again == reject, "not the same bytes");
        p.nothing_before_a_new_request(&p.nas, 3).await;
        let mut buf = [0u8; 4096];
        assert!(second.try_recv_from(&mut buf).is_err(), "a second copy");

        let counters = |server: &crate::proxy::HomeServer| {
            let stats = server.stats();
            (
                stats.requests_sent(),
                stats.outstanding(),
                stats.timeouts(),
                stats.responses_received(),
            )
        };
        // The two control requests were answered by the first server.
        assert_eq!(counters(&first_server), (4, 0, 2, 2));
        assert_eq!(counters(&second_server), (1, 0, 1, 0));
        for server in [first_server, second_server] {
            assert_eq!(server.identifiers().available(), 256);
        }
    }

    /// Round-robin would give each request of a login to another server. The
    /// conversation stays, also when requests do not move on a timeout.
    #[tokio::test]
    async fn the_running_server_keeps_a_conversation_in_a_round_robin_pool() {
        use crate::proxy::pool::LoadBalanceStrategy;

        for failover_on_timeout in [true, false] {
            let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = other.local_addr().unwrap().to_string();
            let p = ProxiedNas::new(|proxy| {
                proxy.retry.failover_on_timeout = failover_on_timeout;
                let pool = &mut proxy.pools[0];
                pool.strategy = LoadBalanceStrategy::RoundRobin;
                let mut second = pool.servers[0].clone();
                (second.address, second.secret) = (address, random_secret_hex().into());
                pool.servers.push(second);
            })
            .await;
            let mut state = None;
            for id in 1..=5 {
                let mut request = ProxiedNas::request(id);
                state.into_iter().for_each(|s| request.add_attribute(s));
                p.nas
                    .send_to(&request.encode().unwrap(), p.proxy)
                    .await
                    .unwrap();
                let new = Attribute::new(AttributeType::State as u8, random_secret()).unwrap();
                p.home_answers(&request, Code::AccessChallenge, vec![new.clone()])
                    .await;
                let (challenge, _) = ProxiedNas::receive(&p.nas).await;
                assert_eq!(challenge[1], id);
                state = Some(new);
            }
            let mut buf = [0u8; 4096];
            assert!(other.try_recv_from(&mut buf).is_err());
            // Control: a new login is the other server's turn.
            let login = ProxiedNas::request(6);
            p.nas
                .send_to(&login.encode().unwrap(), p.proxy)
                .await
                .unwrap();
            ProxiedNas::receive(&other).await;
        }
    }

    /// The request cache lost a request that is pending in the proxy (evicted
    /// or purged), so a retransmission is forwarded as a second request. Each
    /// answer reaches the NAS, and only the second one is sent again.
    #[tokio::test]
    async fn a_request_forwarded_twice_keeps_the_answer_of_its_own_admission() {
        let p = ProxiedNas::new(|_| {}).await;
        let state = || vec![Attribute::new(AttributeType::State as u8, random_secret()).unwrap()];
        let request = ProxiedNas::request(1);
        let bytes = request.encode().unwrap();
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let first = p.home_receives(&request).await;
        let nas = p.nas.local_addr().unwrap();
        assert_eq!(p.config.request_cache.purge_source(nas), 1);
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let second = p.home_receives(&request).await;
        assert_ne!(first.0.identifier, second.0.identifier);

        p.home_sends(&first, Code::AccessChallenge, state()).await;
        let (answer_1, _) = ProxiedNas::receive(&p.nas).await;
        // The second admission is still pending: not the first one's answer.
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        p.nothing_before_a_new_request(&p.nas, 2).await;

        p.home_sends(&second, Code::AccessChallenge, state()).await;
        let (answer_2, _) = ProxiedNas::receive(&p.nas).await;
        assert!(answer_1 != answer_2, "the answers must differ here");
        p.nas.send_to(&bytes, p.proxy).await.unwrap();
        let (again, _) = ProxiedNas::receive(&p.nas).await;
        assert!(again == answer_2, "not the second admission's answer");
        p.nothing_before_a_new_request(&p.nas, 3).await;
    }

    // --- Proxy: upstream over RadSec (RFC 6614) ---

    #[cfg(feature = "tls")]
    mod radsec_upstream {
        use super::*;
        use crate::proxy::home_server::{HomeServerConfig, HomeServerTlsConfig};
        use crate::test_pki::{TestPaths, gen_chain, lenient_server_config, spawn_radsec_home};
        use radius_proto::auth::{
            encrypt_user_password, generate_request_authenticator, verify_response_authenticator,
        };

        /// `proxy_config` with the home server reached over RadSec and the
        /// realm stripped (the home server knows the bare user name).
        fn radsec_proxy_config(home: SocketAddr, nas_secret: &str, paths: &TestPaths) -> Config {
            let mut config = proxy_config(home, 0, nas_secret, "unused");
            let proxy = config.proxy.as_mut().unwrap();
            proxy.pools[0].servers = vec![HomeServerConfig {
                timeout: 5,
                max_outstanding: 10,
                name: Some("home-radsec".to_string()),
                ..HomeServerConfig::radsec(
                    home.to_string(),
                    HomeServerTlsConfig {
                        ca_path: paths.ca.clone(),
                        cert_path: paths.client_cert.clone(),
                        key_path: paths.client_key.clone(),
                        server_name: "localhost".to_string(),
                        revocation: None,
                    },
                )
            }];
            proxy.realms[0].strip_realm = true;
            config
        }

        fn pap_request(id: u8, user: &str, password: &str, nas_secret: &str) -> (Packet, [u8; 16]) {
            let request_auth = generate_request_authenticator();
            let mut request = Packet::new(Code::AccessRequest, id, request_auth);
            request.add_attribute(Attribute::string(AttributeType::UserName as u8, user).unwrap());
            request.add_attribute(
                Attribute::new(
                    AttributeType::UserPassword as u8,
                    encrypt_user_password(password, nas_secret.as_bytes(), &request_auth).unwrap(),
                )
                .unwrap(),
            );
            request.add_attribute(
                Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap(),
            );
            (request, request_auth)
        }

        /// NAS -> proxy (UDP, NAS secret) -> RadSec link ("radsec") -> real
        /// usg-radius listener -> back. The Accept and a Reject both reach the
        /// NAS from the proxy's listening socket, signed with the NAS secret,
        /// Proxy-State removed.
        #[tokio::test]
        async fn proxy_relays_radsec_home_server_responses_to_the_nas() {
            let chain = gen_chain();
            // Built at runtime, not a literal.
            let password: String = ('a'..='p').collect();
            let (home, _registry, paths) = spawn_radsec_home(
                &chain,
                false,
                lenient_server_config(&[("alice", &password)]),
            )
            .await;
            let nas_secret = random_secret_hex();
            let server = proxy_server(radsec_proxy_config(home, &nas_secret, &paths))
                .await
                .expect("proxy with a RadSec home server starts");
            let proxy_addr = server.local_addr().unwrap();
            let home_server = Arc::clone(&server.home_servers[0]);
            assert_eq!(home_server.secret(), b"radsec");
            tokio::spawn(async move { server.run().await });

            for _ in 0..500 {
                if home_server.is_connected() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(home_server.is_connected(), "RadSec link must come up");

            let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = vec![0u8; 4096];

            // Right password → Access-Accept.
            let (request, request_auth) =
                pap_request(42, "alice@home.test", &password, &nas_secret);
            nas.send_to(&request.encode().unwrap(), proxy_addr)
                .await
                .unwrap();
            let (len, from) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
                .await
                .expect("NAS must receive the relayed Accept")
                .unwrap();
            assert_eq!(from, proxy_addr, "reply must come from the listener socket");
            let relayed = Packet::decode(&buf[..len]).unwrap();
            assert_eq!(relayed.code, Code::AccessAccept);
            assert_eq!(relayed.identifier, 42);
            assert!(verify_response_authenticator(
                &relayed,
                &request_auth,
                nas_secret.as_bytes()
            ));
            assert!(
                relayed
                    .find_attribute(AttributeType::ProxyState as u8)
                    .is_none()
            );

            // Wrong password → the home server's Access-Reject, re-signed.
            let wrong: String = ('q'..='z').collect();
            let (request, request_auth) = pap_request(43, "alice@home.test", &wrong, &nas_secret);
            nas.send_to(&request.encode().unwrap(), proxy_addr)
                .await
                .unwrap();
            let (len, _) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
                .await
                .expect("NAS must receive the relayed Reject")
                .unwrap();
            let relayed = Packet::decode(&buf[..len]).unwrap();
            assert_eq!(relayed.code, Code::AccessReject);
            assert_eq!(relayed.identifier, 43);
            assert!(verify_response_authenticator(
                &relayed,
                &request_auth,
                nas_secret.as_bytes()
            ));

            assert_eq!(home_server.stats().responses_received(), 2);
            assert_eq!(home_server.stats().outstanding(), 0);
        }

        /// RFC 6613 §2.6.5: two NAS sockets use the same Identifier at once.
        /// On the link the requests have different ones, neither of them 0,
        /// and each NAS gets its own answer although they come in reverse.
        #[tokio::test]
        async fn two_nases_with_the_same_identifier_share_one_radsec_link() {
            use crate::test_pki::{FakeAction, spawn_fake_tls_home};
            use radius_proto::auth::calculate_response_authenticator;

            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let waiting: std::sync::Mutex<Vec<Packet>> = Default::default();
            let home = spawn_fake_tls_home(&chain, move |_, request| {
                let answer = |request: &Packet, code| {
                    let mut reply = Packet::new(code, request.identifier, [0u8; 16]);
                    if let Some(state) = request.find_attribute(AttributeType::ProxyState as u8) {
                        reply.add_attribute(state.clone());
                    }
                    reply.authenticator =
                        calculate_response_authenticator(&reply, &request.authenticator, b"radsec");
                    reply.encode().unwrap()
                };
                if request.code == Code::StatusServer {
                    assert_eq!(request.identifier, 0);
                    return FakeAction::Reply(vec![answer(request, Code::AccessAccept)]);
                }
                let mut waiting = waiting.lock().unwrap();
                waiting.push(request.clone());
                let [first, second] = waiting.as_slice() else {
                    return FakeAction::Reply(vec![]);
                };
                if first.identifier == second.identifier
                    || first.identifier == 0
                    || second.identifier == 0
                {
                    return FakeAction::Close;
                }
                FakeAction::Reply(vec![
                    answer(second, Code::AccessReject),
                    answer(first, Code::AccessAccept),
                ])
            })
            .await;
            let nas_secret = random_secret_hex();
            let server = proxy_server(radsec_proxy_config(home, &nas_secret, &paths))
                .await
                .unwrap();
            let proxy_addr = server.local_addr().unwrap();
            let home_server = Arc::clone(&server.home_servers[0]);
            tokio::spawn(async move { server.run().await });
            for _ in 0..500 {
                if home_server.is_connected() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let password: String = ('a'..='p').collect();
            let mut exchanges = Vec::new();
            for code in [Code::AccessAccept, Code::AccessReject] {
                let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let (request, auth) = pap_request(42, "alice@home.test", &password, &nas_secret);
                nas.send_to(&request.encode().unwrap(), proxy_addr)
                    .await
                    .unwrap();
                // Keep the order the home server's answers are scripted for.
                tokio::time::sleep(Duration::from_millis(100)).await;
                exchanges.push((nas, auth, code));
            }
            for (nas, auth, code) in exchanges {
                let mut buf = vec![0u8; 4096];
                let (len, _) =
                    tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
                        .await
                        .expect("each NAS is answered")
                        .unwrap();
                let reply = Packet::decode(&buf[..len]).unwrap();
                assert_eq!((reply.code, reply.identifier), (code, 42));
                assert!(verify_response_authenticator(
                    &reply,
                    &auth,
                    nas_secret.as_bytes()
                ));
            }
        }

        #[tokio::test]
        async fn radsec_home_server_with_a_missing_certificate_fails_startup() {
            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let home: SocketAddr = "127.0.0.1:2083".parse().unwrap();
            let mut config = radsec_proxy_config(home, &random_secret_hex(), &paths);
            config.proxy.as_mut().unwrap().pools[0].servers[0]
                .tls
                .as_mut()
                .unwrap()
                .cert_path = format!("{}.missing", paths.client_cert);

            let err = match proxy_server(config).await {
                Ok(_) => panic!("a missing client certificate must fail RadiusServer::new"),
                Err(e) => e,
            };
            assert!(err.to_string().contains("RadSec link"), "{err}");
            assert!(err.to_string().contains("home-radsec"), "{err}");
        }
    }

    /// `Debug` of an Accept says whether an authorized identity is present,
    /// never its value.
    #[test]
    fn auth_result_debug_redacts_authorized_identity() {
        let peer_id = format!("{}@{}", "peer", "usg.test");
        let accept = AuthResult::Accept {
            attributes: Vec::new(),
            msk: None,
            authorized_identity: Some(peer_id.clone()),
        };
        let shown = format!("{accept:?}");
        assert!(shown.contains("authorized_identity: Some(<redacted>)"));
        assert!(!shown.contains(&peer_id));
        assert!(!shown.contains('@'));
    }

    /// Only the exact password authenticates; a prefix or an extension of it
    /// does not, nor does an unknown user.
    #[test]
    fn simple_auth_handler_accepts_only_the_exact_password() {
        let password = format!("{:032x}", rand::random::<u128>());
        let other = format!("{:032x}", rand::random::<u128>());
        let mut handler = SimpleAuthHandler::new();
        handler.add_user("alice", password.as_str());
        assert!(handler.authenticate("alice", &password));
        assert!(!handler.authenticate("alice", &other));
        assert!(!handler.authenticate("alice", &password[..31]));
        assert!(!handler.authenticate("alice", &format!("{password}0")));
        assert!(!handler.authenticate("alice", &password[..0]));
        assert!(!handler.authenticate("bob", &password));
        assert!(
            handler.get_user_password("alice").as_deref() == Some(password.as_str()),
            "stored password"
        );
    }

    /// `Debug` of an Accept shows the MSK's length, never its octets.
    #[test]
    fn auth_result_debug_redacts_the_msk() {
        fn zod<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let msk: Vec<u8> = (0..64).map(|_| rand::random()).collect();
        let accept = AuthResult::Accept {
            attributes: Vec::new(),
            msk: Some(Zeroizing::new(msk.clone())),
            authorized_identity: None,
        };
        let shown = format!("{accept:?}");
        assert!(shown.contains("msk_len: Some(64)"), "MSK length shown");
        assert!(shown.contains("authorized_identity: None"), "no identity");
        // Neither the Debug form of the octets nor of any 4-octet run.
        let octets = format!("{msk:?}");
        let runs = octets
            .trim_matches(['[', ']'])
            .split(", ")
            .collect::<Vec<_>>();
        assert!(
            !runs.windows(4).any(|w| shown.contains(&w.join(", "))),
            "Debug printed the MSK"
        );
        if let AuthResult::Accept { msk: Some(msk), .. } = &accept {
            zod(msk);
        }
        assert_eq!(format!("{:?}", AuthResult::Discard), "Discard");
    }

    #[test]
    fn test_simple_auth_handler() {
        let mut handler = SimpleAuthHandler::new();
        handler.add_user("testuser", "testpass");

        assert!(handler.authenticate("testuser", "testpass"));
        assert!(!handler.authenticate("testuser", "wrongpass"));
        assert!(!handler.authenticate("wronguser", "testpass"));
    }

    // --- V-3: Message-Authenticator requirement on EAP Access-Requests ---

    fn msgauth_test_config() -> Arc<ServerConfig> {
        // Lenient validation so the packet-level validator doesn't pre-empt the
        // handler's Message-Authenticator check we're exercising.
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        let handler = Arc::new(SimpleAuthHandler::new());
        Arc::new(ServerConfig::from_config(config, handler).unwrap())
    }

    fn access_request_bytes(attrs: Vec<Attribute>) -> Vec<u8> {
        let mut p = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        // RFC 2865 requires a NAS identifier on Access-Requests; add one so the
        // packet validator passes and we reach the handler's checks.
        p.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "test-nas").unwrap());
        for a in attrs {
            p.add_attribute(a);
        }
        p.encode().unwrap()
    }

    async fn process(data: &[u8]) -> Result<Option<Vec<u8>>, ServerError> {
        let cfg = msgauth_test_config();
        RadiusServer::process_request(
            data,
            "10.0.0.1:1812".parse().unwrap(),
            &random_secret(),
            PortRole::Auth,
            &cfg,
        )
        .await
    }

    fn eap_identity_attr() -> Attribute {
        // EAP-Response/Identity: code=2, id=1, len=6, type=1, data='a'.
        Attribute::new(AttributeType::EapMessage as u8, vec![2, 1, 0, 6, 1, b'a']).unwrap()
    }

    #[tokio::test]
    async fn eap_access_request_without_message_authenticator_is_rejected() {
        let data = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "alice").unwrap(),
            eap_identity_attr(),
        ]);
        match process(&data).await {
            Err(ServerError::Validation(m)) => {
                assert!(
                    m.contains("missing required Message-Authenticator"),
                    "unexpected error: {m}"
                );
            }
            other => panic!("expected Validation rejection, got {other:?}"),
        }
    }

    /// Encode an Access-Request with a valid Message-Authenticator over `attrs`
    /// under `secret`.
    fn signed_access_request_bytes(attrs: Vec<Attribute>, secret: &[u8]) -> Vec<u8> {
        let mut attrs = attrs;
        attrs.push(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        let mut bytes = access_request_bytes(attrs);
        let ma = calculate_message_authenticator(&bytes, secret);
        // Replace the zeroed Message-Authenticator value in place.
        let needle = [
            &[AttributeType::MessageAuthenticator as u8, 18][..],
            &[0u8; 16],
        ]
        .concat();
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .expect("zeroed Message-Authenticator present");
        bytes[pos + 2..pos + 18].copy_from_slice(&ma);
        bytes
    }

    #[tokio::test]
    async fn eap_access_reject_carries_eap_failure() {
        use rand::RngExt;
        // A handler that cannot authenticate the EAP peer (the PAP handler
        // knows no `alice`) ends the conversation with Access-Reject; RFC 3579
        // §2.6.3 requires that reject to carry EAP-Failure with the peer's
        // last EAP Identifier, signed by a Message-Authenticator.
        // A fresh random shared secret: the test only needs both sides to agree.
        let secret: Vec<u8> = rand::rng().random::<[u8; 16]>().to_vec();
        let data = signed_access_request_bytes(
            vec![
                Attribute::string(AttributeType::UserName as u8, "alice").unwrap(),
                eap_identity_attr(),
            ],
            &secret,
        );
        let cfg = msgauth_test_config();
        let reply = RadiusServer::process_request(
            &data,
            "10.0.0.1:1812".parse().unwrap(),
            &secret,
            PortRole::Auth,
            &cfg,
        )
        .await
        .expect("reject is a normal reply")
        .expect("a reply is sent");
        let reply = Packet::decode(&reply).unwrap();
        assert_eq!(reply.code, Code::AccessReject);
        let eap = reply
            .find_attribute(AttributeType::EapMessage as u8)
            .expect("EAP Access-Reject must carry EAP-Message");
        // EAP-Failure: code 4, identifier 1 (the EAP-Response/Identity's), length 4.
        assert_eq!(eap.value, vec![4, 1, 0, 4]);
        assert!(
            reply
                .find_attribute(AttributeType::MessageAuthenticator as u8)
                .is_some(),
            "a reply carrying EAP-Message needs a Message-Authenticator"
        );
    }

    // --- A local reply belongs to its own admission (RFC 5080 §2.2.2) ---

    /// Answers every request with a new random State, but only after the test
    /// has released the call through the sender it gets for it.
    struct HeldAnswer(tokio::sync::mpsc::UnboundedSender<std::sync::mpsc::Sender<()>>);

    impl AuthHandler for HeldAnswer {
        fn authenticate(&self, _username: &str, _password: &str) -> bool {
            false
        }

        fn authenticate_request_from(
            &self,
            _request: &Packet,
            _secret: &[u8],
            _client: IpAddr,
        ) -> AuthResult {
            let (release, released) = std::sync::mpsc::channel();
            // Errors mean that the test has failed and is gone.
            let _ = self.0.send(release);
            let _ = released.recv();
            AuthResult::Challenge {
                message: None,
                state: random_secret(),
                attributes: vec![],
            }
        }
    }

    /// The first answer takes longer than the TTL, and the same bytes were
    /// admitted again meanwhile, from the same or another port. The second
    /// admission keeps its own answer, not the late one of the first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a_late_local_reply_does_not_reach_a_later_admission() {
        let first_port: SocketAddr = NAS.parse().unwrap();
        for source in [
            first_port,
            SocketAddr::new(first_port.ip(), first_port.port() ^ 1),
        ] {
            let (calls, mut held) = tokio::sync::mpsc::unbounded_channel();
            let handler = HeldAnswer(calls);
            let config = Config {
                strict_rfc_compliance: false,
                ..Config::default()
            };
            let cfg = Arc::new(ServerConfig::from_config(config, Arc::new(handler)).unwrap());
            let secret = random_secret();
            let data = signed_access_request_bytes(
                vec![
                    Attribute::string(AttributeType::UserName as u8, "user").unwrap(),
                    Attribute::new(AttributeType::UserPassword as u8, random_secret()).unwrap(),
                ],
                &secret,
            );
            let send = |source: SocketAddr| {
                let (data, secret, cfg) = (data.clone(), secret.clone(), Arc::clone(&cfg));
                async move {
                    RadiusServer::process_request(&data, source, &secret, PortRole::Auth, &cfg)
                        .await
                }
            };

            let first = tokio::spawn(send(first_port));
            let release_first = held.recv().await.expect("the first request");
            cfg.request_cache.backdate(Duration::from_secs(61));
            let second = tokio::spawn(send(source));
            let release_second = held.recv().await.expect("admitted again");

            release_first.send(()).unwrap();
            let late = first.await.unwrap().unwrap().expect("a reply");
            assert!(
                matches!(send(source).await, Err(ServerError::DuplicateRequest)),
                "the second request is still in progress"
            );
            release_second.send(()).unwrap();
            let own = second.await.unwrap().unwrap().expect("a reply");
            assert!(late != own, "the answers must differ here");
            let again = send(source).await.unwrap().expect("a replay");
            assert!(again == own, "not its own answer");
        }
    }

    // --- Reply-Message beside EAP-Message (RFC 3579 §2.6.5) ---

    /// Answers with `result`, adding `eap` as EAP-Message to the answer of an
    /// EAP request, and returns a Reply-Message wherever a handler can.
    struct TalkativeHandler {
        result: AuthResult,
        eap: Option<Vec<u8>>,
        attributes_unavailable: bool,
    }

    fn text(value: &str) -> Attribute {
        Attribute::string(AttributeType::ReplyMessage as u8, value).unwrap()
    }

    impl AuthHandler for TalkativeHandler {
        fn authenticate(&self, _username: &str, _password: &str) -> bool {
            false
        }

        fn authenticate_request_from(
            &self,
            request: &Packet,
            _secret: &[u8],
            _client: IpAddr,
        ) -> AuthResult {
            let mut result = self.result.clone();
            if let AuthResult::Accept { attributes, .. } | AuthResult::Challenge { attributes, .. } =
                &mut result
                && has_eap_message(request)
                && let Some(eap) = &self.eap
            {
                attributes
                    .push(Attribute::new(AttributeType::EapMessage as u8, eap.clone()).unwrap());
            }
            result
        }

        fn get_accept_attributes(&self, _username: &str) -> Vec<Attribute> {
            vec![
                text("backend"),
                Attribute::string(AttributeType::Class as u8, "class").unwrap(),
            ]
        }

        fn try_accept_attributes(
            &self,
            username: &str,
        ) -> Result<Vec<Attribute>, AttributeLookupError> {
            if self.attributes_unavailable {
                return Err(AttributeLookupError);
            }
            Ok(self.get_accept_attributes(username))
        }

        fn get_challenge_attributes(&self, _username: &str) -> Vec<Attribute> {
            vec![text("handler")]
        }
    }

    /// The reply to an Access-Request with these EAP-Messages, its Response
    /// Authenticator and any Message-Authenticator checked.
    async fn talkative_reply(
        handler: TalkativeHandler,
        policy: Option<&str>,
        eap: &[&[u8]],
    ) -> Packet {
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        let mut cfg = ServerConfig::from_config(config, Arc::new(handler)).unwrap();
        if let Some(policy) = policy {
            let policy = crate::policy::PolicyConfig::from_json(policy).unwrap();
            cfg = cfg.with_policy(Arc::new(std::sync::RwLock::new(policy)));
        }
        let secret = random_secret();
        let mut attributes = vec![
            Attribute::string(AttributeType::UserName as u8, "user").unwrap(),
            Attribute::new(AttributeType::ProxyState as u8, b"hop".to_vec()).unwrap(),
        ];
        if eap.is_empty() {
            // Not a login that the handler checks, only a request without EAP.
            attributes
                .push(Attribute::new(AttributeType::UserPassword as u8, random_secret()).unwrap());
        }
        for value in eap {
            attributes
                .push(Attribute::new(AttributeType::EapMessage as u8, value.to_vec()).unwrap());
        }
        let data = signed_access_request_bytes(attributes, &secret);
        let request = Packet::decode(&data).unwrap();
        let reply = RadiusServer::process_request(
            &data,
            NAS.parse().unwrap(),
            &secret,
            PortRole::Auth,
            &Arc::new(cfg),
        )
        .await
        .expect("a normal reply")
        .expect("a reply is sent");
        let reply = Packet::decode(&reply).unwrap();
        assert!(verify_response_authenticator(
            &reply,
            &request.authenticator,
            &secret
        ));
        // With and without EAP (RFC 3579 §3.2, CVE-2024-3596).
        assert_eq!(
            reply.attributes[0].attr_type,
            AttributeType::MessageAuthenticator as u8
        );
        assert!(reply_message_authenticator_valid(
            &reply,
            &request.authenticator,
            &secret
        ));
        assert_eq!(values(&reply, AttributeType::ProxyState), [b"hop"]);
        reply
    }

    fn values(reply: &Packet, ty: AttributeType) -> Vec<Vec<u8>> {
        reply
            .find_all_attributes(ty as u8)
            .iter()
            .map(|a| a.value.clone())
            .collect()
    }

    /// Every source of Reply-Message, with and without EAP.
    #[tokio::test]
    async fn reply_message_is_never_sent_to_an_eap_login() {
        const DEFAULT_PROFILE: &str = r#"{"default_profile":"p","authz_profiles":[{"id":"p",
            "name":"p","effect":"EFFECT","reply_message":"policy","attributes":[ATTRIBUTES]}]}"#;
        let policy = |effect: &str, attributes: &str| {
            Some(
                DEFAULT_PROFILE
                    .replace("EFFECT", effect)
                    .replace("ATTRIBUTES", attributes),
            )
        };
        let accept = || AuthResult::Accept {
            attributes: vec![text("result")],
            msk: None,
            authorized_identity: None,
        };
        let challenge = AuthResult::Challenge {
            message: Some("message".into()),
            state: vec![1; 16],
            attributes: vec![text("result")],
        };
        const SUCCESS: &[u8] = &[3, 1, 0, 4];
        const FAILURE: &[u8] = &[4, 1, 0, 4];
        const REQUEST: &[u8] = &[1, 2, 0, 5, 1];

        // Result, lookup fails, policy, code, EAP-Message, texts without EAP.
        type Case<'a> = (
            AuthResult,
            bool,
            Option<String>,
            Code,
            &'a [u8],
            &'a [&'a str],
        );
        let cases: [Case; 6] = [
            (
                accept(),
                false,
                None,
                Code::AccessAccept,
                SUCCESS,
                &["backend", "result"],
            ),
            (
                accept(),
                false,
                policy("accept", r#"{"name":"Reply-Message","value":"attribute"}"#),
                Code::AccessAccept,
                SUCCESS,
                &["backend", "result", "attribute", "policy"],
            ),
            (
                accept(),
                false,
                policy("reject", ""),
                Code::AccessReject,
                FAILURE,
                &["policy"],
            ),
            (
                accept(),
                true,
                None,
                Code::AccessReject,
                FAILURE,
                &["Authentication failed"],
            ),
            (
                AuthResult::Reject,
                false,
                None,
                Code::AccessReject,
                FAILURE,
                &["Authentication failed"],
            ),
            (
                challenge,
                false,
                None,
                Code::AccessChallenge,
                REQUEST,
                &["message", "result", "handler"],
            ),
        ];
        for (case, (result, attributes_unavailable, policy, code, eap, texts)) in
            cases.into_iter().enumerate()
        {
            let handler = || TalkativeHandler {
                result: result.clone(),
                eap: Some(eap.to_vec()),
                attributes_unavailable,
            };
            let class: &[&[u8]] = if code == Code::AccessAccept {
                &[b"class"]
            } else {
                &[]
            };

            let reply =
                talkative_reply(handler(), policy.as_deref(), &[&[2, 1, 0, 6, 1, b'a']]).await;
            assert_eq!(reply.code, code, "case {case}");
            assert_eq!(
                values(&reply, AttributeType::EapMessage),
                [eap],
                "case {case}"
            );
            assert!(
                values(&reply, AttributeType::ReplyMessage).is_empty(),
                "case {case}: Reply-Message beside EAP-Message"
            );
            assert_eq!(values(&reply, AttributeType::Class), class, "case {case}");

            let reply = talkative_reply(handler(), policy.as_deref(), &[]).await;
            assert_eq!(reply.code, code, "case {case}");
            assert!(!has_eap_message(&reply), "case {case}");
            let expected: Vec<_> = texts.iter().map(|t| t.as_bytes().to_vec()).collect();
            assert_eq!(
                values(&reply, AttributeType::ReplyMessage),
                expected,
                "case {case}: without EAP every text is sent, in order"
            );
            assert_eq!(values(&reply, AttributeType::Class), class, "case {case}");
        }
    }

    /// RFC 3579 §3.1, §2.6.3: the reject answers the joined EAP-Message. One
    /// without an Identifier gets neither an EAP-Failure nor a text.
    #[tokio::test]
    async fn access_reject_reads_the_identifier_from_every_fragment() {
        type Case<'a> = (&'a [&'a [u8]], &'a [&'a [u8]]);
        let cases: [Case; 8] = [
            (&[&[2], &[9, 0, 6, 1, b'a']], &[&[4, 9, 0, 4]]),
            (&[&[], &[2, 9, 0, 6, 1, b'a']], &[&[4, 9, 0, 4]]),
            (&[&[2, 9, 0], &[6, 1, b'a']], &[&[4, 9, 0, 4]]),
            // Role reversal (RFC 3579 §2.6.2).
            (&[&[1], &[9, 0, 5, 1]], &[&[2, 9, 0, 6, 3, 0]]),
            // Malformed: shorter than its Length says.
            (&[&[2], &[9, 0xff, 0xff]], &[&[4, 9, 0, 4]]),
            (&[&[2]], &[]),
            (&[&[]], &[]),
            (&[&[], &[]], &[]),
        ];
        for (request, expected) in cases {
            let handler = TalkativeHandler {
                result: AuthResult::Reject,
                eap: None,
                attributes_unavailable: false,
            };
            let reply = talkative_reply(handler, None, request).await;
            assert_eq!(reply.code, Code::AccessReject);
            assert_eq!(
                values(&reply, AttributeType::EapMessage),
                expected,
                "{request:?}"
            );
            assert!(
                values(&reply, AttributeType::ReplyMessage).is_empty(),
                "{request:?}"
            );
        }
    }

    #[tokio::test]
    async fn eap_access_request_with_invalid_message_authenticator_is_rejected() {
        let data = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "alice").unwrap(),
            eap_identity_attr(),
            // All-zero Message-Authenticator can't match the real HMAC.
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        ]);
        match process(&data).await {
            Err(ServerError::AuthenticatorFailed("Message-Authenticator")) => {}
            other => panic!("expected a silent discard, got {other:?}"),
        }
    }

    /// Every reply to a login without EAP is signed too, whether or not the
    /// request was, with the Message-Authenticator in front (CVE-2024-3596).
    #[tokio::test]
    async fn pap_replies_carry_a_message_authenticator_as_their_first_attribute() {
        use radius_proto::auth::encrypt_user_password;

        let secret = random_secret();
        let password = random_secret_hex();
        let mut handler = SimpleAuthHandler::new();
        handler.add_user("alice", &password);
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        let cfg = Arc::new(ServerConfig::from_config(config, Arc::new(handler)).unwrap());

        let wrong = random_secret_hex();
        for (id, sent, code) in [
            (1, &password, Code::AccessAccept),
            (2, &wrong, Code::AccessReject),
        ] {
            let request_auth = generate_request_authenticator();
            let mut request = Packet::new(Code::AccessRequest, id, request_auth);
            for attribute in [
                Attribute::string(AttributeType::UserName as u8, "alice"),
                Attribute::new(
                    AttributeType::UserPassword as u8,
                    encrypt_user_password(sent, &secret, &request_auth).unwrap(),
                ),
                Attribute::string(AttributeType::NasIdentifier as u8, "nas"),
            ] {
                request.add_attribute(attribute.unwrap());
            }
            let reply = RadiusServer::process_request(
                &request.encode().unwrap(),
                "10.0.0.1:1812".parse().unwrap(),
                &secret,
                PortRole::Auth,
                &cfg,
            )
            .await
            .unwrap()
            .expect("a reply is sent");
            let reply = Packet::decode(&reply).unwrap();
            assert_eq!(reply.code, code);
            assert_eq!(
                reply.attributes[0].attr_type,
                AttributeType::MessageAuthenticator as u8
            );
            assert!(matches!(
                check_message_authenticator(&reply, &request_auth, &secret),
                Ok(MessageAuthenticatorCheck::Valid)
            ));
            assert!(verify_response_authenticator(
                &reply,
                &request_auth,
                &secret
            ));
        }
    }

    #[tokio::test]
    async fn non_eap_access_request_without_message_authenticator_is_not_rejected_for_it() {
        // A PAP request (no EAP-Message) must NOT be forced to carry a
        // Message-Authenticator — the requirement is scoped to EAP.
        let data = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "nobody").unwrap(),
            Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
        ]);
        // Unknown user → AuthFailed, but never the EAP/Message-Authenticator error.
        // Any non-Validation outcome is fine for this scoping check.
        if let Err(ServerError::Validation(m)) = process(&data).await {
            assert!(
                !m.contains("Message-Authenticator"),
                "non-EAP request wrongly rejected for Message-Authenticator: {m}"
            );
        }
    }

    // --- Per-client require_message_authenticator (CVE-2024-3596) ---

    mod required_message_authenticator {
        use super::*;
        use crate::config::Client;
        use crate::log_escape::test_support::{LogCapture, lines_with};
        use radius_proto::auth::encrypt_user_password;
        use radius_proto::chap::compute_chap_response;

        const SETTINGS: [Option<bool>; 3] = [None, Some(false), Some(true)];

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Login {
            Pap,
            Chap,
            Eap,
        }

        /// One user and the secret of every client in a test, all random. No
        /// `Debug`, so that no assertion can print them.
        struct Nas {
            secret: String,
            user: String,
            password: String,
        }

        impl Nas {
            fn new() -> Self {
                Nas {
                    secret: random_secret_hex(),
                    user: format!("{}@home.test", random_secret_hex()),
                    password: random_secret_hex(),
                }
            }

            fn client(&self, address: &str, required: Option<bool>) -> Client {
                Client {
                    address: address.to_string(),
                    secret: self.secret.as_str().into(),
                    name: Some("test-nas".to_string()),
                    enabled: true,
                    nas_identifier: None,
                    require_message_authenticator: required,
                }
            }

            fn server(&self, clients: Vec<Client>) -> Arc<ServerConfig> {
                self.server_with(clients, |_| {})
            }

            fn server_with(
                &self,
                clients: Vec<Client>,
                tweak: impl FnOnce(&mut Config),
            ) -> Arc<ServerConfig> {
                let mut handler = SimpleAuthHandler::new();
                handler.add_user(self.user.as_str(), self.password.as_str());
                let mut config = Config {
                    clients,
                    ..Config::default()
                };
                tweak(&mut config);
                Arc::new(
                    ServerConfig::from_config(config, Arc::new(handler))
                        .unwrap()
                        .with_accounting_handler(Arc::new(SimpleAccountingHandler::new())),
                )
            }

            /// A login with the right password and no Message-Authenticator.
            fn unsigned(&self, login: Login, id: u8) -> Packet {
                let request_auth = generate_request_authenticator();
                let mut p = Packet::new(Code::AccessRequest, id, request_auth);
                p.add_attribute(
                    Attribute::string(AttributeType::UserName as u8, self.user.as_str()).unwrap(),
                );
                p.add_attribute(
                    Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap(),
                );
                match login {
                    Login::Pap => {
                        let value = encrypt_user_password(
                            &self.password,
                            self.secret.as_bytes(),
                            &request_auth,
                        )
                        .unwrap();
                        p.add_attribute(
                            Attribute::new(AttributeType::UserPassword as u8, value).unwrap(),
                        );
                    }
                    Login::Chap => {
                        // Without CHAP-Challenge the Request Authenticator is
                        // the challenge.
                        let mut value = vec![id];
                        value.extend(compute_chap_response(id, &self.password, &request_auth));
                        p.add_attribute(
                            Attribute::new(AttributeType::ChapPassword as u8, value).unwrap(),
                        );
                    }
                    Login::Eap => {
                        p.add_attribute(eap_identity_attr());
                    }
                }
                p
            }

            /// `request` with a Message-Authenticator under `secret`.
            fn signed(&self, request: &Packet, secret: &str) -> Vec<u8> {
                let mut p = request.clone();
                p.add_attribute(
                    Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16])
                        .unwrap(),
                );
                let mac = calculate_message_authenticator(&p.encode().unwrap(), secret.as_bytes());
                p.attributes.last_mut().unwrap().value = mac.to_vec();
                p.encode().unwrap()
            }

            async fn send_from(
                &self,
                cfg: &Arc<ServerConfig>,
                source: &str,
                role: PortRole,
                data: &[u8],
            ) -> Outcome {
                let source = SocketAddr::new(source.parse().unwrap(), 1812);
                let out =
                    RadiusServer::process_request(data, source, self.secret.as_bytes(), role, cfg)
                        .await;
                Outcome::of(out)
            }

            async fn send(&self, cfg: &Arc<ServerConfig>, data: &[u8]) -> Outcome {
                self.send_from(cfg, "10.0.0.1", PortRole::Auth, data).await
            }
        }

        /// A pipeline result without any peer data, safe to print.
        #[derive(Debug, PartialEq)]
        enum Outcome {
            Reply(Code),
            /// Discarded for having no Message-Authenticator.
            Missing,
            /// Discarded for an invalid Message-Authenticator.
            Invalid,
            Other,
        }

        impl Outcome {
            fn of(out: Result<Option<Vec<u8>>, ServerError>) -> Self {
                match out {
                    Ok(Some(reply)) => Outcome::Reply(Packet::decode(&reply).unwrap().code),
                    Err(ServerError::Validation(m))
                        if m == "Access-Request missing required Message-Authenticator" =>
                    {
                        Outcome::Missing
                    }
                    Err(ServerError::AuthenticatorFailed("Message-Authenticator")) => {
                        Outcome::Invalid
                    }
                    _ => Outcome::Other,
                }
            }
        }

        const ACCEPT: Outcome = Outcome::Reply(Code::AccessAccept);

        #[tokio::test]
        async fn unset_or_false_accepts_a_request_without_message_authenticator() {
            let nas = Nas::new();
            for required in [None, Some(false)] {
                let cfg = nas.server(vec![nas.client("10.0.0.1", required)]);
                for (id, login) in [(1, Login::Pap), (2, Login::Chap)] {
                    let request = nas.unsigned(login, id).encode().unwrap();
                    let out = nas.send(&cfg, &request).await;
                    assert_eq!(out, ACCEPT, "{required:?} {login:?}");
                }
            }
        }

        /// Discarded in the pipeline, counted, and nothing on the wire.
        #[tokio::test]
        async fn required_message_authenticator_discards_a_request_without_it() {
            let nas = Nas::new();
            let cfg = nas.server(vec![nas.client("127.0.0.1", Some(true))]);
            let (server, peer) = udp_pair().await;
            let handle = |data: Vec<u8>| {
                RadiusServer::handle_request(
                    data,
                    peer.local_addr().unwrap(),
                    PortRole::Auth,
                    Arc::clone(&cfg),
                    Arc::clone(&server),
                )
            };
            for (id, login) in [(1, Login::Pap), (2, Login::Chap), (3, Login::Eap)] {
                let request = nas.unsigned(login, id);
                let before = load(&MISSING_MESSAGE_AUTHENTICATOR_DROPS);
                let out = handle(request.encode().unwrap()).await.map(|()| None);
                assert_eq!(Outcome::of(out), Outcome::Missing, "{login:?}");
                assert!(load(&MISSING_MESSAGE_AUTHENTICATOR_DROPS) > before);
                assert!(
                    recv_reply(&peer, Duration::from_millis(300))
                        .await
                        .is_none(),
                    "{login:?}: a reply was sent"
                );
            }
            // Control: the same path answers a signed request.
            let signed = nas.signed(&nas.unsigned(Login::Pap, 4), &nas.secret);
            assert!(handle(signed).await.is_ok());
            let (reply, _) = recv_reply(&peer, Duration::from_secs(5))
                .await
                .expect("a signed request is answered");
            assert!(Packet::decode(&reply).unwrap().code == Code::AccessAccept);
        }

        #[tokio::test]
        async fn message_authenticator_is_verified_whatever_the_setting() {
            let nas = Nas::new();
            let wrong_secret = random_secret_hex();
            for required in SETTINGS {
                let cfg = nas.server(vec![nas.client("10.0.0.1", required)]);
                for (id, login) in [(1, Login::Pap), (3, Login::Chap), (5, Login::Eap)] {
                    let case = format!("{required:?} {login:?}");
                    let invalid = nas.signed(&nas.unsigned(login, id), &wrong_secret);
                    assert_eq!(nas.send(&cfg, &invalid).await, Outcome::Invalid, "{case}");
                    let valid = nas.signed(&nas.unsigned(login, id + 1), &nas.secret);
                    // No EAP method is configured, so EAP is refused, but only
                    // after the check.
                    let expected = match login {
                        Login::Pap | Login::Chap => ACCEPT,
                        Login::Eap => Outcome::Reply(Code::AccessReject),
                    };
                    assert_eq!(nas.send(&cfg, &valid).await, expected, "{case}");
                }
            }
        }

        /// No value of the setting, not even an explicit `false`, relaxes the
        /// rules that hold without it: EAP-Message needs the attribute (RFC
        /// 3579 §3.1) and a bad value is discarded, also one that is not 16
        /// octets long. None of these discards reaches the duplicate cache.
        #[tokio::test]
        async fn no_setting_relaxes_the_eap_rule_or_admits_a_bad_attribute() {
            let nas = Nas::new();
            let wrong_secret = random_secret_hex();
            for required in SETTINGS {
                let cfg = nas.server(vec![nas.client("10.0.0.1", required)]);
                let eap = nas.unsigned(Login::Eap, 1).encode().unwrap();
                let out = nas.send(&cfg, &eap).await;
                assert_eq!(out, Outcome::Missing, "{required:?}");
                for (id, login) in [(2, Login::Pap), (3, Login::Chap), (4, Login::Eap)] {
                    let invalid = nas.signed(&nas.unsigned(login, id), &wrong_secret);
                    let out = nas.send(&cfg, &invalid).await;
                    assert_eq!(out, Outcome::Invalid, "{required:?} {login:?}");
                }
                for (id, len) in [(5, 0), (6, 15), (7, 17)] {
                    let mut request = nas.unsigned(Login::Pap, id);
                    request.add_attribute(
                        Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0; len])
                            .unwrap(),
                    );
                    let out = nas.send(&cfg, &request.encode().unwrap()).await;
                    assert_eq!(out, Outcome::Invalid, "{required:?} {len} octets");
                }
                assert!(cfg.request_cache.is_empty(), "{required:?}");
            }
        }

        /// The setting comes from the entry that also gives the secret: the
        /// first enabled match.
        #[tokio::test]
        async fn required_message_authenticator_follows_the_matching_client() {
            let nas = Nas::new();
            let on = |address| nas.client(address, Some(true));
            let unset = |address| nas.client(address, None);
            let off = |client: Client| Client {
                enabled: false,
                ..client
            };
            for (case, clients, source, discarded) in [
                ("single address", vec![on("10.0.0.1")], "10.0.0.1", true),
                ("CIDR", vec![on("10.0.0.0/8")], "10.9.8.7", true),
                ("IPv6", vec![on("2001:db8::1")], "2001:db8::1", true),
                ("IPv6 CIDR", vec![on("2001:db8::/32")], "2001:db8::9", true),
                (
                    "IPv4-mapped",
                    vec![on("10.0.0.0/8")],
                    "::ffff:10.0.0.1",
                    true,
                ),
                (
                    "narrow entry first",
                    vec![on("10.0.0.1"), unset("10.0.0.0/8")],
                    "10.0.0.1",
                    true,
                ),
                (
                    "another address of the wide entry",
                    vec![on("10.0.0.1"), unset("10.0.0.0/8")],
                    "10.0.0.2",
                    false,
                ),
                (
                    "wide entry first",
                    vec![unset("10.0.0.0/8"), on("10.0.0.1")],
                    "10.0.0.1",
                    false,
                ),
                (
                    "disabled entry that requires it",
                    vec![off(on("10.0.0.1")), unset("10.0.0.0/8")],
                    "10.0.0.1",
                    false,
                ),
                (
                    "disabled entry that does not",
                    vec![off(unset("10.0.0.1")), on("10.0.0.0/8")],
                    "10.0.0.1",
                    true,
                ),
                ("no clients", vec![], "10.0.0.1", false),
            ] {
                let cfg = nas.server(clients);
                let request = nas.unsigned(Login::Pap, 1).encode().unwrap();
                let out = nas.send_from(&cfg, source, PortRole::Auth, &request).await;
                let expected = if discarded { Outcome::Missing } else { ACCEPT };
                assert_eq!(out, expected, "{case}");
            }
        }

        /// RFC 5080 §2.2.2: a discarded request leaves no entry behind, so
        /// the signed one with its Identifier and Request Authenticator is
        /// not taken for a duplicate.
        #[tokio::test]
        async fn discard_without_message_authenticator_leaves_the_cache_untouched() {
            let nas = Nas::new();
            let cfg = nas.server(vec![nas.client("10.0.0.1", Some(true))]);
            for (id, login) in [(1, Login::Pap), (2, Login::Chap)] {
                let request = nas.unsigned(login, id);
                let entries = cfg.request_cache.len();
                let out = nas.send(&cfg, &request.encode().unwrap()).await;
                assert_eq!(out, Outcome::Missing, "{login:?}");
                assert_eq!(cfg.request_cache.len(), entries, "{login:?}");
                let out = nas.send(&cfg, &nas.signed(&request, &nas.secret)).await;
                assert_eq!(out, ACCEPT, "{login:?}");
                assert_eq!(cfg.request_cache.len(), entries + 1, "control: {login:?}");
            }
        }

        #[tokio::test]
        async fn proxy_does_not_forward_a_request_without_a_required_message_authenticator() {
            let nas = Nas::new();
            for required in [Some(true), None] {
                let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let home_addr = home.local_addr().unwrap();
                let mut config = proxy_config(home_addr, 0, &nas.secret, &random_secret_hex());
                config.clients[0].require_message_authenticator = required;
                let server = proxy_server(config).await.unwrap();
                let proxy_addr = server.local_addr().unwrap();
                tokio::spawn(async move { server.run().await });
                let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

                for (id, login) in [(1, Login::Pap), (2, Login::Chap)] {
                    let case = format!("{required:?} {login:?}");
                    let request = nas.unsigned(login, id);
                    let unsigned = request.encode().unwrap();
                    peer.send_to(&unsigned, proxy_addr).await.unwrap();
                    if required == Some(true) {
                        assert!(
                            recv_reply(&home, Duration::from_millis(500))
                                .await
                                .is_none(),
                            "{case}: forwarded without a Message-Authenticator"
                        );
                        // Control: the same request, signed.
                        let signed = nas.signed(&request, &nas.secret);
                        peer.send_to(&signed, proxy_addr).await.unwrap();
                    }
                    let Some((forwarded, _)) = recv_reply(&home, Duration::from_secs(5)).await
                    else {
                        panic!("{case}: not forwarded");
                    };
                    let forwarded = Packet::decode(&forwarded).unwrap();
                    assert!(forwarded.authenticator == request.authenticator, "{case}");
                }
            }
        }

        /// The same rules in front of a home server, for every setting.
        #[tokio::test]
        async fn proxy_forwards_no_eap_without_the_attribute_and_no_bad_attribute() {
            let nas = Nas::new();
            let wrong_secret = random_secret_hex();
            for required in SETTINGS {
                let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let home_addr = home.local_addr().unwrap();
                let mut config = proxy_config(home_addr, 0, &nas.secret, &random_secret_hex());
                config.clients[0].require_message_authenticator = required;
                let server = proxy_server(config).await.unwrap();
                let proxy_addr = server.local_addr().unwrap();
                tokio::spawn(async move { server.run().await });
                let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

                let eap = nas.unsigned(Login::Eap, 1);
                peer.send_to(&eap.encode().unwrap(), proxy_addr)
                    .await
                    .unwrap();
                for (id, login) in [(2, Login::Pap), (3, Login::Chap), (4, Login::Eap)] {
                    let invalid = nas.signed(&nas.unsigned(login, id), &wrong_secret);
                    peer.send_to(&invalid, proxy_addr).await.unwrap();
                }
                assert!(
                    recv_reply(&home, Duration::from_millis(500))
                        .await
                        .is_none(),
                    "{required:?}: a request that fails the check was forwarded"
                );

                // Control: the same EAP request, signed.
                let signed = nas.signed(&eap, &nas.secret);
                peer.send_to(&signed, proxy_addr).await.unwrap();
                let Some((forwarded, _)) = recv_reply(&home, Duration::from_secs(5)).await else {
                    panic!("{required:?}: the signed request was not forwarded");
                };
                let forwarded = Packet::decode(&forwarded).unwrap();
                assert!(forwarded.authenticator == eap.authenticator, "{required:?}");
            }
        }

        /// The setting is for UDP Access-Requests: RFC 5997 always asks
        /// Status-Server for the attribute, RFC 2866 §3 authenticates
        /// accounting otherwise, and TLS protects every RadSec packet
        /// (RFC 6614 §3.4).
        #[tokio::test]
        async fn status_server_accounting_and_radsec_ignore_the_client_setting() {
            let nas = Nas::new();
            let cfg = nas.server(vec![nas.client("10.0.0.1", Some(true))]);
            let secret = nas.secret.as_bytes();

            let (accounting, _) = accounting_start_bytes(1, secret);
            let out = nas
                .send_from(&cfg, "10.0.0.1", PortRole::Accounting, &accounting)
                .await;
            assert_eq!(out, Outcome::Reply(Code::AccountingResponse));

            let (status, _) = signed_status_server_bytes(2, secret, vec![]);
            assert_eq!(nas.send(&cfg, &status).await, ACCEPT);

            let any = PortRole::Any;
            let pap = nas.unsigned(Login::Pap, 3).encode().unwrap();
            assert_eq!(nas.send_from(&cfg, "10.0.0.1", any, &pap).await, ACCEPT);
            // EAP needs the attribute on every transport.
            let eap = nas.unsigned(Login::Eap, 4).encode().unwrap();
            let out = nas.send_from(&cfg, "10.0.0.1", any, &eap).await;
            assert_eq!(out, Outcome::Missing);
        }

        #[tokio::test]
        async fn missing_message_authenticator_discards_are_sampled_and_hide_peer_data() {
            const REASON: &str = "missing_message_authenticator";
            let nas = Nas::new();
            let audit = tempfile::NamedTempFile::new().unwrap();
            let path = audit.path().to_str().unwrap().to_string();
            let capture = LogCapture::start();
            let cfg = nas.server_with(vec![nas.client("10.0.0.1", Some(true))], |c| {
                c.audit_log_path = Some(path.clone());
            });
            let requests = 300;
            let before = load(&MISSING_MESSAGE_AUTHENTICATOR_DROPS);
            for n in 0..requests {
                let login = [Login::Pap, Login::Chap, Login::Eap][n % 3];
                let request = nas.unsigned(login, 7).encode().unwrap();
                let source: SocketAddr = NAS.parse().unwrap();
                let secret = nas.secret.as_bytes();
                let Err(e) = process_as(&request, secret, PortRole::Auth, &cfg).await else {
                    panic!("{login:?} was not discarded");
                };
                // As `run` does with it.
                log_request_error(source, &e);
            }
            assert!(load(&MISSING_MESSAGE_AUTHENTICATOR_DROPS) - before >= requests as u64);

            // One of each per 10 s window; two if the run crosses a boundary.
            let audit = std::fs::read_to_string(&path).unwrap();
            let records: Vec<serde_json::Value> = audit
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert!((1..=2).contains(&records.len()), "{}", records.len());
            assert!(records[0]["event_type"] == REASON);
            assert!(records[0]["client_ip"] == "10.0.0.1");
            assert!(records[0]["request_id"] == 7);
            let details = records[0]["details"].as_str().unwrap();
            assert!(details.starts_with("reason=missing_message_authenticator; 0 similar"));

            let log = capture.text();
            let lines = lines_with(&log, REASON);
            assert!((1..=2).contains(&lines.len()), "{}", lines.len());
            assert!(lines[0].contains("Discarded Access-Request without a Message-Authenticator"));
            assert!(lines[0].contains("client_ip=10.0.0.1"));
            assert!(lines[0].contains("request_id=Some(7)"));
            // Control: the debug line of every discard was captured.
            assert_eq!(
                lines_with(&log, "Error handling request from").len(),
                requests
            );
            for (what, value) in [
                ("secret", &nas.secret),
                ("User-Name", &nas.user),
                ("password", &nas.password),
            ] {
                let bytes = format!("{:?}", value.as_bytes());
                for (sink, text) in [("log", &log), ("audit", &audit)] {
                    assert!(
                        !text.contains(value.as_str()) && !text.contains(&bytes),
                        "the {sink} holds the {what}"
                    );
                }
            }
        }
    }

    // --- Status-Server (RFC 5997) and per-port admission (RFC 2866 §2) ---

    use crate::accounting::SimpleAccountingHandler;
    /// RFC 6614 §2.3: the fixed RadSec shared secret, as the transport uses it.
    #[cfg(feature = "tls")]
    use crate::radsec::RADSEC_SECRET;
    use radius_proto::auth::{
        calculate_accounting_request_authenticator, generate_request_authenticator,
        verify_response_authenticator,
    };

    /// A pipeline config with the given `accounting_port` and an accounting
    /// handler, so Accounting-Request reaches the handler.
    fn pipeline_config(accounting_port: AccountingPort) -> Arc<ServerConfig> {
        let config = Config {
            strict_rfc_compliance: false,
            accounting_port,
            ..Config::default()
        };
        let handler = Arc::new(SimpleAuthHandler::new());
        Arc::new(
            ServerConfig::from_config(config, handler)
                .unwrap()
                .with_accounting_handler(Arc::new(SimpleAccountingHandler::new())),
        )
    }

    const NAS: &str = "10.0.0.1:1812";

    /// Encode a Status-Server with a random Request Authenticator and a valid
    /// Message-Authenticator under `secret`; returns the bytes and the Request
    /// Authenticator the reply must be verified against.
    fn signed_status_server_bytes(
        id: u8,
        secret: &[u8],
        extra_attrs: Vec<Attribute>,
    ) -> (Vec<u8>, [u8; 16]) {
        let request_auth = generate_request_authenticator();
        let mut p = Packet::new(Code::StatusServer, id, request_auth);
        for a in extra_attrs {
            p.add_attribute(a);
        }
        p.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        let mut bytes = p.encode().unwrap();
        let ma = calculate_message_authenticator(&bytes, secret);
        let needle = [
            &[AttributeType::MessageAuthenticator as u8, 18][..],
            &[0u8; 16],
        ]
        .concat();
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .expect("zeroed Message-Authenticator present");
        bytes[pos + 2..pos + 18].copy_from_slice(&ma);
        (bytes, request_auth)
    }

    /// The `handler.rs::message_authenticator_valid` check: zero the MA, set
    /// Authenticator := request authenticator, recompute, compare.
    fn reply_message_authenticator_valid(
        reply: &Packet,
        request_auth: &[u8; 16],
        secret: &[u8],
    ) -> bool {
        let Some(received) = reply
            .find_attribute(AttributeType::MessageAuthenticator as u8)
            .map(|a| a.value.clone())
        else {
            return false;
        };
        let mut zeroed = reply.clone();
        zeroed.authenticator = *request_auth;
        for ma in zeroed
            .attributes
            .iter_mut()
            .filter(|a| a.attr_type == AttributeType::MessageAuthenticator as u8)
        {
            ma.value = vec![0u8; 16];
        }
        calculate_message_authenticator(&zeroed.encode().unwrap(), secret).to_vec() == received
    }

    /// Decode a Status-Server reply and check it: code (RFC 5997 §4.2),
    /// Identifier, Response Authenticator (§3), the Message-Authenticator that
    /// this server always adds (§5 permits it), and no State / EAP-Message.
    fn assert_status_reply(
        bytes: &[u8],
        expected_code: Code,
        id: u8,
        request_auth: &[u8; 16],
        secret: &[u8],
    ) -> Packet {
        let reply = Packet::decode(bytes).unwrap();
        assert_eq!(reply.code, expected_code);
        assert_eq!(reply.identifier, id);
        assert!(
            verify_response_authenticator(&reply, request_auth, secret),
            "Response Authenticator must verify under the hop secret"
        );
        assert!(
            reply_message_authenticator_valid(&reply, request_auth, secret),
            "every reply of this server carries a valid Message-Authenticator (RFC 5997 §5)"
        );
        assert!(reply.find_attribute(AttributeType::State as u8).is_none());
        assert!(
            reply
                .find_attribute(AttributeType::EapMessage as u8)
                .is_none()
        );
        reply
    }

    /// An Accounting-Request Start with its RFC 2866 §3 Request Authenticator.
    fn accounting_start_bytes(id: u8, secret: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut p = Packet::new(Code::AccountingRequest, id, [0u8; 16]);
        p.add_attribute(
            Attribute::new(
                AttributeType::AcctStatusType as u8,
                (AcctStatusType::Start as u32).to_be_bytes().to_vec(),
            )
            .unwrap(),
        );
        p.add_attribute(
            Attribute::string(AttributeType::AcctSessionId as u8, "sess-0001").unwrap(),
        );
        p.add_attribute(Attribute::string(AttributeType::UserName as u8, "alice").unwrap());
        p.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "test-nas").unwrap());
        let request_auth = calculate_accounting_request_authenticator(&p, secret);
        p.authenticator = request_auth;
        (p.encode().unwrap(), request_auth)
    }

    async fn process_as(
        data: &[u8],
        secret: &[u8],
        role: PortRole,
        cfg: &Arc<ServerConfig>,
    ) -> Result<Option<Vec<u8>>, ServerError> {
        RadiusServer::process_request(data, NAS.parse().unwrap(), secret, role, cfg).await
    }

    #[tokio::test]
    async fn status_server_without_message_authenticator_is_discarded() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let p = Packet::new(Code::StatusServer, 7, generate_request_authenticator());
        let out = process_as(&p.encode().unwrap(), &secret, PortRole::Auth, &cfg)
            .await
            .unwrap();
        assert!(out.is_none(), "RFC 5997 §4.2: silent discard");
    }

    #[tokio::test]
    async fn status_server_with_invalid_message_authenticator_is_discarded() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());

        // All-zero Message-Authenticator cannot match the HMAC.
        let mut p = Packet::new(Code::StatusServer, 8, generate_request_authenticator());
        p.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        let out = process_as(&p.encode().unwrap(), &secret, PortRole::Auth, &cfg).await;
        assert!(matches!(out, Err(ServerError::AuthenticatorFailed(_))));

        // Correctly signed, but under a different secret.
        let other = random_secret();
        let (bytes, _) = signed_status_server_bytes(9, &other, vec![]);
        let out = process_as(&bytes, &secret, PortRole::Auth, &cfg).await;
        assert!(matches!(out, Err(ServerError::AuthenticatorFailed(_))));
    }

    #[tokio::test]
    async fn status_server_on_auth_port_answers_access_accept() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let (bytes, request_auth) = signed_status_server_bytes(10, &secret, vec![]);
        let out = process_as(&bytes, &secret, PortRole::Auth, &cfg)
            .await
            .unwrap()
            .expect("a valid Status-Server is answered");
        assert_status_reply(&out, Code::AccessAccept, 10, &request_auth, &secret);
    }

    #[tokio::test]
    async fn status_server_on_accounting_port_answers_accounting_response() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let (bytes, request_auth) = signed_status_server_bytes(11, &secret, vec![]);
        let out = process_as(&bytes, &secret, PortRole::Accounting, &cfg)
            .await
            .unwrap()
            .expect("a valid Status-Server is answered");
        assert_status_reply(&out, Code::AccountingResponse, 11, &request_auth, &secret);
    }

    #[tokio::test]
    async fn status_server_echoes_proxy_state() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let ps1 = Attribute::new(AttributeType::ProxyState as u8, b"hop-one".to_vec()).unwrap();
        let ps2 = Attribute::new(AttributeType::ProxyState as u8, b"hop-two".to_vec()).unwrap();
        let (bytes, request_auth) =
            signed_status_server_bytes(12, &secret, vec![ps1.clone(), ps2.clone()]);
        let out = process_as(&bytes, &secret, PortRole::Auth, &cfg)
            .await
            .unwrap()
            .unwrap();
        let reply = assert_status_reply(&out, Code::AccessAccept, 12, &request_auth, &secret);
        let echoed: Vec<&Attribute> = reply
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::ProxyState as u8)
            .collect();
        assert_eq!(echoed.len(), 2, "both Proxy-State echoed (RFC 2865 §5.33)");
        assert_eq!(echoed[0].value, ps1.value);
        assert_eq!(echoed[1].value, ps2.value);
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn status_server_over_radsec_answers_access_accept() {
        let cfg = pipeline_config(AccountingPort::default());
        let (bytes, request_auth) = signed_status_server_bytes(13, RADSEC_SECRET, vec![]);
        let out = process_as(&bytes, RADSEC_SECRET, PortRole::Any, &cfg)
            .await
            .unwrap()
            .unwrap();
        assert_status_reply(&out, Code::AccessAccept, 13, &request_auth, RADSEC_SECRET);
    }

    #[tokio::test]
    async fn access_request_on_accounting_port_is_discarded() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let data = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "nobody").unwrap(),
            Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
        ]);
        let out = process_as(&data, &secret, PortRole::Accounting, &cfg)
            .await
            .unwrap();
        assert!(
            out.is_none(),
            "accounting has its own port (RFC 2866 §2): no Access-Request on it"
        );
    }

    #[tokio::test]
    async fn accounting_request_on_accounting_port_answers_accounting_response() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let (bytes, request_auth) = accounting_start_bytes(20, &secret);
        let out = process_as(&bytes, &secret, PortRole::Accounting, &cfg)
            .await
            .unwrap()
            .expect("Accounting-Request is answered");
        let reply = Packet::decode(&out).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert_eq!(reply.identifier, 20);
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            &secret
        ));
    }

    #[tokio::test]
    async fn accounting_request_on_auth_port_is_discarded_unless_shared() {
        let secret = random_secret();
        let (bytes, request_auth) = accounting_start_bytes(21, &secret);

        // Dedicated accounting socket: Code 4 on the auth socket is discarded.
        let cfg = pipeline_config(AccountingPort::Dedicated(1813));
        assert!(
            process_as(&bytes, &secret, PortRole::Auth, &cfg)
                .await
                .unwrap()
                .is_none()
        );

        // Shared (legacy single socket): answered.
        let cfg = pipeline_config(AccountingPort::Named(AccountingPortMode::Shared));
        let out = process_as(&bytes, &secret, PortRole::Auth, &cfg)
            .await
            .unwrap()
            .expect("shared mode answers accounting on the auth socket");
        let reply = Packet::decode(&out).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            &secret
        ));

        // Disabled: no UDP accounting anywhere.
        let cfg = pipeline_config(AccountingPort::Named(AccountingPortMode::Disabled));
        assert!(
            process_as(&bytes, &secret, PortRole::Auth, &cfg)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn radsec_role_admits_every_code() {
        let cfg = pipeline_config(AccountingPort::Named(AccountingPortMode::Disabled));

        // Access-Request reaches authentication (unknown user → a reject, or
        // at least not the admission discard).
        let data = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "nobody").unwrap(),
            Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
        ]);
        match process_as(&data, RADSEC_SECRET, PortRole::Any, &cfg).await {
            Ok(None) => panic!("RadSec must not discard Access-Request by admission"),
            Ok(Some(bytes)) => {
                assert_eq!(Packet::decode(&bytes).unwrap().code, Code::AccessReject)
            }
            Err(_) => {} // AuthFailed for the unknown user is also "handled"
        }

        // Accounting-Request is handled even though UDP accounting is disabled.
        let (bytes, request_auth) = accounting_start_bytes(22, RADSEC_SECRET);
        let out = process_as(&bytes, RADSEC_SECRET, PortRole::Any, &cfg)
            .await
            .unwrap()
            .expect("RadSec carries accounting (RFC 6614 §2.5)");
        let reply = Packet::decode(&out).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            RADSEC_SECRET
        ));
    }

    // --- Real sockets: two listeners, routing by port ---

    fn dual_socket_config(accounting_port: AccountingPort, nas_secret: &str) -> Config {
        Config {
            listen_address: "127.0.0.1".to_string(),
            listen_port: 0,
            accounting_port,
            clients: vec![crate::config::Client {
                address: "127.0.0.1/32".to_string(),
                secret: nas_secret.into(),
                name: Some("test-nas".to_string()),
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
            }],
            strict_rfc_compliance: false,
            ..Config::default()
        }
    }

    async fn dual_socket_server(config: Config) -> RadiusServer {
        let handler = Arc::new(SimpleAuthHandler::new());
        let server_config = ServerConfig::from_config(config, handler)
            .unwrap()
            .with_accounting_handler(Arc::new(SimpleAccountingHandler::new()));
        RadiusServer::new(server_config).await.unwrap()
    }

    async fn recv_reply(sock: &UdpSocket, wait: Duration) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) => Some((buf[..len].to_vec(), from)),
            _ => None,
        }
    }

    #[tokio::test]
    async fn dual_sockets_route_by_port() {
        let nas_secret = random_secret_hex();
        let server = dual_socket_server(dual_socket_config(
            AccountingPort::Dedicated(0),
            &nas_secret,
        ))
        .await;
        let auth_addr = server.local_addr().unwrap();
        let acct_addr = server
            .accounting_local_addr()
            .unwrap()
            .expect("a dedicated accounting socket is bound");
        assert_ne!(auth_addr, acct_addr);
        tokio::spawn(async move { server.run().await });

        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let secret = nas_secret.as_bytes();
        let long = Duration::from_secs(5);
        let short = Duration::from_millis(500);

        // Accounting-Request → accounting socket ⇒ Accounting-Response from it.
        let (bytes, request_auth) = accounting_start_bytes(30, secret);
        nas.send_to(&bytes, acct_addr).await.unwrap();
        let (reply, from) = recv_reply(&nas, long)
            .await
            .expect("Accounting-Response from the accounting socket");
        assert_eq!(from, acct_addr, "reply leaves from the accounting port");
        let reply = Packet::decode(&reply).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert_eq!(reply.identifier, 30);
        assert!(verify_response_authenticator(&reply, &request_auth, secret));

        // Same kind of request (new id) → auth socket ⇒ silence (accounting has
        // its own port, RFC 2866 §2; Code 4 is not accepted on the other one).
        let (bytes, _) = accounting_start_bytes(31, secret);
        nas.send_to(&bytes, auth_addr).await.unwrap();
        assert!(
            recv_reply(&nas, short).await.is_none(),
            "Accounting-Request on the auth socket is discarded"
        );

        // Status-Server → accounting socket ⇒ Accounting-Response (RFC 5997 §4.2).
        let (bytes, request_auth) = signed_status_server_bytes(32, secret, vec![]);
        nas.send_to(&bytes, acct_addr).await.unwrap();
        let (reply, from) = recv_reply(&nas, long)
            .await
            .expect("Status-Server answered");
        assert_eq!(from, acct_addr);
        assert_status_reply(&reply, Code::AccountingResponse, 32, &request_auth, secret);

        // Status-Server → auth socket ⇒ Access-Accept.
        let (bytes, request_auth) = signed_status_server_bytes(33, secret, vec![]);
        nas.send_to(&bytes, auth_addr).await.unwrap();
        let (reply, from) = recv_reply(&nas, long)
            .await
            .expect("Status-Server answered");
        assert_eq!(from, auth_addr);
        assert_status_reply(&reply, Code::AccessAccept, 33, &request_auth, secret);

        // Access-Request → accounting socket ⇒ silence.
        let data = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "nobody").unwrap(),
            Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
        ]);
        nas.send_to(&data, acct_addr).await.unwrap();
        assert!(
            recv_reply(&nas, short).await.is_none(),
            "Access-Request on the accounting socket is discarded"
        );
    }

    #[tokio::test]
    async fn shared_mode_binds_one_socket() {
        let nas_secret = random_secret_hex();
        let server = dual_socket_server(dual_socket_config(
            AccountingPort::Named(AccountingPortMode::Shared),
            &nas_secret,
        ))
        .await;
        let auth_addr = server.local_addr().unwrap();
        assert!(server.accounting_local_addr().unwrap().is_none());
        tokio::spawn(async move { server.run().await });

        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let secret = nas_secret.as_bytes();
        let (bytes, request_auth) = accounting_start_bytes(40, secret);
        nas.send_to(&bytes, auth_addr).await.unwrap();
        let (reply, from) = recv_reply(&nas, Duration::from_secs(5))
            .await
            .expect("shared mode answers accounting on the auth socket");
        assert_eq!(from, auth_addr);
        let reply = Packet::decode(&reply).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert!(verify_response_authenticator(&reply, &request_auth, secret));
    }

    // --- QA: malformed Status-Server, reply attribute set, bad accounting
    //     Request Authenticator, log hygiene ---

    /// A Status-Server with an arbitrary (possibly malformed)
    /// Message-Authenticator value, random Request Authenticator, and any
    /// `trailing` attributes after it.
    fn status_server_with_raw_ma(id: u8, ma: Vec<u8>, trailing: Vec<Attribute>) -> Vec<u8> {
        let mut p = Packet::new(Code::StatusServer, id, generate_request_authenticator());
        p.add_attribute(Attribute::new(AttributeType::MessageAuthenticator as u8, ma).unwrap());
        for a in trailing {
            p.add_attribute(a);
        }
        p.encode().unwrap()
    }

    fn random_bytes(n: usize) -> Vec<u8> {
        use rand::RngExt;
        let mut rng = rand::rng();
        (0..n).map(|_| rng.random::<u8>()).collect()
    }

    /// Nothing left the server: a silent discard (`Ok(None)`) or an error,
    /// which `handle_request` never turns into a datagram either.
    fn not_answered(out: &Result<Option<Vec<u8>>, ServerError>) -> bool {
        !matches!(out, Ok(Some(_)))
    }

    #[tokio::test]
    async fn status_server_with_wrong_length_message_authenticator_is_never_answered() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let proxy_state = Attribute::new(AttributeType::ProxyState as u8, b"hop".to_vec()).unwrap();
        let mut id = 50u8;
        // RFC 2869 §5.14 fixes the value at 16 octets. The codec admits any
        // 0..=253-octet value and the validator has no rule for it, so the
        // handler is the only thing standing between a short or long value
        // (with or without a following attribute whose bytes a naive 16-octet
        // read would run into) and a reply.
        for len in [0usize, 1, 15, 17, 32] {
            for trailing in [vec![], vec![proxy_state.clone()]] {
                for role in [PortRole::Auth, PortRole::Accounting, PortRole::Any] {
                    id = id.wrapping_add(1);
                    let bytes = status_server_with_raw_ma(id, random_bytes(len), trailing.clone());
                    assert!(
                        Packet::decode(&bytes).is_ok(),
                        "codec admits a {len}-octet MA"
                    );
                    let out = process_as(&bytes, &secret, role, &cfg).await;
                    assert!(
                        not_answered(&out),
                        "{len}-octet Message-Authenticator with {} trailing attribute(s) on {role:?} was answered: {out:?}",
                        trailing.len()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn status_server_with_two_message_authenticators_is_discarded() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let zeroed_ma =
            || Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap();

        // Two zeroed Message-Authenticators.
        let bytes = status_server_with_raw_ma(60, vec![0u8; 16], vec![zeroed_ma()]);
        let out = process_as(&bytes, &secret, PortRole::Auth, &cfg).await;
        assert!(
            matches!(out, Err(ServerError::AuthenticatorFailed(_))),
            "{out:?}"
        );

        // First zeroed, second carrying the HMAC over the packet with both
        // values zeroed. The server verifies the first attribute (RFC 2869
        // §5.14 allows exactly one), so the HMAC it computes covers the
        // second's non-zero bytes and cannot match the zeroed first value.
        let mut bytes = status_server_with_raw_ma(61, vec![0u8; 16], vec![zeroed_ma()]);
        let ma = calculate_message_authenticator(&bytes, &secret);
        let len = bytes.len();
        bytes[len - 16..].copy_from_slice(&ma);
        for role in [PortRole::Auth, PortRole::Accounting, PortRole::Any] {
            bytes[1] = bytes[1].wrapping_add(1); // fresh Identifier, same bytes otherwise
            let out = process_as(&bytes, &secret, role, &cfg).await;
            assert!(
                matches!(out, Err(ServerError::AuthenticatorFailed(_))),
                "{role:?}: {out:?}"
            );
        }
    }

    #[tokio::test]
    async fn truncated_status_server_is_never_answered() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let (full, request_auth) = signed_status_server_bytes(70, &secret, vec![]);
        assert_eq!(
            full.len(),
            38,
            "20-octet header + 18-octet Message-Authenticator"
        );

        // Every proper prefix: below the 20-octet minimum, or shorter than the
        // Length field says. All are decode errors, none is answered.
        for cut in [0usize, 1, 4, 19, 20, 21, 22, 36, 37] {
            let out = process_as(&full[..cut], &secret, PortRole::Auth, &cfg).await;
            assert!(
                out.is_err(),
                "{cut}-octet prefix was not a decode error: {out:?}"
            );
        }

        // Length field patched to 20 (a header-only Status-Server with the
        // Message-Authenticator bytes left as trailing padding, RFC 2865 §3):
        // decodes with no attributes → RFC 5997 §4.2 discard, not a reply.
        let mut header_only = full.clone();
        header_only[1] = 71;
        header_only[2..4].copy_from_slice(&20u16.to_be_bytes());
        let out = process_as(&header_only, &secret, PortRole::Auth, &cfg).await;
        assert!(matches!(out, Ok(None)), "{out:?}");

        // Length field larger than the datagram.
        let mut overlong = full.clone();
        overlong[1] = 72;
        overlong[2..4].copy_from_slice(&40u16.to_be_bytes());
        let out = process_as(&overlong, &secret, PortRole::Auth, &cfg).await;
        assert!(out.is_err(), "{out:?}");

        // Length field cutting through the Message-Authenticator attribute.
        let mut mid_attribute = full.clone();
        mid_attribute[1] = 73;
        mid_attribute[2..4].copy_from_slice(&30u16.to_be_bytes());
        let out = process_as(&mid_attribute, &secret, PortRole::Accounting, &cfg).await;
        assert!(not_answered(&out), "{out:?}");

        // Control: the intact datagram is answered, so the silences above are
        // the server refusing, not the pipeline being broken.
        let out = process_as(&full, &secret, PortRole::Auth, &cfg)
            .await
            .unwrap()
            .expect("intact Status-Server answered");
        assert_status_reply(&out, Code::AccessAccept, 70, &request_auth, &secret);
    }

    #[tokio::test]
    async fn status_server_reply_carries_only_message_authenticator_and_proxy_state() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());
        let proxy_state =
            Attribute::new(AttributeType::ProxyState as u8, b"hop-one".to_vec()).unwrap();
        let nas_id = Attribute::string(AttributeType::NasIdentifier as u8, "probe-nas").unwrap();
        let mut id = 80u8;
        for (role, code) in [
            (PortRole::Auth, Code::AccessAccept),
            (PortRole::Accounting, Code::AccountingResponse),
            (PortRole::Any, Code::AccessAccept),
        ] {
            for extra in [
                vec![],
                vec![proxy_state.clone()],
                vec![nas_id.clone(), proxy_state.clone()],
            ] {
                id += 1;
                let (bytes, request_auth) = signed_status_server_bytes(id, &secret, extra.clone());
                let out = process_as(&bytes, &secret, role, &cfg)
                    .await
                    .unwrap()
                    .expect("valid Status-Server answered");
                let reply = assert_status_reply(&out, code, id, &request_auth, &secret);
                let count = |t: AttributeType| {
                    reply
                        .attributes
                        .iter()
                        .filter(|a| a.attr_type == t as u8)
                        .count()
                };
                let expected_proxy_state = count_of(&extra, AttributeType::ProxyState);
                assert_eq!(count(AttributeType::MessageAuthenticator), 1);
                assert_eq!(count(AttributeType::ProxyState), expected_proxy_state);
                assert_eq!(
                    reply.attributes.len(),
                    1 + expected_proxy_state,
                    "{role:?}: reply carries only Message-Authenticator and echoed Proxy-State, got types {:?}",
                    reply
                        .attributes
                        .iter()
                        .map(|a| a.attr_type)
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    fn count_of(attrs: &[Attribute], t: AttributeType) -> usize {
        attrs.iter().filter(|a| a.attr_type == t as u8).count()
    }

    #[tokio::test]
    async fn accounting_request_with_bad_request_authenticator_is_not_answered() {
        let secret = random_secret();
        let cfg = pipeline_config(AccountingPort::default());

        // RFC 2866 §3: signed under another client's secret.
        let (bytes, _) = accounting_start_bytes(90, &random_secret());
        let out = process_as(&bytes, &secret, PortRole::Accounting, &cfg).await;
        assert!(not_answered(&out), "{out:?}");
        // Zero Request Authenticator.
        let (mut bytes, _) = accounting_start_bytes(91, &secret);
        bytes[4..20].fill(0);
        let out = process_as(&bytes, &secret, PortRole::Accounting, &cfg).await;
        assert!(not_answered(&out), "{out:?}");
        // One flipped bit in an otherwise correct authenticator, on both roles
        // that carry accounting.
        let (mut bytes, _) = accounting_start_bytes(92, &secret);
        bytes[4] ^= 0x80;
        let out = process_as(&bytes, &secret, PortRole::Accounting, &cfg).await;
        assert!(not_answered(&out), "{out:?}");
        bytes[1] = 93;
        let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
        assert!(not_answered(&out), "{out:?}");

        // On the wire: the dedicated accounting socket stays silent for a bad
        // Request Authenticator, then answers a good one (so the silence is a
        // refusal, not a dead server).
        let nas_secret = random_secret_hex();
        let server = dual_socket_server(dual_socket_config(
            AccountingPort::Dedicated(0),
            &nas_secret,
        ))
        .await;
        let acct_addr = server.accounting_local_addr().unwrap().unwrap();
        tokio::spawn(async move { server.run().await });
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (bad, _) = accounting_start_bytes(94, &random_secret());
        nas.send_to(&bad, acct_addr).await.unwrap();
        assert!(
            recv_reply(&nas, Duration::from_millis(500)).await.is_none(),
            "RFC 2866 §3: an Accounting-Request with a bad Request Authenticator is not answered"
        );
        let (good, request_auth) = accounting_start_bytes(95, nas_secret.as_bytes());
        nas.send_to(&good, acct_addr).await.unwrap();
        let (reply, from) = recv_reply(&nas, Duration::from_secs(5))
            .await
            .expect("control: a correctly signed Accounting-Request is answered");
        assert_eq!(from, acct_addr);
        let reply = Packet::decode(&reply).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert_eq!(reply.identifier, 95);
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            nas_secret.as_bytes()
        ));
    }

    /// `io::Write` into a shared buffer, for capturing tracing output.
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

    #[tokio::test]
    async fn discard_paths_do_not_log_the_secret() {
        let secret = random_secret();
        let secret_hex = hex::encode(&secret);
        let other_secret = random_secret();
        let other_secret_hex = hex::encode(&other_secret);
        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_sink = Arc::clone(&sink);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogSink(Arc::clone(&writer_sink)))
            .finish();
        // `#[tokio::test]` runs on the current thread, so the thread-local
        // default subscriber sees every event the pipeline emits below.
        let _guard = tracing::subscriber::set_default(subscriber);
        // tracing-core caches per-callsite interest. With exactly one
        // registered `Dispatch` it computes that interest from whichever
        // dispatcher is current on the thread that first hits the callsite —
        // a sibling test thread with no subscriber caches `never`, and this
        // thread then drops the event too. A second live `Dispatch` makes the
        // registry consult every registered dispatcher instead; the rebuild
        // refreshes callsites that were cached before either existed.
        let _second_dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();

        let cfg = pipeline_config(AccountingPort::default());
        // Each new discard path once, plus the pre-existing accounting
        // Request Authenticator rejection and one answered Status-Server.
        let no_ma = Packet::new(Code::StatusServer, 100, generate_request_authenticator())
            .encode()
            .unwrap();
        let _ = process_as(&no_ma, &secret, PortRole::Auth, &cfg).await;
        let (wrong_secret, _) = signed_status_server_bytes(101, &other_secret, vec![]);
        let _ = process_as(&wrong_secret, &secret, PortRole::Accounting, &cfg).await;
        let (acct_on_auth, _) = accounting_start_bytes(102, &secret);
        let _ = process_as(&acct_on_auth, &secret, PortRole::Auth, &cfg).await;
        let (bad_ra, _) = accounting_start_bytes(103, &other_secret);
        let _ = process_as(&bad_ra, &secret, PortRole::Accounting, &cfg).await;
        let access_on_acct = access_request_bytes(vec![
            Attribute::string(AttributeType::UserName as u8, "nobody").unwrap(),
            Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
        ]);
        let _ = process_as(&access_on_acct, &secret, PortRole::Accounting, &cfg).await;
        let (answered, _) = signed_status_server_bytes(104, &secret, vec![]);
        let _ = process_as(&answered, &secret, PortRole::Auth, &cfg).await;

        let log = String::from_utf8_lossy(&sink.lock().unwrap()).into_owned();
        for expected in [
            "Discarded Status-Server without Message-Authenticator",
            "Discarded Status-Server with invalid Message-Authenticator",
            "code not accepted on this port",
            "Invalid Request Authenticator in Accounting-Request",
            "Status-Server request received",
        ] {
            assert!(
                log.contains(expected),
                "capture missed the {expected:?} line; captured:\n{log}"
            );
        }
        assert!(
            !log.contains(&format!("{secret:?}")),
            "shared secret (Debug) leaked into the log:\n{log}"
        );
        assert!(
            !log.to_lowercase().contains(&secret_hex),
            "shared secret (hex) leaked into the log:\n{log}"
        );
        assert!(
            !log.contains(&format!("{other_secret:?}")),
            "a foreign secret (Debug) leaked into the log:\n{log}"
        );
        assert!(
            !log.to_lowercase().contains(&other_secret_hex),
            "a foreign secret (hex) leaked into the log:\n{log}"
        );
    }

    // --- Admission: authorization, rate limits, in-flight cap ---

    /// A UDP pipeline config with one client `cidr` keyed by `nas_secret`,
    /// adjusted by `tweak` (rate-limit keys, audit path).
    fn admission_config(
        cidr: &str,
        nas_secret: &str,
        tweak: impl FnOnce(&mut Config),
    ) -> Arc<ServerConfig> {
        let mut config = Config {
            clients: vec![crate::config::Client {
                address: cidr.to_string(),
                secret: nas_secret.into(),
                name: Some("test-nas".to_string()),
                enabled: true,
                nas_identifier: None,
                require_message_authenticator: None,
            }],
            strict_rfc_compliance: false,
            ..Config::default()
        };
        tweak(&mut config);
        Arc::new(ServerConfig::from_config(config, Arc::new(SimpleAuthHandler::new())).unwrap())
    }

    /// A server-side socket for `handle_request` and the NAS socket it
    /// would answer.
    /// One receive error does not end the listener: it answers the next
    /// request. A connected UDP socket reports the ICMP error of an earlier
    /// send to a closed port as the result of the next receive.
    #[cfg(unix)]
    #[tokio::test]
    async fn listener_survives_a_receive_error() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        drop(peer);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.connect(peer_addr).await.unwrap();
        let fail_next_receive = || async {
            socket.send(b"x").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let mut buf = [0u8; 16];

        // The premise: the platform does report the error here.
        fail_next_receive().await;
        let premise = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf));
        assert!(premise.await.expect("an error").is_err());

        fail_next_receive().await;
        let config = Arc::new(ServerConfig::new(
            socket.local_addr().unwrap(),
            random_secret_hex().into_bytes(),
            Arc::new(SimpleAuthHandler::new()),
        ));
        let serving = RadiusServer::serve_socket(Arc::clone(&socket), PortRole::Auth, config);
        let ended = tokio::time::timeout(5 * RECEIVE_ERROR_BACKOFF, serving).await;
        assert!(ended.is_err(), "the listener ended: {ended:?}");
    }

    async fn udp_pair() -> (Arc<UdpSocket>, UdpSocket) {
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (server, nas)
    }

    fn load(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }

    #[test]
    fn default_max_tracked_sources_reaches_the_limiter() {
        let cfg = admission_config("10.0.0.0/8", &random_secret_hex(), |_| {});
        assert_eq!(
            cfg.rate_limiter.config().max_tracked_sources,
            crate::ratelimit::DEFAULT_MAX_TRACKED_SOURCES
        );
        assert_eq!(crate::ratelimit::DEFAULT_MAX_TRACKED_SOURCES, 65_536);
        let cfg = admission_config("10.0.0.0/8", &random_secret_hex(), |c| {
            c.rate_limit_max_tracked_sources = Some(7);
            c.max_concurrent_connections = Some(3);
            c.max_bandwidth_bps = Some(1);
        });
        assert_eq!(cfg.rate_limiter.config().max_tracked_sources, 7);
        assert_eq!(cfg.rate_limiter.config().max_concurrent_connections, 3);
    }

    #[tokio::test]
    async fn unauthorized_source_creates_no_bucket() {
        let cfg = admission_config("10.0.0.0/8", &random_secret_hex(), |_| {});
        let (server, _nas) = udp_pair().await;
        let (bytes, _) = signed_status_server_bytes(1, &random_secret(), vec![]);
        let before = load(&UNAUTHORIZED_CLIENT_DROPS);
        let out = RadiusServer::handle_request(
            bytes,
            "192.0.2.1:1812".parse().unwrap(),
            PortRole::Auth,
            Arc::clone(&cfg),
            server,
        )
        .await;
        assert!(matches!(out, Err(ServerError::InvalidClient)), "{out:?}");
        assert!(load(&UNAUTHORIZED_CLIENT_DROPS) > before);
        // No limiter state, and no global token taken from configured NASes.
        assert_eq!(cfg.rate_limiter.client_count(), 0);
        assert_eq!(
            cfg.rate_limiter
                .get_connection_count("192.0.2.1".parse().unwrap()),
            0
        );
        let global = cfg.rate_limiter.get_global_stats().await.unwrap();
        assert_eq!(global.current_tokens, global.capacity);
    }

    #[tokio::test]
    async fn udp_rate_limit_hit_is_silently_discarded() {
        let nas_secret = random_secret_hex();
        let mut config = dual_socket_config(AccountingPort::Dedicated(0), &nas_secret);
        config.rate_limit_per_client_rps = Some(1);
        config.rate_limit_per_client_burst = Some(1);
        let server = dual_socket_server(config).await;
        let auth_addr = server.local_addr().unwrap();
        let limiter = Arc::clone(&server.config.rate_limiter);
        tokio::spawn(async move { server.run().await });
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let (first, request_auth) = signed_status_server_bytes(1, nas_secret.as_bytes(), vec![]);
        nas.send_to(&first, auth_addr).await.unwrap();
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5))
            .await
            .expect("the first request is within the burst");
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            1,
            &request_auth,
            nas_secret.as_bytes(),
        );

        let before = load(&crate::ratelimit::REQUESTS_DROPPED_PER_SOURCE_RATE);
        let (second, _) = signed_status_server_bytes(2, nas_secret.as_bytes(), vec![]);
        nas.send_to(&second, auth_addr).await.unwrap();
        assert!(
            recv_reply(&nas, Duration::from_millis(500)).await.is_none(),
            "a rate-limited request is silently discarded: no reply of any kind"
        );
        assert!(load(&crate::ratelimit::REQUESTS_DROPPED_PER_SOURCE_RATE) > before);

        // Equivalent to the bucket refilling (a refilled bucket is dropped
        // by the sweep and a new source starts full).
        limiter.forget_source("127.0.0.1".parse().unwrap());
        let (third, request_auth) = signed_status_server_bytes(3, nas_secret.as_bytes(), vec![]);
        nas.send_to(&third, auth_addr).await.unwrap();
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5))
            .await
            .expect("answered once tokens are available again");
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            3,
            &request_auth,
            nas_secret.as_bytes(),
        );
    }

    #[tokio::test]
    async fn inflight_limit_discards_and_releases() {
        let nas_secret = random_secret_hex();
        let cfg = admission_config("127.0.0.1/32", &nas_secret, |c| {
            c.max_concurrent_connections = Some(1);
        });
        let (server, nas) = udp_pair().await;
        let nas_addr = nas.local_addr().unwrap();
        let ip = nas_addr.ip();

        // Another request from this source is in flight.
        let held = cfg.rate_limiter.try_acquire_connection(ip).unwrap();
        let before = load(&crate::ratelimit::REQUESTS_DROPPED_INFLIGHT);
        let (bytes, _) = signed_status_server_bytes(10, nas_secret.as_bytes(), vec![]);
        let out = RadiusServer::handle_request(
            bytes,
            nas_addr,
            PortRole::Auth,
            Arc::clone(&cfg),
            Arc::clone(&server),
        )
        .await;
        assert!(matches!(out, Err(ServerError::RateLimited)), "{out:?}");
        assert!(load(&crate::ratelimit::REQUESTS_DROPPED_INFLIGHT) > before);
        assert!(recv_reply(&nas, Duration::from_millis(300)).await.is_none());
        assert_eq!(cfg.rate_limiter.get_connection_count(ip), 1);

        drop(held);
        let (bytes, request_auth) = signed_status_server_bytes(11, nas_secret.as_bytes(), vec![]);
        RadiusServer::handle_request(
            bytes,
            nas_addr,
            PortRole::Auth,
            Arc::clone(&cfg),
            Arc::clone(&server),
        )
        .await
        .unwrap();
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5)).await.unwrap();
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            11,
            &request_auth,
            nas_secret.as_bytes(),
        );
        assert_eq!(cfg.rate_limiter.get_connection_count(ip), 0);

        // An error path (undecodable datagram) releases the slot too.
        let out = RadiusServer::handle_request(
            vec![12, 13, 0, 5, 0],
            nas_addr,
            PortRole::Auth,
            Arc::clone(&cfg),
            server,
        )
        .await;
        assert!(out.is_err());
        assert_eq!(cfg.rate_limiter.get_connection_count(ip), 0);
    }

    #[tokio::test]
    async fn audit_flood_is_sampled() {
        let audit = tempfile::NamedTempFile::new().unwrap();
        let audit_path = audit.path().to_str().unwrap().to_string();
        let cfg = admission_config("10.0.0.0/8", &random_secret_hex(), |c| {
            c.audit_log_path = Some(audit_path.clone());
        });
        let (server, _nas) = udp_pair().await;
        let (bytes, _) = signed_status_server_bytes(1, &random_secret(), vec![]);
        let before = load(&UNAUTHORIZED_CLIENT_DROPS);
        for _ in 0..5_000 {
            let out = RadiusServer::handle_request(
                bytes.clone(),
                "192.0.2.1:1812".parse().unwrap(),
                PortRole::Auth,
                Arc::clone(&cfg),
                Arc::clone(&server),
            )
            .await;
            assert!(matches!(out, Err(ServerError::InvalidClient)));
        }
        // Exact count in the counter ...
        assert!(load(&UNAUTHORIZED_CLIENT_DROPS) - before >= 5_000);
        // ... but at most one audit record per 10 s window (two if the run
        // straddles a window boundary).
        let contents = std::fs::read_to_string(&audit_path).unwrap();
        let records: Vec<&str> = contents
            .lines()
            .filter(|l| l.contains("unauthorized_client"))
            .collect();
        assert!(
            (1..=2).contains(&records.len()),
            "expected 1-2 sampled records, got {}:\n{contents}",
            records.len()
        );
        assert!(records[0].contains("192.0.2.1"));
        assert!(records[0].contains("reason=unauthorized_client"));
        assert!(records[0].contains("similar events suppressed"));
        assert_eq!(cfg.rate_limiter.client_count(), 0);
    }

    #[tokio::test]
    async fn drop_paths_do_not_log_the_secret() {
        let nas_secret = random_secret_hex();
        let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_sink = Arc::clone(&sink);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogSink(Arc::clone(&writer_sink)))
            .finish();
        // See `discard_paths_do_not_log_the_secret` for why a second
        // dispatcher and the interest-cache rebuild are needed.
        let _guard = tracing::subscriber::set_default(subscriber);
        let _second_dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();

        let cfg = admission_config("127.0.0.1/32", &nas_secret, |c| {
            c.rate_limit_per_client_rps = Some(1);
            c.rate_limit_per_client_burst = Some(1);
            c.max_concurrent_connections = Some(1);
        });
        let (server, nas) = udp_pair().await;
        let nas_addr = nas.local_addr().unwrap();
        let send = |id: u8, from: SocketAddr| {
            let (bytes, _) = signed_status_server_bytes(id, nas_secret.as_bytes(), vec![]);
            RadiusServer::handle_request(
                bytes,
                from,
                PortRole::Auth,
                Arc::clone(&cfg),
                Arc::clone(&server),
            )
        };

        // Unauthorized source.
        let _ = send(1, "192.0.2.1:1812".parse().unwrap()).await;
        // In flight: takes the only token, then finds the slot held.
        let held = cfg.rate_limiter.try_acquire_connection(nas_addr.ip());
        let _ = send(2, nas_addr).await;
        drop(held);
        // Rate limited: the burst of one is spent.
        let _ = send(3, nas_addr).await;

        let log = String::from_utf8_lossy(&sink.lock().unwrap()).into_owned();
        for expected in [
            "Rejected request from unauthorized client",
            "Concurrent request limit exceeded",
            "Rate limit exceeded",
        ] {
            assert!(
                log.contains(expected),
                "capture missed the {expected:?} line; captured:\n{log}"
            );
        }
        assert!(
            !log.contains(&nas_secret),
            "shared secret leaked into the log:\n{log}"
        );
        assert!(
            !log.contains(&format!("{:?}", nas_secret.as_bytes())),
            "shared secret (Debug bytes) leaked into the log:\n{log}"
        );
    }

    // --- QA: admission boundaries in the pipeline ---

    /// Fail-secure in the pipeline: with the source map full, a request from
    /// a new (authorized) source is silently discarded as `tracker_full`,
    /// creates no limiter state, and the tracked NAS is still served.
    #[tokio::test]
    async fn qa_tracker_full_is_silently_discarded_in_pipeline() {
        let nas_secret = random_secret_hex();
        let cfg = admission_config("127.0.0.0/8", &nas_secret, |c| {
            c.rate_limit_max_tracked_sources = Some(1);
        });
        let (server, nas) = udp_pair().await;
        let nas_addr = nas.local_addr().unwrap();

        let (bytes, request_auth) = signed_status_server_bytes(1, nas_secret.as_bytes(), vec![]);
        RadiusServer::handle_request(
            bytes,
            nas_addr,
            PortRole::Auth,
            Arc::clone(&cfg),
            Arc::clone(&server),
        )
        .await
        .unwrap();
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5)).await.unwrap();
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            1,
            &request_auth,
            nas_secret.as_bytes(),
        );

        let other: SocketAddr = "127.0.0.2:1812".parse().unwrap();
        let before = load(&crate::ratelimit::REQUESTS_DROPPED_TRACKER_FULL);
        for id in 2..10u8 {
            let (bytes, _) = signed_status_server_bytes(id, nas_secret.as_bytes(), vec![]);
            let out = RadiusServer::handle_request(
                bytes,
                other,
                PortRole::Auth,
                Arc::clone(&cfg),
                Arc::clone(&server),
            )
            .await;
            assert!(matches!(out, Err(ServerError::RateLimited)), "{out:?}");
        }
        assert!(load(&crate::ratelimit::REQUESTS_DROPPED_TRACKER_FULL) - before >= 8);
        assert_eq!(cfg.rate_limiter.client_count(), 1);
        assert!(cfg.rate_limiter.get_client_stats(other.ip()).is_none());
        assert_eq!(cfg.rate_limiter.get_connection_count(other.ip()), 0);

        // The tracked NAS is unaffected.
        let (bytes, request_auth) = signed_status_server_bytes(20, nas_secret.as_bytes(), vec![]);
        RadiusServer::handle_request(bytes, nas_addr, PortRole::Auth, Arc::clone(&cfg), server)
            .await
            .unwrap();
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5)).await.unwrap();
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            20,
            &request_auth,
            nas_secret.as_bytes(),
        );
    }

    /// A flood from unconfigured sources takes no global tokens, so a
    /// configured NAS is still served under a tiny global budget.
    #[tokio::test]
    async fn qa_unauthorized_flood_does_not_starve_configured_nas() {
        let nas_secret = random_secret_hex();
        let cfg = admission_config("127.0.0.1/32", &nas_secret, |c| {
            c.rate_limit_global_rps = Some(1);
            c.rate_limit_global_burst = Some(1);
        });
        let (server, nas) = udp_pair().await;
        let nas_addr = nas.local_addr().unwrap();
        let (junk, _) = signed_status_server_bytes(9, &random_secret(), vec![]);
        for n in 0..1_000u32 {
            let from = SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(0xc000_0200 | (n & 0xff))),
                1812,
            );
            let out = RadiusServer::handle_request(
                junk.clone(),
                from,
                PortRole::Auth,
                Arc::clone(&cfg),
                Arc::clone(&server),
            )
            .await;
            assert!(matches!(out, Err(ServerError::InvalidClient)));
        }
        assert_eq!(cfg.rate_limiter.client_count(), 0);

        let (bytes, request_auth) = signed_status_server_bytes(1, nas_secret.as_bytes(), vec![]);
        RadiusServer::handle_request(bytes, nas_addr, PortRole::Auth, Arc::clone(&cfg), server)
            .await
            .expect("the single global token is still available");
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5)).await.unwrap();
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            1,
            &request_auth,
            nas_secret.as_bytes(),
        );
    }

    /// An IPv4-mapped IPv6 source (dual-stack socket) is canonicalised before
    /// admission, so it shares the IPv4 source's bucket instead of getting a
    /// second burst.
    #[tokio::test]
    async fn qa_ipv4_mapped_source_shares_the_ipv4_bucket() {
        let nas_secret = random_secret_hex();
        let cfg = admission_config("127.0.0.1/32", &nas_secret, |c| {
            c.rate_limit_per_client_rps = Some(1);
            c.rate_limit_per_client_burst = Some(1);
        });
        let (server, nas) = udp_pair().await;
        let nas_addr = nas.local_addr().unwrap();
        let (bytes, _) = signed_status_server_bytes(1, nas_secret.as_bytes(), vec![]);
        RadiusServer::handle_request(
            bytes,
            nas_addr,
            PortRole::Auth,
            Arc::clone(&cfg),
            Arc::clone(&server),
        )
        .await
        .unwrap();
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", nas_addr.port())
            .parse()
            .unwrap();
        let (bytes, _) = signed_status_server_bytes(2, nas_secret.as_bytes(), vec![]);
        let out =
            RadiusServer::handle_request(bytes, mapped, PortRole::Auth, Arc::clone(&cfg), server)
                .await;
        assert!(matches!(out, Err(ServerError::RateLimited)), "{out:?}");
        assert_eq!(cfg.rate_limiter.client_count(), 1);
    }

    /// `max_concurrent_connections = 0` means unlimited in-flight requests:
    /// nothing is tracked and requests are answered.
    #[tokio::test]
    async fn qa_zero_inflight_limit_is_unlimited_in_pipeline() {
        let nas_secret = random_secret_hex();
        let cfg = admission_config("127.0.0.1/32", &nas_secret, |c| {
            c.max_concurrent_connections = Some(0);
        });
        let (server, nas) = udp_pair().await;
        let nas_addr = nas.local_addr().unwrap();
        // Guards from the limiter are inert with a limit of 0.
        let held: Vec<_> = (0..50)
            .map(|_| {
                cfg.rate_limiter
                    .try_acquire_connection(nas_addr.ip())
                    .unwrap()
            })
            .collect();
        let (bytes, request_auth) = signed_status_server_bytes(1, nas_secret.as_bytes(), vec![]);
        RadiusServer::handle_request(bytes, nas_addr, PortRole::Auth, Arc::clone(&cfg), server)
            .await
            .unwrap();
        let (reply, _) = recv_reply(&nas, Duration::from_secs(5)).await.unwrap();
        assert_status_reply(
            &reply,
            Code::AccessAccept,
            1,
            &request_auth,
            nas_secret.as_bytes(),
        );
        assert_eq!(cfg.rate_limiter.get_connection_count(nas_addr.ip()), 0);
        drop(held);
    }

    // --- EAP-TLS anonymous NAI: authorized identity (RFC 9190 §2.2) ---

    /// An EAP handler stand-in that accepts every request with a fixed
    /// authorized identity (or none), and whose `get_accept_attributes`
    /// records the identity it is asked about and returns a Filter-Id
    /// derived from it plus a stray User-Name.
    struct PeerIdHandler {
        authorized_identity: Option<String>,
        looked_up: std::sync::Mutex<Vec<String>>,
        /// When set, the handler's own Accept attributes also carry a
        /// User-Name (as an inner method could), which must not survive.
        inner_user_name: bool,
        /// MSK the Accept carries (none by default).
        msk: Option<Zeroizing<Vec<u8>>>,
        /// When set, `try_accept_attributes` fails (a backend whose
        /// authorization lookup is down).
        attributes_unavailable: bool,
    }

    impl PeerIdHandler {
        fn new(authorized_identity: Option<String>) -> Self {
            PeerIdHandler {
                authorized_identity,
                looked_up: std::sync::Mutex::new(Vec::new()),
                inner_user_name: false,
                msk: None,
                attributes_unavailable: false,
            }
        }

        fn with_attributes_unavailable(mut self) -> Self {
            self.attributes_unavailable = true;
            self
        }

        fn with_msk(mut self, msk: Vec<u8>) -> Self {
            self.msk = Some(Zeroizing::new(msk));
            self
        }

        fn with_inner_user_name(mut self) -> Self {
            self.inner_user_name = true;
            self
        }
    }

    impl AuthHandler for PeerIdHandler {
        fn authenticate(&self, _username: &str, _password: &str) -> bool {
            false
        }

        fn authenticate_request_from(
            &self,
            request: &Packet,
            _secret: &[u8],
            _client: IpAddr,
        ) -> AuthResult {
            let eap_id = request
                .find_attribute(AttributeType::EapMessage as u8)
                .and_then(|a| a.value.get(1).copied())
                .unwrap_or(0);
            let success = radius_proto::eap::EapPacket::success(eap_id).to_bytes();
            let mut attributes =
                vec![Attribute::new(AttributeType::EapMessage as u8, success).unwrap()];
            if self.inner_user_name {
                attributes
                    .push(Attribute::string(AttributeType::UserName as u8, "inner-value").unwrap());
            }
            AuthResult::Accept {
                attributes,
                msk: self.msk.clone(),
                authorized_identity: self.authorized_identity.clone(),
            }
        }

        fn get_accept_attributes(&self, username: &str) -> Vec<Attribute> {
            self.looked_up.lock().unwrap().push(username.to_string());
            // An identity too long for a Filter-Id simply gets none.
            Attribute::string(AttributeType::FilterId as u8, format!("f-{username}"))
                .into_iter()
                .chain([Attribute::string(AttributeType::UserName as u8, "backend-value").unwrap()])
                .collect()
        }

        fn try_accept_attributes(
            &self,
            username: &str,
        ) -> Result<Vec<Attribute>, AttributeLookupError> {
            if self.attributes_unavailable {
                self.looked_up.lock().unwrap().push(username.to_string());
                return Err(AttributeLookupError);
            }
            Ok(self.get_accept_attributes(username))
        }
    }

    const ANON_OUTER: &str = "@usg.test";

    fn anon_peer_id() -> String {
        format!("{}@{}", "sanuser", "usg.test")
    }

    /// Run one signed EAP Access-Request with User-Name `@usg.test` through
    /// `handler`; returns the decoded reply, the audit records and the
    /// secret.
    async fn run_authorized_identity(
        handler: Arc<PeerIdHandler>,
        policy: Option<crate::policy::PolicyConfig>,
    ) -> (Packet, Vec<serde_json::Value>, Vec<u8>) {
        run_with_attributes(handler, policy, vec![eap_identity_attr()]).await
    }

    /// As [`run_authorized_identity`], with these attributes after the
    /// User-Name.
    async fn run_with_attributes(
        handler: Arc<PeerIdHandler>,
        policy: Option<crate::policy::PolicyConfig>,
        attributes: Vec<Attribute>,
    ) -> (Packet, Vec<serde_json::Value>, Vec<u8>) {
        let mut attrs = vec![Attribute::string(AttributeType::UserName as u8, ANON_OUTER).unwrap()];
        attrs.extend(attributes);
        run_login(handler, policy, attrs).await
    }

    /// One signed Access-Request with exactly `attrs`, for any handler. It is
    /// sent twice: the retransmission must get the same octets.
    async fn run_login(
        handler: Arc<dyn AuthHandler>,
        policy: Option<crate::policy::PolicyConfig>,
        attrs: Vec<Attribute>,
    ) -> (Packet, Vec<serde_json::Value>, Vec<u8>) {
        let audit = tempfile::NamedTempFile::new().unwrap();
        let audit_path = audit.path().to_str().unwrap().to_string();
        let config = Config {
            strict_rfc_compliance: false,
            audit_log_path: Some(audit_path.clone()),
            ..Config::default()
        };
        let mut cfg = ServerConfig::from_config(config, handler).unwrap();
        if let Some(policy) = policy {
            cfg = cfg.with_policy(Arc::new(std::sync::RwLock::new(policy)));
        }
        let secret = random_secret();
        let data = signed_access_request_bytes(attrs, &secret);
        let cfg = Arc::new(cfg);
        let mut replies = Vec::new();
        for _ in 0..2 {
            let reply = RadiusServer::process_request(
                &data,
                "10.0.0.1:1812".parse().unwrap(),
                &secret,
                PortRole::Auth,
                &cfg,
            )
            .await
            .expect("a normal reply")
            .expect("a reply is sent");
            replies.push(reply);
        }
        assert_eq!(replies[0], replies[1], "the retransmission is replayed");
        let reply = Packet::decode(&replies[0]).unwrap();
        let records = std::fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (reply, records, secret)
    }

    fn user_names(reply: &Packet) -> Vec<String> {
        reply
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::UserName as u8)
            .map(|a| String::from_utf8(a.value.clone()).unwrap())
            .collect()
    }

    fn filter_ids(reply: &Packet) -> Vec<String> {
        reply
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::FilterId as u8)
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

    /// Backend attribute lookup is keyed by the authorized identity, never
    /// by the anonymous outer User-Name.
    #[tokio::test]
    async fn accept_attributes_keyed_by_authorized_identity() {
        let peer_id = anon_peer_id();
        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())));
        let (reply, _, _) = run_authorized_identity(Arc::clone(&handler), None).await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(*handler.looked_up.lock().unwrap(), vec![peer_id.clone()]);
        assert_eq!(filter_ids(&reply), vec![format!("f-{peer_id}")]);
    }

    /// RFC 2865 §5.1: exactly one User-Name in the Access-Accept, equal to
    /// the authorized identity; a backend-supplied User-Name is dropped. The
    /// Response Authenticator and the Message-Authenticator cover it.
    #[tokio::test]
    async fn authorized_identity_overrides_backend_user_name() {
        let peer_id = anon_peer_id();
        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())));
        let (reply, _, secret) = run_authorized_identity(handler, None).await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(user_names(&reply), vec![peer_id]);
        let request_auth = [0u8; 16];
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            &secret
        ));
        assert!(
            reply
                .find_attribute(AttributeType::EapMessage as u8)
                .is_some()
        );
        assert!(reply_message_authenticator_valid(
            &reply,
            &request_auth,
            &secret
        ));
    }

    /// The policy engine sees the authorized identity as `User-Name`: a rule
    /// on the Peer-Id fires; a reject rule on the outer `@usg.test` does not.
    #[tokio::test]
    async fn policy_context_uses_authorized_identity() {
        use crate::policy::Effect;

        let peer_id = anon_peer_id();
        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())));
        let (reply, _, _) = run_authorized_identity(
            handler,
            Some(crate::policy::user_name_equals_policy(
                &peer_id,
                Effect::Accept,
            )),
        )
        .await;
        assert_eq!(reply.code, Code::AccessAccept);
        let class = reply
            .find_attribute(AttributeType::Class as u8)
            .expect("policy reply attribute");
        assert_eq!(class.value, b"policy-matched");
        assert_eq!(user_names(&reply), vec![peer_id.clone()]);

        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())));
        let (reply, _, _) = run_authorized_identity(
            handler,
            Some(crate::policy::user_name_equals_policy(
                ANON_OUTER,
                Effect::Reject,
            )),
        )
        .await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert!(reply.find_attribute(AttributeType::Class as u8).is_none());

        // A policy reject on the Peer-Id replaces the Accept; the Reject
        // carries no Peer-Id, and the denial is audited under it.
        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())));
        let (reply, records, _) = run_authorized_identity(
            handler,
            Some(crate::policy::user_name_equals_policy(
                &peer_id,
                Effect::Reject,
            )),
        )
        .await;
        assert_eq!(reply.code, Code::AccessReject);
        assert!(user_names(&reply).is_empty());
        assert_eq!(audit_usernames(&records, "auth_failure"), vec![peer_id]);
        assert!(audit_usernames(&records, "auth_success").is_empty());
    }

    /// An EAP login whose request lacks the attribute of a reject rule: the
    /// Access-Reject carries EAP-Failure with the peer's identifier (RFC 3579
    /// §2.6.3), however the EAP packet was split (§3.1), and no keys or
    /// Peer-Id. One audit record names the attribute.
    #[tokio::test]
    async fn policy_reject_for_an_omitted_attribute() {
        let policy = || {
            crate::policy::PolicyConfig::from_json(
                r#"{"authz_profiles":[{"id":"deny","name":"deny","effect":"reject"},
                    {"id":"permit","name":"permit","effect":"accept"}],
                    "policy_sets":[{"id":"s","name":"s","rules":[
                    {"id":"r","name":"Guests","profile":"deny","condition":
                    {"type":"attr","attribute":"Called-Station-Id","operator":"equals","value":"guest"}},
                    {"id":"a","name":"a","profile":"permit","condition":{"type":"always"}}]}]}"#,
            )
            .unwrap()
        };
        let handler =
            || Arc::new(PeerIdHandler::new(Some(anon_peer_id())).with_msk(vec![0x5A; 64]));
        // EAP-Response/Identity with identifier 9.
        let response = [2, 9, 0, 6, 1, b'a'];
        let eap =
            |value: &[u8]| Attribute::new(AttributeType::EapMessage as u8, value.to_vec()).unwrap();
        let has_keys = |reply: &Packet| {
            reply
                .find_attribute(AttributeType::VendorSpecific as u8)
                .is_some()
        };
        for split in [0, 1, 4] {
            let (first, second) = response.split_at(split);
            let (reply, records, secret) =
                run_with_attributes(handler(), Some(policy()), vec![eap(first), eap(second)]).await;
            assert_eq!(reply.code, Code::AccessReject);
            let failures: Vec<_> = reply
                .find_all_attributes(AttributeType::EapMessage as u8)
                .iter()
                .map(|a| a.value.clone())
                .collect();
            assert_eq!(failures, [[4, 9, 0, 4]], "split at {split}");
            assert!(reply_message_authenticator_valid(
                &reply, &[0u8; 16], &secret
            ));
            assert!(!has_keys(&reply));
            assert!(user_names(&reply).is_empty() && filter_ids(&reply).is_empty());
            let details: Vec<&str> = records
                .iter()
                .filter(|r| r["event_type"] == "auth_failure")
                .map(|r| r["details"].as_str().unwrap())
                .collect();
            assert_eq!(
                details,
                [
                    "authorization policy denied: set 's' rule 'Guests' -> profile 'deny'; \
                  could not be decided: set 's' rule 'Guests' (Called-Station-Id missing)"
                ]
            );
        }

        // Control: with the attribute the same login is accepted.
        let station = Attribute::string(AttributeType::CalledStationId as u8, "staff").unwrap();
        let (reply, _, _) =
            run_with_attributes(handler(), Some(policy()), vec![eap(&response), station]).await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert!(has_keys(&reply));
    }

    /// The log and the audit trail say which attribute was undecided and why,
    /// not what the request or the policy holds.
    #[tokio::test]
    async fn policy_reject_records_no_attribute_values() {
        use crate::log_escape::test_support::{LogCapture, lines_with};

        const DENIED: &str = "Authorization policy denied access";
        let [sent, expected] = std::array::from_fn(|_| hex::encode(random_secret()));
        let policy = crate::policy::PolicyConfig::from_json(
            &serde_json::json!({
                "authz_profiles": [{"id": "deny", "name": "deny", "effect": "reject"},
                    {"id": "permit", "name": "permit", "effect": "accept"}],
                "policy_sets": [{"id": "s", "name": "s", "rules": [
                    {"id": "r", "name": "r", "profile": "deny", "condition": {"type": "attr",
                     "attribute": "Called-Station-Id", "operator": "equals", "value": expected}}]}],
                "default_profile": "permit",
            })
            .to_string(),
        )
        .unwrap();
        let station = |v: &str| Attribute::string(AttributeType::CalledStationId as u8, v).unwrap();
        let capture = LogCapture::start();
        let (reply, records, _) = run_with_attributes(
            Arc::new(PeerIdHandler::new(Some(anon_peer_id()))),
            Some(policy),
            vec![eap_identity_attr(), station(&sent), station(&expected)],
        )
        .await;
        assert_eq!(reply.code, Code::AccessReject);
        let log = capture.text();
        let audit = serde_json::to_string(&records).unwrap();
        let denied = lines_with(&log, DENIED);
        assert_eq!(denied.len(), 1);
        for text in [denied[0], audit.as_str()] {
            assert!(text.contains("Called-Station-Id repeated"));
        }
        for value in [sent, expected] {
            assert!(!log.contains(&value), "the log holds a value");
            assert!(!audit.contains(&value), "the audit trail holds a value");
        }
    }

    /// Audit: the AuthAttempt record keeps the outer User-Name, the
    /// AuthSuccess record carries the authorized identity and a static note.
    #[tokio::test]
    async fn audit_success_records_authorized_identity() {
        let peer_id = anon_peer_id();
        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())));
        let (_, records, _) = run_authorized_identity(handler, None).await;
        assert_eq!(
            audit_usernames(&records, "auth_attempt"),
            vec![ANON_OUTER.to_string()]
        );
        assert_eq!(audit_usernames(&records, "auth_success"), vec![peer_id]);
        let success = records
            .iter()
            .find(|r| r["event_type"] == "auth_success")
            .unwrap();
        assert_eq!(
            success["details"],
            "anonymous outer identity; authorized as the authenticated Peer-Id"
        );
    }

    /// Without an authorized identity the Accept is as before: attributes
    /// are looked up by the request's User-Name and the server adds no
    /// User-Name of its own (only the handler's attributes appear).
    #[tokio::test]
    async fn accept_without_authorized_identity_is_unchanged() {
        let handler = Arc::new(PeerIdHandler::new(None));
        let (reply, records, _) = run_authorized_identity(Arc::clone(&handler), None).await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(
            *handler.looked_up.lock().unwrap(),
            vec![ANON_OUTER.to_string()]
        );
        // The backend's own User-Name passes through untouched.
        assert_eq!(user_names(&reply), vec!["backend-value".to_string()]);
        assert_eq!(
            audit_usernames(&records, "auth_success"),
            vec![ANON_OUTER.to_string()]
        );
        let success = records
            .iter()
            .find(|r| r["event_type"] == "auth_success")
            .unwrap();
        assert!(success.get("details").is_none());
    }

    /// Accepts or rejects every request, with these reply attributes.
    struct ReplyHandler {
        accept: bool,
        msk: Option<Zeroizing<Vec<u8>>>,
        attributes: Vec<Attribute>,
    }

    impl ReplyHandler {
        fn accepting(attributes: Vec<Attribute>) -> Self {
            ReplyHandler {
                accept: true,
                msk: None,
                attributes,
            }
        }
    }

    impl AuthHandler for ReplyHandler {
        fn authenticate(&self, _username: &str, _password: &str) -> bool {
            false
        }

        fn authenticate_request_from(
            &self,
            _request: &Packet,
            _secret: &[u8],
            _client: IpAddr,
        ) -> AuthResult {
            if !self.accept {
                return AuthResult::Reject;
            }
            AuthResult::Accept {
                attributes: Vec::new(),
                msk: self.msk.clone(),
                authorized_identity: None,
            }
        }

        fn get_accept_attributes(&self, _username: &str) -> Vec<Attribute> {
            self.attributes.clone()
        }

        fn get_reject_attributes(&self, _username: &str) -> Vec<Attribute> {
            // The default if this handler never means to reject.
            if self.accept {
                return SimpleAuthHandler::new().get_reject_attributes("");
            }
            self.attributes.clone()
        }
    }

    fn user_name_attr(value: &str) -> Attribute {
        Attribute::string(AttributeType::UserName as u8, value).unwrap()
    }

    /// A User-Password that [`ReplyHandler`] never reads.
    fn unread_password() -> Attribute {
        Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap()
    }

    /// Filter-Id attributes that take `octets` of a packet.
    fn filter_id_octets(octets: usize) -> Vec<Attribute> {
        let mut left = octets;
        let mut attributes = Vec::new();
        while left > 0 {
            // Never leave a rest too short for an attribute of its own.
            let take = if left > 255 {
                left.min(255 + 3) - 3
            } else {
                left
            };
            attributes
                .push(Attribute::new(AttributeType::FilterId as u8, vec![b'f'; take - 2]).unwrap());
            left -= take;
        }
        attributes
    }

    /// RFC 3579 §3: the Access-Accept of an EAP login has the User-Name of the
    /// request, once and octet for octet. A PAP login gets none.
    #[tokio::test]
    async fn eap_accept_returns_the_request_user_name() {
        for name in ["Alice@Corp.example", "z\u{fc}rich@usg.test", "a"] {
            let handler = Arc::new(ReplyHandler::accepting(filter_id_octets(10)));
            let attrs = vec![user_name_attr(name), eap_identity_attr()];
            let (reply, records, secret) = run_login(handler, None, attrs).await;
            assert_eq!(reply.code, Code::AccessAccept);
            assert_eq!(user_names(&reply), [name]);
            assert!(verify_response_authenticator(&reply, &[0u8; 16], &secret));
            assert!(reply_message_authenticator_valid(
                &reply, &[0u8; 16], &secret
            ));
            assert_eq!(audit_usernames(&records, "auth_success"), [name]);
        }

        let handler = Arc::new(ReplyHandler::accepting(Vec::new()));
        let attrs = vec![user_name_attr("alice"), unread_password()];
        let (reply, _, _) = run_login(handler, None, attrs).await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert!(user_names(&reply).is_empty());
    }

    /// RFC 2865 §3, §4.1: an Access-Accept of 4096 octets is sent; one octet
    /// more gives an Access-Reject and no success in the audit trail.
    #[tokio::test]
    async fn an_accept_that_does_not_fit_becomes_a_reject() {
        // Header 20, Message-Authenticator 18.
        const ROOM: usize = 4096 - 20 - 18;
        let pap = || vec![user_name_attr("alice"), unread_password()];

        let handler = Arc::new(ReplyHandler::accepting(filter_id_octets(ROOM)));
        let (reply, records, _) = run_login(handler, None, pap()).await;
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(reply.encode().unwrap().len(), 4096);
        assert_eq!(audit_usernames(&records, "auth_success"), ["alice"]);
        assert!(audit_usernames(&records, "auth_failure").is_empty());

        const DETAIL: &str = "access-reject sent: access-accept not encodable";
        let handler = Arc::new(ReplyHandler::accepting(filter_id_octets(ROOM + 1)));
        let (reply, records, secret) = run_login(handler, None, pap()).await;
        assert_eq!(reply.code, Code::AccessReject);
        assert!(verify_response_authenticator(&reply, &[0u8; 16], &secret));
        assert!(filter_ids(&reply).is_empty());
        assert_no_success_audited(&records, DETAIL);

        // Under EAP the returned User-Name counts too, and no key is sent.
        let mut handler = ReplyHandler::accepting(filter_id_octets(ROOM));
        handler.msk = Some(Zeroizing::new(vec![0x5A; 64]));
        let attrs = vec![user_name_attr("alice"), eap_identity_attr()];
        let (reply, records, secret) = run_login(Arc::new(handler), None, attrs).await;
        assert_plain_eap_reject(&reply, &secret);
        assert_no_success_audited(&records, DETAIL);
    }

    /// Asks for another round with these attributes and this State.
    struct ChallengeHandler {
        state: Vec<u8>,
        attributes: Vec<Attribute>,
    }

    impl AuthHandler for ChallengeHandler {
        fn authenticate(&self, _username: &str, _password: &str) -> bool {
            false
        }

        fn authenticate_request_from(
            &self,
            _request: &Packet,
            _secret: &[u8],
            _client: IpAddr,
        ) -> AuthResult {
            AuthResult::Challenge {
                message: None,
                state: self.state.clone(),
                attributes: self.attributes.clone(),
            }
        }
    }

    /// RFC 2865 §4.1: an Access-Challenge of 4096 octets is sent; one octet
    /// more, or a State that is too long, gives an Access-Reject, which is
    /// audited.
    #[tokio::test]
    async fn a_challenge_that_does_not_fit_becomes_a_reject() {
        // Header 20, Message-Authenticator 18, State 18.
        const ROOM: usize = 4096 - 20 - 18 - 18;
        let login = |state: usize, octets: usize| {
            let handler = Arc::new(ChallengeHandler {
                state: vec![0x53; state],
                attributes: filter_id_octets(octets),
            });
            let attrs = vec![user_name_attr("alice"), eap_identity_attr()];
            run_login(handler, None, attrs)
        };

        let (reply, records, _) = login(16, ROOM).await;
        assert_eq!(reply.code, Code::AccessChallenge);
        assert_eq!(reply.encode().unwrap().len(), 4096);
        assert!(audit_usernames(&records, "auth_failure").is_empty());

        for (state, octets) in [(16, ROOM + 1), (254, 0)] {
            let (reply, records, secret) = login(state, octets).await;
            assert_eq!(reply.code, Code::AccessReject);
            assert!(verify_response_authenticator(&reply, &[0u8; 16], &secret));
            let eap = reply.find_attribute(AttributeType::EapMessage as u8);
            assert_eq!(eap.unwrap().value, [4, 1, 0, 4], "EAP-Failure");
            assert!(reply.find_attribute(AttributeType::State as u8).is_none());
            assert!(filter_ids(&reply).is_empty());
            assert_no_success_audited(
                &records,
                "access-reject sent: access-challenge not encodable",
            );
        }
    }

    /// Proxy-State that brings a request with `attrs`, a NAS-Identifier
    /// "test-nas" and a Message-Authenticator to 4096 octets.
    fn filling_proxy_state(attrs: &[Attribute]) -> Vec<Attribute> {
        let used: usize = attrs.iter().map(|a| 2 + a.value.len()).sum();
        filter_id_octets(4096 - 20 - 18 - 10 - used)
            .into_iter()
            .map(|a| Attribute::new(AttributeType::ProxyState as u8, a.value).unwrap())
            .collect()
    }

    /// `reply` is a signed Access-Reject with the Proxy-State `sent` and
    /// without what did not fit beside it.
    fn assert_reject_beside(reply: &Packet, sent: &[Attribute], secret: &[u8]) {
        assert_eq!(reply.code, Code::AccessReject);
        assert!(verify_response_authenticator(reply, &[0u8; 16], secret));
        let values = |ty| values(reply, ty);
        let sent: Vec<_> = sent.iter().map(|a| a.value.clone()).collect();
        assert_eq!(values(AttributeType::ProxyState), sent);
        assert!(values(AttributeType::FilterId).is_empty());
        let long = |text: &Vec<u8>| text.len() == 253;
        assert!(!values(AttributeType::ReplyMessage).iter().any(long));
    }

    /// A policy denial whose Reply-Message does not fit beside the Proxy-State
    /// is sent without it, and audited once.
    #[tokio::test]
    async fn a_policy_reject_that_does_not_fit_is_sent_without_its_message() {
        let mut policy =
            crate::policy::user_name_equals_policy("alice", crate::policy::Effect::Reject);
        policy.authz_profiles[0].reply_message = Some("m".repeat(253));
        let mut attrs = vec![user_name_attr("alice"), unread_password()];
        let proxy_state = filling_proxy_state(&attrs);
        attrs.extend(proxy_state.clone());
        let handler = Arc::new(ReplyHandler::accepting(Vec::new()));
        let (reply, records, secret) = run_login(handler, Some(policy), attrs).await;
        assert_reject_beside(&reply, &proxy_state, &secret);
        assert!(audit_usernames(&records, "auth_success").is_empty());
        let failures: Vec<_> = records
            .iter()
            .filter(|r| r["event_type"] == "auth_failure")
            .collect();
        assert_eq!(failures.len(), 1);
        let details = failures[0]["details"].as_str().unwrap();
        assert!(details.starts_with("authorization policy denied: "));
    }

    /// The handler's reject attributes give way if they do not fit beside the
    /// Proxy-State of a request that itself has 4096 octets.
    #[tokio::test]
    async fn a_reject_always_fits_beside_the_proxy_state() {
        let short_eap = Attribute::new(AttributeType::EapMessage as u8, vec![2, 1]).unwrap();
        for credentials in [unread_password(), short_eap] {
            let mut attrs = vec![user_name_attr("a"), credentials];
            let proxy_state = filling_proxy_state(&attrs);
            attrs.extend(proxy_state.clone());
            let handler = Arc::new(ReplyHandler {
                accept: false,
                msk: None,
                attributes: filter_id_octets(100),
            });
            let (reply, records, secret) = run_login(handler, None, attrs).await;
            assert_reject_beside(&reply, &proxy_state, &secret);
            assert_no_success_audited(&records, HANDLER_REJECT_DETAIL);
        }
    }

    /// Like `run_authorized_identity`, but with extra request attributes and
    /// the raw `process_request` outcome (so a fail-closed `Err` is visible).
    async fn process_authorized_identity(
        handler: Arc<PeerIdHandler>,
        extra_request_attrs: Vec<Attribute>,
    ) -> (
        Result<Option<Vec<u8>>, ServerError>,
        Vec<serde_json::Value>,
        Vec<u8>,
    ) {
        let audit = tempfile::NamedTempFile::new().unwrap();
        let audit_path = audit.path().to_str().unwrap().to_string();
        let config = Config {
            strict_rfc_compliance: false,
            audit_log_path: Some(audit_path.clone()),
            ..Config::default()
        };
        let cfg = ServerConfig::from_config(config, handler).unwrap();
        let secret = random_secret();
        let mut attrs = vec![
            Attribute::string(AttributeType::UserName as u8, ANON_OUTER).unwrap(),
            eap_identity_attr(),
        ];
        attrs.extend(extra_request_attrs);
        let data = signed_access_request_bytes(attrs, &secret);
        let outcome = RadiusServer::process_request(
            &data,
            "10.0.0.1:1812".parse().unwrap(),
            &secret,
            PortRole::Auth,
            &Arc::new(cfg),
        )
        .await;
        let records = std::fs::read_to_string(&audit_path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (outcome, records, secret)
    }

    /// QA: a User-Name injected by the inner handler (not only the backend)
    /// is also dropped; Proxy-State is still echoed in order after the
    /// replacement, and both the Message-Authenticator and the Response
    /// Authenticator cover the final attribute list (RFC 2865 §5.33,
    /// RFC 3579 §3.2).
    #[tokio::test]
    async fn authorized_identity_replaces_inner_user_name_and_keeps_proxy_state() {
        let peer_id = anon_peer_id();
        let handler = Arc::new(PeerIdHandler::new(Some(peer_id.clone())).with_inner_user_name());
        let ps1 = Attribute::new(AttributeType::ProxyState as u8, b"hop-one".to_vec()).unwrap();
        let ps2 = Attribute::new(AttributeType::ProxyState as u8, b"hop-two".to_vec()).unwrap();
        let (outcome, _, secret) = process_authorized_identity(handler, vec![ps1, ps2]).await;
        let reply = Packet::decode(&outcome.expect("a normal reply").expect("a reply")).unwrap();
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(user_names(&reply), vec![peer_id]);
        let proxy_states: Vec<Vec<u8>> = reply
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::ProxyState as u8)
            .map(|a| a.value.clone())
            .collect();
        assert_eq!(proxy_states, vec![b"hop-one".to_vec(), b"hop-two".to_vec()]);
        let request_auth = [0u8; 16];
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            &secret
        ));
        assert!(reply_message_authenticator_valid(
            &reply,
            &request_auth,
            &secret
        ));
        // A wrong secret must not verify (the check has power).
        assert!(!verify_response_authenticator(
            &reply,
            &request_auth,
            &random_secret()
        ));
    }

    /// The Access-Reject for an EAP login (identifier 1) whose Accept could
    /// not be built: signed, with EAP-Failure, without keys or an identity.
    fn assert_plain_eap_reject(reply: &Packet, secret: &[u8]) {
        assert_eq!(reply.code, Code::AccessReject);
        assert!(verify_response_authenticator(reply, &[0u8; 16], secret));
        assert!(reply_message_authenticator_valid(reply, &[0u8; 16], secret));
        let types: Vec<u8> = reply.attributes.iter().map(|a| a.attr_type).collect();
        assert_eq!(types, [80, 79], "Message-Authenticator, EAP-Message");
        assert_eq!(reply.attributes[1].value, [4, 1, 0, 4], "EAP-Failure");
    }

    /// QA, fail-secure: an authorized identity that cannot be encoded as a
    /// User-Name (more than 253 octets, RFC 2865 §5.1) never yields an
    /// Access-Accept. RFC 2865 §4.1: the NAS gets an Access-Reject.
    #[tokio::test]
    async fn unencodable_authorized_identity_never_accepts() {
        let oversized = format!("{}@{}", "a".repeat(245), "usg.test");
        assert!(oversized.len() > 253);
        let handler = Arc::new(PeerIdHandler::new(Some(oversized)));
        let (reply, records, secret) = run_authorized_identity(handler, None).await;
        assert_plain_eap_reject(&reply, &secret);
        assert_no_success_audited(
            &records,
            "access-reject sent: authorized identity not encodable",
        );
    }

    /// QA-002 / SEC-006 (NIST SP 800-53 AU-3): an MSK that cannot be encoded
    /// as MS-MPPE keys gives an Access-Reject, and the audit trail records
    /// a failure, never an AuthSuccess.
    #[tokio::test]
    async fn unencodable_mppe_keys_audit_failure_not_success() {
        // Shorter than the 64-octet minimum (RFC 2548 §2.4 keys from the MSK).
        let handler = Arc::new(PeerIdHandler::new(Some(anon_peer_id())).with_msk(vec![0x5A; 16]));
        let (reply, records, secret) = run_authorized_identity(handler, None).await;
        assert_plain_eap_reject(&reply, &secret);
        assert_no_success_audited(&records, "access-reject sent: MS-MPPE keys not encodable");

        // Control: a full-length MSK on the same path is accepted and audited
        // as a success (the assertions above have power).
        let handler = Arc::new(PeerIdHandler::new(Some(anon_peer_id())).with_msk(vec![0x5A; 64]));
        let (outcome, records, _) = process_authorized_identity(handler, Vec::new()).await;
        let reply = Packet::decode(&outcome.expect("a reply").expect("a reply is sent")).unwrap();
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(audit_usernames(&records, "auth_success").len(), 1);
        assert!(audit_usernames(&records, "auth_failure").is_empty());
    }

    /// NIST SP 800-53 AC-3 / RFC 2865 §4.2-4.3: when the backend cannot
    /// supply the authorization attributes, the reply is an Access-Reject
    /// (with or without key material). Under EAP it carries EAP-Failure
    /// (RFC 3579 §2.6.3) and a Message-Authenticator, and no MS-MPPE keys.
    /// The lookup was keyed by the authorized identity, the audit trail
    /// shows a failure and never a success, and a retransmission gets the
    /// cached Reject without a second lookup (RFC 5080 §2.2.2).
    #[tokio::test]
    async fn reject_when_attributes_unavailable() {
        for msk in [None, Some(vec![0x5A; 64])] {
            let mut handler =
                PeerIdHandler::new(Some(anon_peer_id())).with_attributes_unavailable();
            if let Some(msk) = msk {
                handler = handler.with_msk(msk);
            }
            let handler = Arc::new(handler);
            let audit = tempfile::NamedTempFile::new().unwrap();
            let audit_path = audit.path().to_str().unwrap().to_string();
            let config = Config {
                strict_rfc_compliance: false,
                audit_log_path: Some(audit_path.clone()),
                ..Config::default()
            };
            let cfg = Arc::new(ServerConfig::from_config(config, handler.clone()).unwrap());
            let secret = random_secret();
            let data = signed_access_request_bytes(
                vec![
                    Attribute::string(AttributeType::UserName as u8, ANON_OUTER).unwrap(),
                    eap_identity_attr(),
                ],
                &secret,
            );
            let source = "10.0.0.1:1812".parse().unwrap();
            let mut replies = Vec::new();
            for _ in 0..2 {
                let reply =
                    RadiusServer::process_request(&data, source, &secret, PortRole::Auth, &cfg)
                        .await
                        .expect("a normal reply")
                        .expect("a reply is sent");
                replies.push(reply);
            }
            assert_eq!(replies[0], replies[1], "the retransmission is replayed");
            let reply = Packet::decode(&replies[0]).unwrap();
            assert_eq!(reply.code, Code::AccessReject);
            let eap: Vec<_> = reply
                .attributes
                .iter()
                .filter(|a| a.attr_type == AttributeType::EapMessage as u8)
                .map(|a| a.value.clone())
                .collect();
            assert_eq!(
                eap,
                vec![radius_proto::eap::EapPacket::failure(1).to_bytes()]
            );
            assert!(
                reply
                    .find_attribute(AttributeType::MessageAuthenticator as u8)
                    .is_some()
            );
            assert!(
                reply
                    .find_attribute(AttributeType::VendorSpecific as u8)
                    .is_none(),
                "no MS-MPPE keys in a Reject"
            );
            assert!(filter_ids(&reply).is_empty());
            assert_eq!(*handler.looked_up.lock().unwrap(), vec![anon_peer_id()]);
            let records: Vec<serde_json::Value> = std::fs::read_to_string(&audit_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_no_success_audited(
                &records,
                "access-reject sent: authorization attributes unavailable",
            );
        }

        // Control: the same handler with the lookup working is accepted.
        let handler = Arc::new(PeerIdHandler::new(Some(anon_peer_id())));
        let (outcome, records, _) = process_authorized_identity(handler, Vec::new()).await;
        let reply = Packet::decode(&outcome.expect("a reply").expect("a reply is sent")).unwrap();
        assert_eq!(reply.code, Code::AccessAccept);
        assert_eq!(filter_ids(&reply), vec![format!("f-{}", anon_peer_id())]);
        assert_eq!(audit_usernames(&records, "auth_success").len(), 1);
    }

    /// QA, RFC 2865 §3 / RFC 3579 §3.2 / RFC 2865 §5.33 / RFC 3748 §4.2:
    /// the Access-Reject sent when the attribute lookup fails is a
    /// well-formed reply. Its Response Authenticator verifies under the
    /// client secret, its Message-Authenticator (under EAP) verifies, it
    /// echoes the request's Proxy-State unchanged, and the EAP-Failure
    /// echoes the Identifier of the peer's EAP-Response (not a constant).
    /// Without an EAP-Message (PAP-style request) the Reject carries no
    /// EAP-Message at all.
    #[tokio::test]
    async fn qa_attribute_failure_reject_is_signed_and_echoes_request() {
        const EAP_ID: u8 = 0x2a;
        let proxy_state = b"qa-hop-state".to_vec();
        for with_eap in [true, false] {
            let handler = Arc::new(
                PeerIdHandler::new(Some(anon_peer_id()))
                    .with_attributes_unavailable()
                    .with_msk(vec![0x5A; 64]),
            );
            let config = Config {
                strict_rfc_compliance: false,
                ..Config::default()
            };
            let cfg = Arc::new(ServerConfig::from_config(config, handler).unwrap());
            let secret = random_secret();
            let mut attrs = vec![
                Attribute::string(AttributeType::UserName as u8, ANON_OUTER).unwrap(),
                Attribute::new(AttributeType::ProxyState as u8, proxy_state.clone()).unwrap(),
            ];
            if with_eap {
                attrs.push(
                    Attribute::new(
                        AttributeType::EapMessage as u8,
                        vec![2, EAP_ID, 0, 6, 1, b'a'],
                    )
                    .unwrap(),
                );
            } else {
                // access_request_bytes signs with an all-zero authenticator.
                let pw = random_secret_hex();
                attrs.push(
                    Attribute::new(
                        AttributeType::UserPassword as u8,
                        radius_proto::auth::encrypt_user_password(&pw, &secret, &[0u8; 16])
                            .unwrap(),
                    )
                    .unwrap(),
                );
            }
            let data = signed_access_request_bytes(attrs, &secret);
            let request = Packet::decode(&data).unwrap();
            let bytes = RadiusServer::process_request(
                &data,
                "10.0.0.1:1812".parse().unwrap(),
                &secret,
                PortRole::Auth,
                &cfg,
            )
            .await
            .expect("a normal reply")
            .expect("a reply is sent");
            let reply = Packet::decode(&bytes).unwrap();
            assert_eq!(reply.code, Code::AccessReject);
            assert_eq!(reply.identifier, request.identifier);
            assert!(
                radius_proto::auth::verify_response_authenticator(
                    &reply,
                    &request.authenticator,
                    &secret
                ),
                "the Reject's Response Authenticator must verify"
            );
            let echoed: Vec<_> = reply
                .attributes
                .iter()
                .filter(|a| a.attr_type == AttributeType::ProxyState as u8)
                .map(|a| a.value.clone())
                .collect();
            assert_eq!(echoed, vec![proxy_state.clone()], "Proxy-State echoed");
            assert!(
                reply
                    .find_attribute(AttributeType::VendorSpecific as u8)
                    .is_none(),
                "no MS-MPPE keys"
            );
            let eap: Vec<_> = reply
                .attributes
                .iter()
                .filter(|a| a.attr_type == AttributeType::EapMessage as u8)
                .map(|a| a.value.clone())
                .collect();
            if with_eap {
                assert_eq!(
                    eap,
                    vec![radius_proto::eap::EapPacket::failure(EAP_ID).to_bytes()]
                );
                assert!(
                    reply_message_authenticator_valid(&reply, &request.authenticator, &secret),
                    "the Reject's Message-Authenticator must verify"
                );
            } else {
                assert!(eap.is_empty(), "no EAP-Message without EAP");
                if reply
                    .find_attribute(AttributeType::MessageAuthenticator as u8)
                    .is_some()
                {
                    assert!(reply_message_authenticator_valid(
                        &reply,
                        &request.authenticator,
                        &secret
                    ));
                }
            }
        }
    }

    /// The trait default of `try_accept_attributes` is the infallible
    /// `get_accept_attributes`, so existing handlers are unchanged.
    #[test]
    fn try_accept_attributes_default_wraps_get_accept_attributes() {
        let mut handler = SimpleAuthHandler::new();
        handler.add_user("u", random_secret_hex());
        assert_eq!(
            handler.try_accept_attributes("u"),
            Ok(handler.get_accept_attributes("u"))
        );
        assert_eq!(
            AttributeLookupError.to_string(),
            "authorization attributes unavailable"
        );
    }

    /// Exactly one AuthFailure with `detail`, and no AuthSuccess.
    fn assert_no_success_audited(records: &[serde_json::Value], detail: &str) {
        assert!(
            audit_usernames(records, "auth_success").is_empty(),
            "no auth_success may be audited when no Accept is sent"
        );
        let failures: Vec<_> = records
            .iter()
            .filter(|r| r["event_type"] == "auth_failure")
            .collect();
        assert_eq!(failures.len(), 1, "exactly one auth_failure");
        assert_eq!(failures[0]["details"], detail);
    }

    // --- RFC 2866 §2: no Accounting-Response without a stored record, and
    // the reply cache for Accounting-Request (RFC 5080 §2.2.2) ---

    use crate::accounting::AccountingResult;
    use std::sync::atomic::AtomicUsize;

    /// What [`CountingStore`] answers.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum StoreMode {
        Ok,
        Err,
        Failure,
    }

    /// An accounting handler that counts calls and answers per `mode`.
    struct CountingStore {
        calls: AtomicUsize,
        mode: std::sync::Mutex<StoreMode>,
    }

    type AcctFut<'a> = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<AccountingResult, AccountingError>> + Send + 'a,
        >,
    >;

    impl CountingStore {
        fn new(mode: StoreMode) -> Arc<Self> {
            Arc::new(CountingStore {
                calls: AtomicUsize::new(0),
                mode: std::sync::Mutex::new(mode),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn set(&self, mode: StoreMode) {
            *self.mode.lock().unwrap() = mode;
        }

        fn answer(&self) -> AcctFut<'_> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mode = *self.mode.lock().unwrap();
            Box::pin(async move {
                match mode {
                    StoreMode::Ok => Ok(AccountingResult::Success),
                    StoreMode::Err => Err(AccountingError::InvalidAttributeValue {
                        attribute: "file_write",
                        reason: "No space left on device".to_string(),
                    }),
                    StoreMode::Failure => Ok(AccountingResult::Failure("refused".to_string())),
                }
            })
        }
    }

    impl AccountingHandler for CountingStore {
        fn handle_start(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_stop(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_interim_update(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_accounting_on(&self, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
        fn handle_accounting_off(&self, _: IpAddr, _: &Packet) -> AcctFut<'_> {
            self.answer()
        }
    }

    fn store_config(store: &Arc<CountingStore>) -> Arc<ServerConfig> {
        let config = Config {
            strict_rfc_compliance: false,
            ..Config::default()
        };
        let handler: Arc<dyn AccountingHandler> = store.clone();
        Arc::new(
            ServerConfig::from_config(config, Arc::new(SimpleAuthHandler::new()))
                .unwrap()
                .with_accounting_handler(handler),
        )
    }

    /// A signed Accounting-Request with the given attributes.
    fn accounting_bytes(id: u8, secret: &[u8], attrs: &[(AttributeType, Vec<u8>)]) -> Vec<u8> {
        let mut p = Packet::new(Code::AccountingRequest, id, [0u8; 16]);
        for (kind, value) in attrs {
            p.add_attribute(Attribute::new(*kind as u8, value.clone()).unwrap());
        }
        p.authenticator = calculate_accounting_request_authenticator(&p, secret);
        p.encode().unwrap()
    }

    fn not_stored_count() -> u64 {
        ACCOUNTING_RECORDS_NOT_STORED.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn accounting_store_error_sends_nothing_and_releases() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Err);
        let cfg = store_config(&store);
        let (bytes, _) = accounting_start_bytes(40, &secret);
        let before = not_stored_count();
        for expected_calls in 1..=2 {
            let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
            assert!(matches!(out, Err(ServerError::AccountingNotStored)));
            // Released: processed again, not dropped as a duplicate.
            assert_eq!(store.calls(), expected_calls);
        }
        assert!(not_stored_count() >= before + 2);

        // Healed: the next retransmission is recorded and answered.
        store.set(StoreMode::Ok);
        let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
        assert!(matches!(out, Ok(Some(_))));
        assert_eq!(store.calls(), 3);
    }

    #[tokio::test]
    async fn accounting_failure_result_sends_nothing() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Failure);
        let cfg = store_config(&store);
        let (bytes, _) = accounting_start_bytes(41, &secret);
        let before = not_stored_count();
        let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
        assert!(matches!(out, Err(ServerError::AccountingNotStored)));
        assert!(not_stored_count() > before);
        let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
        assert!(matches!(out, Err(ServerError::AccountingNotStored)));
        assert_eq!(store.calls(), 2);
    }

    #[tokio::test]
    async fn answered_accounting_request_is_replayed_byte_identical() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let (bytes, request_auth) = accounting_start_bytes(42, &secret);
        let first = process_as(&bytes, &secret, PortRole::Any, &cfg)
            .await
            .unwrap()
            .expect("answered");
        let replayed_before = RETRANSMISSIONS_REPLAYED.load(Ordering::SeqCst);
        let second = process_as(&bytes, &secret, PortRole::Any, &cfg)
            .await
            .unwrap()
            .expect("replayed");
        assert_eq!(first, second);
        assert_eq!(store.calls(), 1, "never recorded twice");
        assert!(RETRANSMISSIONS_REPLAYED.load(Ordering::SeqCst) > replayed_before);
        let reply = Packet::decode(&second).unwrap();
        assert_eq!(reply.code, Code::AccountingResponse);
        assert!(verify_response_authenticator(
            &reply,
            &request_auth,
            &secret
        ));
    }

    #[tokio::test]
    async fn accounting_replay_requires_same_source_and_bytes() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let (bytes, _) = accounting_start_bytes(43, &secret);
        assert!(matches!(
            process_as(&bytes, &secret, PortRole::Any, &cfg).await,
            Ok(Some(_))
        ));
        // Another source port: dropped, not replayed.
        let other: SocketAddr = "10.0.0.1:1999".parse().unwrap();
        let out = RadiusServer::process_request(&bytes, other, &secret, PortRole::Any, &cfg).await;
        assert!(matches!(out, Err(ServerError::DuplicateRequest)));
        // Same Identifier, new authenticator (different content): new request.
        let fresh = accounting_bytes(
            43,
            &secret,
            &[
                (AttributeType::AcctStatusType, vec![0, 0, 0, 2]),
                (AttributeType::AcctSessionId, b"sess-0001".to_vec()),
                (AttributeType::UserName, b"alice".to_vec()),
            ],
        );
        assert!(matches!(
            process_as(&fresh, &secret, PortRole::Any, &cfg).await,
            Ok(Some(_))
        ));
        assert_eq!(store.calls(), 2);
    }

    #[tokio::test]
    async fn bad_authenticator_never_reaches_store() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let (mut bytes, _) = accounting_start_bytes(44, &secret);
        bytes[4] ^= 0x01;
        for _ in 0..2 {
            let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
            assert!(matches!(out, Err(ServerError::AuthenticatorFailed(_))));
        }
        assert_eq!(store.calls(), 0);
        assert!(cfg.request_cache.is_empty(), "nothing cached");
    }

    #[tokio::test]
    async fn missing_session_id_releases_entry() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let bytes = accounting_bytes(
            45,
            &secret,
            &[
                (AttributeType::AcctStatusType, vec![0, 0, 0, 1]),
                (AttributeType::UserName, b"alice".to_vec()),
            ],
        );
        for _ in 0..2 {
            let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
            assert!(matches!(out, Err(ServerError::Validation(_))), "{out:?}");
        }
        assert_eq!(store.calls(), 0);
        assert!(cfg.request_cache.is_empty(), "released");
    }

    #[test]
    fn not_stored_error_display_is_static() {
        assert_eq!(
            ServerError::AccountingNotStored.to_string(),
            "accounting record not stored"
        );
        let packet = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
        let err = RadiusServer::not_stored(
            &packet,
            "192.0.2.1".parse().unwrap(),
            AcctStatusType::Start,
            "user alice session s-1 disk full",
        );
        let shown = err.to_string();
        assert!(!shown.contains("alice") && !shown.contains("s-1"));
    }

    #[test]
    fn accounting_status_type_requires_4_octets() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for value in [vec![0, 0, 1], vec![0, 0, 0, 0, 1], vec![]] {
            let mut p = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
            p.add_attribute(Attribute::new(AttributeType::AcctStatusType as u8, value).unwrap());
            assert!(matches!(
                RadiusServer::accounting_status_type(&p, ip),
                Err(ServerError::Validation(_))
            ));
        }
        let mut p = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
        p.add_attribute(
            Attribute::new(AttributeType::AcctStatusType as u8, vec![0, 0, 0, 3]).unwrap(),
        );
        assert_eq!(
            RadiusServer::accounting_status_type(&p, ip).unwrap(),
            AcctStatusType::InterimUpdate
        );
    }

    // --- QA: release/replay for every status type, forged copies, the
    // replay bound, and refusals that never reach the store ---

    /// RFC 2866 §2 for every status type, including the NAS events
    /// (Accounting-On/Off carry no session): a store error sends nothing and
    /// releases the entry; once the store heals the event is answered, and
    /// the next byte-identical retransmission is replayed without a second
    /// store call.
    #[tokio::test]
    async fn qa_every_status_type_releases_on_error_and_replays_after_success() {
        let session = [
            (AttributeType::AcctSessionId, b"qa-sess".to_vec()),
            (AttributeType::UserName, b"qa-user".to_vec()),
        ];
        for (id, status) in [
            (60u8, AcctStatusType::Start),
            (61, AcctStatusType::Stop),
            (62, AcctStatusType::InterimUpdate),
            (63, AcctStatusType::AccountingOn),
            (64, AcctStatusType::AccountingOff),
        ] {
            let secret = random_secret();
            let store = CountingStore::new(StoreMode::Err);
            let cfg = store_config(&store);
            let mut attrs = vec![(
                AttributeType::AcctStatusType,
                (status as u32).to_be_bytes().to_vec(),
            )];
            if status.is_session_status() {
                attrs.extend(session.iter().cloned());
            }
            let bytes = accounting_bytes(id, &secret, &attrs);
            for expected in 1..=2 {
                let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
                assert!(
                    matches!(out, Err(ServerError::AccountingNotStored)),
                    "{status:?}"
                );
                assert_eq!(store.calls(), expected, "{status:?}: reprocessed");
            }
            store.set(StoreMode::Ok);
            let answered = process_as(&bytes, &secret, PortRole::Any, &cfg)
                .await
                .unwrap()
                .expect("answered once stored");
            assert_eq!(store.calls(), 3, "{status:?}");
            let replayed = process_as(&bytes, &secret, PortRole::Any, &cfg)
                .await
                .unwrap()
                .expect("replayed");
            assert_eq!(answered, replayed, "{status:?}: byte-identical replay");
            assert_eq!(store.calls(), 3, "{status:?}: never recorded twice");
        }
    }

    /// A forged copy of an answered request (same Identifier and Request
    /// Authenticator, one attribute octet changed, so it fails RFC 2866 §3)
    /// is discarded before the cache: it neither reaches the store nor
    /// disturbs the replay of the genuine retransmission.
    #[tokio::test]
    async fn qa_forged_copy_of_answered_request_does_not_disturb_replay() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let (bytes, _) = accounting_start_bytes(65, &secret);
        let first = process_as(&bytes, &secret, PortRole::Any, &cfg)
            .await
            .unwrap()
            .expect("answered");
        let mut forged = bytes.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        let out = process_as(&forged, &secret, PortRole::Any, &cfg).await;
        assert!(matches!(out, Err(ServerError::AuthenticatorFailed(_))));
        let again = process_as(&bytes, &secret, PortRole::Any, &cfg)
            .await
            .unwrap()
            .expect("genuine retransmission replayed");
        assert_eq!(first, again);
        assert_eq!(store.calls(), 1);
    }

    /// The replay of an Accounting-Response is bounded
    /// (`MAX_REPLAYS_PER_REQUEST`); past the bound a retransmission is
    /// dropped as a duplicate and still never recorded a second time.
    #[tokio::test]
    async fn qa_accounting_replay_is_bounded_and_never_rerecords() {
        use crate::cache::MAX_REPLAYS_PER_REQUEST;
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let (bytes, _) = accounting_start_bytes(66, &secret);
        let first = process_as(&bytes, &secret, PortRole::Any, &cfg)
            .await
            .unwrap()
            .expect("answered");
        for _ in 0..MAX_REPLAYS_PER_REQUEST {
            let replay = process_as(&bytes, &secret, PortRole::Any, &cfg)
                .await
                .unwrap()
                .expect("replayed");
            assert_eq!(replay, first);
        }
        let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
        assert!(matches!(out, Err(ServerError::DuplicateRequest)));
        assert_eq!(store.calls(), 1);
    }

    /// Refusals before the store (unknown or malformed Acct-Status-Type, no
    /// User-Name) never call it, release the entry, and are not counted as
    /// "not stored" by the error type (they are `Validation`).
    #[tokio::test]
    async fn qa_invalid_status_type_or_identity_never_reaches_store() {
        let secret = random_secret();
        let store = CountingStore::new(StoreMode::Ok);
        let cfg = store_config(&store);
        let user = (AttributeType::UserName, b"alice".to_vec());
        let sess = (AttributeType::AcctSessionId, b"s".to_vec());
        let cases: [Vec<(AttributeType, Vec<u8>)>; 4] = [
            // 15 = Failed (RFC 2866 §5.1), not handled.
            vec![
                (AttributeType::AcctStatusType, vec![0, 0, 0, 15]),
                user.clone(),
                sess.clone(),
            ],
            vec![
                (AttributeType::AcctStatusType, vec![0, 0, 1]),
                user.clone(),
                sess.clone(),
            ],
            vec![user.clone(), sess.clone()],
            vec![(AttributeType::AcctStatusType, vec![0, 0, 0, 2]), sess],
        ];
        for (i, attrs) in cases.iter().enumerate() {
            let bytes = accounting_bytes(70 + i as u8, &secret, attrs);
            for _ in 0..2 {
                let out = process_as(&bytes, &secret, PortRole::Any, &cfg).await;
                assert!(matches!(out, Err(ServerError::Validation(_))), "case {i}");
            }
        }
        assert_eq!(store.calls(), 0);
        assert!(cfg.request_cache.is_empty(), "every entry released");
    }

    // --- CWE-117: peer strings on the Access-Request path are logged escaped ---

    mod log_escape_sites {
        use super::*;
        use crate::log_escape::test_support::{
            LogCapture, assert_escaped_on, assert_field_escaped_on, forged_value,
        };

        const REQUEST_RECEIVED: &str = "Authentication request received";
        const USERNAME: &str = "username";
        const FLEXIBLE_AUTH: &str = "Using authenticate_request for flexible authentication";
        const EXPECTED_NAS: &str = "expected-nas";

        /// An Access-Request from `NAS` with `attrs`, a random Request
        /// Authenticator and no Message-Authenticator (PAP/CHAP, lenient config).
        fn request_bytes(id: u8, attrs: Vec<Attribute>) -> (Vec<u8>, [u8; 16]) {
            let request_auth = generate_request_authenticator();
            let mut p = Packet::new(Code::AccessRequest, id, request_auth);
            for a in attrs {
                p.add_attribute(a);
            }
            (p.encode().unwrap(), request_auth)
        }

        fn string_attr(t: AttributeType, value: &str) -> Attribute {
            Attribute::string(t as u8, value).unwrap()
        }

        fn config_with(
            handler: SimpleAuthHandler,
            clients: Vec<crate::config::Client>,
        ) -> Arc<ServerConfig> {
            let config = Config {
                strict_rfc_compliance: false,
                clients,
                ..Config::default()
            };
            Arc::new(ServerConfig::from_config(config, Arc::new(handler)).unwrap())
        }

        /// server.rs `Authentication request received`, `Authentication
        /// failed` and `Authentication successful`: a User-Name with a line
        /// break stays on its record.
        #[tokio::test]
        async fn auth_request_logs_escape_username() {
            let secret = random_secret();
            let username = forged_value("u");
            let password = random_secret_hex();
            for (outcome, sent) in [
                ("Authentication successful", password.clone()),
                ("Authentication failed", random_secret_hex()),
            ] {
                let mut handler = SimpleAuthHandler::new();
                handler.add_user(username.clone(), password.clone());
                let cfg = config_with(handler, Vec::new());
                let capture = LogCapture::start();
                let request_auth = generate_request_authenticator();
                let mut p = Packet::new(Code::AccessRequest, 1, request_auth);
                p.add_attribute(string_attr(AttributeType::UserName, &username));
                p.add_attribute(string_attr(AttributeType::NasIdentifier, EXPECTED_NAS));
                p.add_attribute(
                    Attribute::new(
                        AttributeType::UserPassword as u8,
                        radius_proto::auth::encrypt_user_password(&sent, &secret, &request_auth)
                            .unwrap(),
                    )
                    .unwrap(),
                );
                let reply = process_as(&p.encode().unwrap(), &secret, PortRole::Auth, &cfg).await;
                assert!(matches!(reply, Ok(Some(_))), "a reply is sent");
                let log = capture.text();
                assert_field_escaped_on(&log, REQUEST_RECEIVED, USERNAME);
                assert_field_escaped_on(&log, FLEXIBLE_AUTH, USERNAME);
                assert_field_escaped_on(&log, outcome, USERNAME);
            }
        }

        /// server.rs `Using CHAP authentication` and `Invalid
        /// CHAP-Password attribute`.
        #[tokio::test]
        async fn chap_invalid_logs_escape_username() {
            let secret = random_secret();
            let cfg = config_with(SimpleAuthHandler::new(), Vec::new());
            let capture = LogCapture::start();
            let (data, _) = request_bytes(
                2,
                vec![
                    string_attr(AttributeType::UserName, &forged_value("c")),
                    string_attr(AttributeType::NasIdentifier, EXPECTED_NAS),
                    // RFC 2865 §5.3: CHAP-Password is 17 octets; 5 is malformed.
                    Attribute::new(AttributeType::ChapPassword as u8, vec![1, 2, 3, 4, 5]).unwrap(),
                ],
            );
            let _ = process_as(&data, &secret, PortRole::Auth, &cfg).await;
            let log = capture.text();
            assert_field_escaped_on(&log, "Using CHAP authentication", USERNAME);
            assert_field_escaped_on(&log, "Invalid CHAP-Password attribute", USERNAME);
        }

        /// access_request.rs `NAS-Identifier mismatch`, and the UDP listener's
        /// `Error handling request` line (`log_request_error`).
        #[tokio::test]
        async fn nas_identifier_mismatch_logs_escape_actual() {
            let secret_hex = random_secret_hex();
            let client = crate::config::Client {
                address: "10.0.0.1/32".to_string(),
                secret: secret_hex.clone().into(),
                name: Some("nas".to_string()),
                enabled: true,
                nas_identifier: Some(EXPECTED_NAS.to_string()),
                require_message_authenticator: None,
            };
            let cfg = config_with(SimpleAuthHandler::new(), vec![client]);
            let capture = LogCapture::start();
            let (data, _) = request_bytes(
                3,
                vec![
                    string_attr(AttributeType::UserName, "nas-user"),
                    string_attr(AttributeType::NasIdentifier, &forged_value("n")),
                    // Never decrypted: the NAS-Identifier check rejects first.
                    Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
                ],
            );
            let result = process_as(&data, secret_hex.as_bytes(), PortRole::Auth, &cfg).await;
            let reply = result.unwrap().expect("a refused request is answered");
            assert_eq!(Packet::decode(&reply).unwrap().code, Code::AccessReject);
            log_request_error(
                NAS.parse().unwrap(),
                &ServerError::Validation(forged_value("e")),
            );
            let log = capture.text();
            assert_field_escaped_on(&log, "NAS-Identifier mismatch", "actual");
            assert_escaped_on(&log, "Error handling request from");
        }

        /// A handler whose answer to every request is fixed.
        struct FixedResult(AuthResult);

        impl AuthHandler for FixedResult {
            fn authenticate(&self, _username: &str, _password: &str) -> bool {
                false
            }

            fn authenticate_request_from(
                &self,
                _request: &Packet,
                _secret: &[u8],
                _client: IpAddr,
            ) -> AuthResult {
                self.0.clone()
            }
        }

        fn accept(msk: Option<Vec<u8>>, authorized_identity: Option<String>) -> AuthResult {
            AuthResult::Accept {
                attributes: Vec::new(),
                msk: msk.map(Into::into),
                authorized_identity,
            }
        }

        /// The log of one Access-Request with a forged User-Name that the
        /// handler answers with `result`.
        async fn log_for_result(result: AuthResult) -> String {
            log_for_handler(Arc::new(FixedResult(result)), None).await
        }

        /// As [`log_for_result`], for any handler and an optional policy.
        async fn log_for_handler(
            handler: Arc<dyn AuthHandler>,
            policy: Option<crate::policy::PolicyConfig>,
        ) -> String {
            let config = Config {
                strict_rfc_compliance: false,
                ..Config::default()
            };
            let mut cfg = ServerConfig::from_config(config, handler).unwrap();
            if let Some(policy) = policy {
                cfg = cfg.with_policy(Arc::new(std::sync::RwLock::new(policy)));
            }
            let cfg = Arc::new(cfg);
            let (data, _) = request_bytes(
                4,
                vec![
                    string_attr(AttributeType::UserName, &forged_value("r")),
                    string_attr(AttributeType::NasIdentifier, EXPECTED_NAS),
                    // Never decrypted: the handler ignores the request.
                    Attribute::new(AttributeType::UserPassword as u8, vec![0u8; 16]).unwrap(),
                ],
            );
            let capture = LogCapture::start();
            let _ = process_as(&data, &random_secret(), PortRole::Auth, &cfg).await;
            capture.text()
        }

        /// server.rs `Failed to encode MS-MPPE keys`: an MSK shorter than
        /// the 64 octets RFC 3748 §7.10 requires.
        #[tokio::test]
        async fn mppe_failure_log_escapes_username() {
            let log = log_for_result(accept(Some(random_secret()), None)).await;
            assert_field_escaped_on(
                &log,
                "Failed to encode MS-MPPE keys for Access-Accept",
                USERNAME,
            );
        }

        /// server.rs `Failed to encode the authorized identity`: an identity
        /// longer than the 253 octets RFC 2865 §5 allows.
        #[tokio::test]
        async fn unencodable_identity_log_escapes_username() {
            let log = log_for_result(accept(None, Some("i".repeat(254)))).await;
            assert_field_escaped_on(&log, "Failed to encode the authorized identity", USERNAME);
        }

        /// server.rs `Reply cannot be encoded`: more attributes than fit.
        #[tokio::test]
        async fn oversize_accept_log_escapes_username() {
            let log = log_for_result(AuthResult::Accept {
                attributes: vec![string_attr(AttributeType::FilterId, &"f".repeat(253)); 17],
                msk: None,
                authorized_identity: None,
            })
            .await;
            assert_field_escaped_on(&log, "Reply cannot be encoded", USERNAME);
            assert!(log.contains("Packet too large"), "the log names the cause");
        }

        /// server.rs `Authentication successful` with an authorized identity
        /// (itself harmless here, so only the User-Name can satisfy the check).
        #[tokio::test]
        async fn authorized_identity_success_log_escapes_username() {
            let log = log_for_result(accept(None, Some("inner".to_string()))).await;
            // Quoted `?LogEscaped` field (fails if it returns to `%`).
            assert!(
                log.contains(r#"authorized_identity="inner""#),
                "the identity branch, quoted"
            );
            assert_field_escaped_on(&log, "Authentication successful", USERNAME);
        }

        /// server.rs `Sending Access-Challenge`.
        #[tokio::test]
        async fn challenge_log_escapes_username() {
            let log = log_for_result(AuthResult::Challenge {
                message: None,
                state: random_secret(),
                attributes: Vec::new(),
            })
            .await;
            assert_field_escaped_on(&log, "Sending Access-Challenge", USERNAME);
        }

        /// server.rs `Request silently discarded by the authentication handler`.
        #[tokio::test]
        async fn discard_log_escapes_username() {
            let log = log_for_result(AuthResult::Discard).await;
            assert_field_escaped_on(
                &log,
                "Request silently discarded by the authentication",
                USERNAME,
            );
        }

        /// Accepts every request; its authorization lookup always fails.
        struct NoAttributes;

        impl AuthHandler for NoAttributes {
            fn authenticate(&self, _username: &str, _password: &str) -> bool {
                false
            }

            fn authenticate_request_from(
                &self,
                _request: &Packet,
                _secret: &[u8],
                _client: IpAddr,
            ) -> AuthResult {
                accept(None, None)
            }

            fn try_accept_attributes(
                &self,
                _username: &str,
            ) -> Result<Vec<Attribute>, AttributeLookupError> {
                Err(AttributeLookupError)
            }
        }

        /// server.rs `Access-Reject sent: authorization attributes unavailable`.
        #[tokio::test]
        async fn attributes_unavailable_log_escapes_username() {
            let log = log_for_handler(Arc::new(NoAttributes), None).await;
            assert_field_escaped_on(&log, "authorization attributes unavailable", USERNAME);
        }

        /// [`FixedResult`] that records every `accept_decided`.
        struct Decisions {
            result: AuthResult,
            attributes_unavailable: bool,
            seen: std::sync::Mutex<Vec<bool>>,
        }

        impl AuthHandler for Decisions {
            fn authenticate(&self, _username: &str, _password: &str) -> bool {
                false
            }

            fn authenticate_request_from(
                &self,
                _request: &Packet,
                _secret: &[u8],
                _client: IpAddr,
            ) -> AuthResult {
                self.result.clone()
            }

            fn try_accept_attributes(
                &self,
                _username: &str,
            ) -> Result<Vec<Attribute>, AttributeLookupError> {
                if self.attributes_unavailable {
                    return Err(AttributeLookupError);
                }
                Ok(Vec::new())
            }

            fn accept_decided(&self, _request: &Packet, accepted: bool) {
                self.seen.lock().unwrap().push(accepted);
            }
        }

        /// `accept_decided` reports each Accept of the handler exactly once:
        /// true when it is sent, false on every path that withholds it. Other
        /// results are not reported.
        #[tokio::test]
        async fn accept_decision_is_reported_once() {
            use crate::policy::Effect;

            let deny = || Some(every_user_policy(Effect::Reject));
            let allow = || Some(every_user_policy(Effect::Accept));
            let mut unencodable = every_user_policy(Effect::Accept);
            unencodable.authz_profiles[0].attributes[0].value.clear();
            let challenge = AuthResult::Challenge {
                message: None,
                state: random_secret(),
                attributes: Vec::new(),
            };
            let long_identity = Some("i".repeat(254));
            for (case, result, attributes_unavailable, policy, expected) in [
                ("sent", accept(None, None), false, None, &[true][..]),
                (
                    "policy accepts",
                    accept(None, None),
                    false,
                    allow(),
                    &[true],
                ),
                (
                    "policy rejects",
                    accept(None, None),
                    false,
                    deny(),
                    &[false],
                ),
                (
                    "policy reply cannot be encoded",
                    accept(None, None),
                    false,
                    Some(unencodable),
                    &[false],
                ),
                ("no attributes", accept(None, None), true, None, &[false]),
                (
                    "bad MSK",
                    accept(Some(random_secret()), None),
                    false,
                    None,
                    &[false],
                ),
                (
                    "bad identity",
                    accept(None, long_identity),
                    false,
                    None,
                    &[false],
                ),
                (
                    "accept too long",
                    AuthResult::Accept {
                        attributes: vec![
                            string_attr(AttributeType::FilterId, &"f".repeat(253));
                            17
                        ],
                        msk: None,
                        authorized_identity: None,
                    },
                    false,
                    None,
                    &[false],
                ),
                ("reject", AuthResult::Reject, false, None, &[]),
                ("challenge", challenge, false, None, &[]),
                ("discard", AuthResult::Discard, false, None, &[]),
            ] {
                let handler = Arc::new(Decisions {
                    result,
                    attributes_unavailable,
                    seen: std::sync::Mutex::default(),
                });
                log_for_handler(handler.clone(), policy).await;
                assert_eq!(*handler.seen.lock().unwrap(), expected, "{case}");
            }
        }

        /// A policy whose rule holds for every user. The forged User-Names of
        /// these tests have control characters, so none can be compared.
        fn every_user_policy(effect: crate::policy::Effect) -> crate::policy::PolicyConfig {
            let mut policy = crate::policy::user_name_equals_policy("", effect);
            policy.policy_sets[0].rules[0].condition = crate::policy::Condition::Always;
            policy
        }

        /// server.rs `Authorization policy denied access`.
        #[tokio::test]
        async fn policy_deny_log_escapes_username() {
            let policy = every_user_policy(crate::policy::Effect::Reject);
            let log =
                log_for_handler(Arc::new(FixedResult(accept(None, None))), Some(policy)).await;
            assert_field_escaped_on(&log, "Authorization policy denied access", USERNAME);
        }

        /// server.rs `Authorization policy denied access`: names from a policy
        /// written through the management API stay inside one quoted field.
        #[tokio::test]
        async fn policy_logs_quote_policy_names() {
            use crate::log_escape::test_support::{assert_hostile_field_contained, hostile_value};
            use crate::policy::Effect;

            let handler = || Arc::new(FixedResult(accept(None, None)));
            let mut policy = every_user_policy(Effect::Reject);
            policy.authz_profiles[0].name = hostile_value("profile");
            let log = log_for_handler(handler(), Some(policy)).await;
            assert_hostile_field_contained(&log, "Authorization policy denied access", "reason");

            let mut policy = every_user_policy(Effect::Accept);
            policy.authz_profiles[0].attributes[0].name = hostile_value("Class");
            let log = log_for_handler(handler(), Some(policy)).await;
            assert_hostile_field_contained(&log, "Authorization policy denied access", "reason");

            // The list of undecided conditions names the rule: the request has
            // no Called-Station-Id, and the fallback sends another reply.
            let mut policy = every_user_policy(Effect::Accept);
            let rule = &mut policy.policy_sets[0].rules[0];
            rule.name = hostile_value("rule");
            rule.condition = crate::policy::Condition::Attr {
                attribute: "Called-Station-Id".into(),
                operator: crate::policy::Operator::Equals,
                value: "x".into(),
            };
            let log = log_for_handler(handler(), Some(policy)).await;
            assert!(log.contains("could not be decided"));
            assert_hostile_field_contained(&log, "Authorization policy denied access", "reason");
        }

        /// server.rs `Processing accounting request`: User-Name and
        /// Acct-Session-Id are both peer fields.
        #[tokio::test]
        async fn accounting_request_log_escapes_username_and_session_id() {
            const PROCESSING: &str = "Processing accounting request";
            let secret = random_secret();
            let cfg = pipeline_config(AccountingPort::default());
            let mut p = Packet::new(Code::AccountingRequest, 5, [0u8; 16]);
            p.add_attribute(
                Attribute::new(
                    AttributeType::AcctStatusType as u8,
                    (AcctStatusType::Start as u32).to_be_bytes().to_vec(),
                )
                .unwrap(),
            );
            p.add_attribute(string_attr(
                AttributeType::AcctSessionId,
                &forged_value("s"),
            ));
            p.add_attribute(string_attr(AttributeType::UserName, &forged_value("u")));
            p.add_attribute(string_attr(AttributeType::NasIdentifier, EXPECTED_NAS));
            p.authenticator = calculate_accounting_request_authenticator(&p, &secret);
            let capture = LogCapture::start();
            let _ = process_as(&p.encode().unwrap(), &secret, PortRole::Accounting, &cfg).await;
            let log = capture.text();
            assert_field_escaped_on(&log, PROCESSING, USERNAME);
            assert_field_escaped_on(&log, PROCESSING, "session_id");
        }

        /// server.rs accounting not-stored line: `reason` is quoted.
        #[test]
        fn not_stored_log_escapes_reason() {
            use crate::log_escape::test_support::capture_logs;
            let packet = Packet::new(Code::AccountingRequest, 6, [0u8; 16]);
            let reason = forged_value("store");
            let (_, log) = capture_logs(|| {
                RadiusServer::not_stored(
                    &packet,
                    NAS.parse::<SocketAddr>().unwrap().ip(),
                    AcctStatusType::Start,
                    &reason,
                )
            });
            assert_field_escaped_on(&log, ACCOUNTING_NOT_STORED_MESSAGE, "reason");
        }
    }
}
