//! Server-originated CoA / Disconnect (RFC 5176) over the established RadSec
//! connection.
//!
//! RadSec is one long-lived TLS connection per NAS, opened by the NAS. To send a
//! Disconnect-Request / CoA-Request the server writes it *back* over that same
//! connection (server→NAS) and correlates the NAS's ACK/NAK by RADIUS Identifier.
//!
//! [`NasRegistry`] maps an authenticated NAS identity (its client-cert CN) to a
//! channel into its live connection task. A trigger (the management API) calls
//! [`NasRegistry::send`]; the connection task ([`crate::radsec`]) allocates the
//! Identifier, computes the Request Authenticator, writes the frame, and routes
//! the matching reply back.
//!
//! The request is logged by its trigger, before it can reach the NAS, and every
//! valid answer by the connection task, whether or not a caller still waits.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use radius_proto::{Attribute, AttributeType, Code, Packet, PacketError};
use tokio::sync::{mpsc, oneshot};

use crate::audit::{IdentitySource, bounded_identity};
use crate::log_escape::LogEscaped;

/// A pending server-originated request handed to a connection task.
#[derive(Debug)]
pub struct CoaJob {
    /// The NAS it is for, as registered in [`NasRegistry`]; for the log.
    pub nas: String,
    /// What to send; the connection task fills in the Identifier and Request
    /// Authenticator.
    pub request: DynAuthRequest,
    /// Where the connection task delivers the NAS's ACK/NAK packet, or the
    /// reason why the request was not sent.
    pub reply: oneshot::Sender<Result<Packet, CoaError>>,
    /// How long the caller waits for the ACK/NAK. The connection task does
    /// not idle-close the connection before then (RFC 5176 §2.3: the reply
    /// reports the outcome of a request the NAS may already have executed).
    pub timeout: Duration,
}

/// Errors originating a CoA / Disconnect. Only [`CoaError::Timeout`] and
/// [`CoaError::ConnectionClosed`] leave open whether the NAS acted on it.
#[derive(Debug, thiserror::Error)]
pub enum CoaError {
    #[error("NAS '{0}' is not connected over RadSec")]
    NasNotConnected(String),
    #[error(
        "no session identifier: set at least one of acct_session_id, calling_station_id, \
         nas_port_id and user_name (the NAS fields alone match every session of the NAS)"
    )]
    NoSessionIdentifier,
    /// The name of the [`SessionKey`] field, never its value.
    #[error("invalid {0}: expected text of 1 to 253 octets")]
    InvalidIdentifier(&'static str),
    /// The name of the [`SessionKey`] field.
    #[error("invalid {0}: expected the unicast address of the NAS")]
    InvalidNasAddress(&'static str),
    #[error("{0} may appear only once in the changes")]
    RepeatedChange(&'static str),
    /// The name of the [`SessionKey`] field that holds the attribute.
    #[error("{0} identifies the session or the NAS and cannot be a change")]
    IdentifierAsChange(&'static str),
    #[error(
        "Service-Type Authorize Only needs a State, and no change can be requested beside them"
    )]
    AuthorizeOnly,
    #[error(
        "request not sent: no free RADIUS Identifier on the connection (256 requests in flight)"
    )]
    NoFreeIdentifier,
    #[error("no valid answer from the NAS in time; it may have acted on the request")]
    Timeout,
    #[error(
        "the RadSec connection closed before the NAS answered; it may have acted on the request"
    )]
    ConnectionClosed,
    #[error("request not sent: failed to encode it: {0}")]
    Encode(#[from] PacketError),
}

/// Identifying attributes that let the NAS match the target session (RFC 5176
/// §3). At least one session identifier is needed; the NAS NAKs with
/// Session-Context-Not-Found (503) if nothing matches.
///
/// Only `acct_session_id` names one session. The others can match several, and
/// the NAS applies the request to all of them.
///
/// `user_name` is compared with the name that the NAS holds for a session. That
/// need not be the user's: with an anonymous identity (RFC 9190 §2.1.8, RFC 9930
/// §2) it can be the outer one, such as `@example.com`, if the NAS does not
/// take the User-Name of the Access-Accept. Alone, such a name matches the
/// sessions of many users, and the user's own name matches none. Set
/// `acct_session_id` too to mean one session.
///
/// A new field needs an entry in `SESSION_KEY_TYPES`.
#[derive(Default, Clone)]
pub struct SessionKey {
    pub acct_session_id: Option<String>,
    pub calling_station_id: Option<String>,
    pub nas_port_id: Option<String>,
    pub user_name: Option<String>,
    /// Which NAS is meant, for a RadSec peer that serves several. This and the
    /// next two are not session identifiers.
    pub nas_ip_address: Option<Ipv4Addr>,
    pub nas_ipv6_address: Option<Ipv6Addr>,
    pub nas_identifier: Option<String>,
}

/// The identifiers that are set, text escaped with [`LogEscaped`]: this is the
/// form that goes into the log.
impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("SessionKey");
        for (name, value) in [
            ("acct_session_id", &self.acct_session_id),
            ("calling_station_id", &self.calling_station_id),
            ("nas_port_id", &self.nas_port_id),
            ("user_name", &self.user_name),
            ("nas_identifier", &self.nas_identifier),
        ] {
            if let Some(value) = value {
                out.field(name, &LogEscaped(value));
            }
        }
        if let Some(address) = &self.nas_ip_address {
            out.field("nas_ip_address", address);
        }
        if let Some(address) = &self.nas_ipv6_address {
            out.field("nas_ipv6_address", address);
        }
        out.finish()
    }
}

impl SessionKey {
    /// The identifiers as attributes, at least one of them of the session.
    ///
    /// RFC 5176 §3: the NAS applies the request to every session that matches
    /// all identifiers, so one that is missing or left out widens the match, up
    /// to every session of the NAS. Anything unusable is therefore refused.
    ///
    /// # Errors
    /// [`CoaError::InvalidIdentifier`] for text that is empty or too long,
    /// [`CoaError::InvalidNasAddress`] for an address that no NAS can have, and
    /// [`CoaError::NoSessionIdentifier`] if no session identifier is set.
    pub fn to_attributes(&self) -> Result<Vec<Attribute>, CoaError> {
        use AttributeType as Type;

        let session = [
            text(
                "acct_session_id",
                Type::AcctSessionId,
                &self.acct_session_id,
            )?,
            text(
                "calling_station_id",
                Type::CallingStationId,
                &self.calling_station_id,
            )?,
            text("nas_port_id", Type::NasPortId, &self.nas_port_id)?,
            // RFC 5176 §3: SHOULD be present (or Chargeable-User-Identity).
            text("user_name", Type::UserName, &self.user_name)?,
        ];
        // RFC 5176 §3: the NAS identification attributes.
        let nas = [
            nas_address("nas_ip_address", self.nas_ip_address.map(IpAddr::V4))?,
            nas_address("nas_ipv6_address", self.nas_ipv6_address.map(IpAddr::V6))?,
            text("nas_identifier", Type::NasIdentifier, &self.nas_identifier)?,
        ];
        if session.iter().all(Option::is_none) {
            return Err(CoaError::NoSessionIdentifier);
        }
        Ok(session.into_iter().chain(nas).flatten().collect())
    }
}

/// The attribute for the text field `name`, if it is set.
fn text(
    name: &'static str,
    kind: AttributeType,
    value: &Option<String>,
) -> Result<Option<Attribute>, CoaError> {
    let Some(value) = value else { return Ok(None) };
    // RFC 2865 §5: text of length zero MUST NOT be sent.
    if value.is_empty() {
        return Err(CoaError::InvalidIdentifier(name));
    }
    Attribute::string(kind as u8, value.as_str())
        .map(Some)
        .map_err(|_| CoaError::InvalidIdentifier(name))
}

/// NAS-IP-Address (RFC 2865 §5.4) or NAS-IPv6-Address (RFC 3162 §2.1) for the
/// field `name`, if it is set. An IPv4-mapped address belongs in the former.
fn nas_address(name: &'static str, value: Option<IpAddr>) -> Result<Option<Attribute>, CoaError> {
    let Some(address) = value else {
        return Ok(None);
    };
    let (kind, octets, unusable) = match address {
        IpAddr::V4(ip) => (
            AttributeType::NasIpAddress,
            ip.octets().to_vec(),
            ip.is_broadcast(),
        ),
        IpAddr::V6(ip) => (
            AttributeType::NasIpv6Address,
            ip.octets().to_vec(),
            ip.to_ipv4_mapped().is_some(),
        ),
    };
    if unusable || address.is_unspecified() || address.is_multicast() {
        return Err(CoaError::InvalidNasAddress(name));
    }
    Ok(Some(Attribute::new(kind as u8, octets)?))
}

/// The number of the next request, see [`Origin::request_id`]. Shared by the
/// process, because the log is.
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Which session a request is about and who asked for it. Only for the log:
/// nothing of it but the session identifiers is sent.
#[derive(Debug, Clone)]
pub struct Origin {
    /// Links the log lines of one request. Unique until the process restarts,
    /// except that clones of a [`DynAuthRequest`] share it.
    pub request_id: u64,
    pub session: SessionKey,
    /// The identity the server verified or trusts. `None` if no caller was
    /// named (see [`DynAuthRequest::requested_by`]).
    pub principal: Option<String>,
    /// How far `principal` can be trusted.
    pub identity_source: Option<IdentitySource>,
    /// The user for whom `principal`, a front end, forwarded the request.
    pub forwarded_user: Option<String>,
}

/// A CoA-Request or Disconnect-Request that identifies its session and fits
/// into a packet. Only [`coa_request`] and [`disconnect_request`] make one, so
/// nothing else can be sent to a NAS.
#[derive(Debug, Clone)]
pub struct DynAuthRequest {
    packet: Packet,
    origin: Origin,
}

impl DynAuthRequest {
    fn new(code: Code, session: &SessionKey, attributes: Vec<Attribute>) -> Result<Self, CoaError> {
        let mut packet = Packet::new(code, 0, [0u8; 16]);
        packet.attributes = attributes;
        // Refuses a request over 4096 octets here, where the caller can see
        // why. The Identifier and Authenticator do not change the length.
        packet.encode()?;
        Ok(Self {
            packet,
            origin: Origin {
                request_id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
                session: session.clone(),
                principal: None,
                identity_source: None,
                forwarded_user: None,
            },
        })
    }

    /// Name the caller, for the log. Both names are cut to 512 octets, because
    /// the connection task keeps them with the pending request.
    #[must_use]
    pub fn requested_by(
        mut self,
        principal: &str,
        identity_source: IdentitySource,
        forwarded_user: Option<&str>,
    ) -> Self {
        self.origin.principal = Some(bounded_identity(principal));
        self.origin.identity_source = Some(identity_source);
        self.origin.forwarded_user = forwarded_user.map(bounded_identity);
        self
    }

    /// The session and the caller, for the log.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The packet, without Identifier and Request Authenticator.
    #[must_use]
    pub fn into_packet(self) -> Packet {
        self.packet
    }
}

/// Every Error-Cause of a reply: a NAK may have several (RFC 5176 §3.6). A
/// value that is not 4 octets long is none (RFC 5176 §3.5: Length = 6). It does
/// not change whether the reply is an ACK or a NAK.
#[must_use]
pub fn error_causes(reply: &Packet) -> Vec<u32> {
    reply
        .attributes
        .iter()
        .filter(|a| a.attr_type == AttributeType::ErrorCause as u8)
        .filter_map(|a| a.as_integer().ok())
        .collect()
}

/// Build a Disconnect-Request (RFC 5176): terminate the matched session.
///
/// # Errors
/// As [`SessionKey::to_attributes`].
pub fn disconnect_request(session: &SessionKey) -> Result<DynAuthRequest, CoaError> {
    DynAuthRequest::new(Code::DisconnectRequest, session, session.to_attributes()?)
}

const SERVICE_TYPE: u8 = AttributeType::ServiceType as u8;
const STATE: u8 = AttributeType::State as u8;

// Identification attributes without an `AttributeType`.
/// Chargeable-User-Identity (RFC 4372).
const CHARGEABLE_USER_IDENTITY: u8 = 89;
/// Framed-Interface-Id (RFC 3162 §2.2).
const FRAMED_INTERFACE_ID: u8 = 96;
/// Framed-IPv6-Prefix (RFC 3162 §2.3).
const FRAMED_IPV6_PREFIX: u8 = 97;

/// Service-Type "Authorize Only" (RFC 5176 §3.2, value from RFC 3576).
const AUTHORIZE_ONLY: u32 = 17;

/// What [`SessionKey`] can set, with the name of the field. RFC 5176 §3.6:
/// each may appear once in a request, and for identification only (Note 1).
const SESSION_KEY_TYPES: [(AttributeType, &str); 7] = [
    (AttributeType::AcctSessionId, "acct_session_id"),
    (AttributeType::CallingStationId, "calling_station_id"),
    (AttributeType::NasPortId, "nas_port_id"),
    (AttributeType::UserName, "user_name"),
    (AttributeType::NasIpAddress, "nas_ip_address"),
    (AttributeType::NasIpv6Address, "nas_ipv6_address"),
    (AttributeType::NasIdentifier, "nas_identifier"),
];

/// Other attributes of which RFC 5176 §3.6 allows one instance in a
/// CoA-Request: those `policy_enforce::reply_attribute` can encode, those of
/// §3.2, and the identification attributes [`SessionKey`] has no field for.
const SINGLE_CHANGES: [(u8, &str); 11] = [
    (AttributeType::SessionTimeout as u8, "Session-Timeout"),
    (AttributeType::IdleTimeout as u8, "Idle-Timeout"),
    (AttributeType::TerminationAction as u8, "Termination-Action"),
    (SERVICE_TYPE, "Service-Type"),
    (STATE, "State"),
    (AttributeType::NasPort as u8, "NAS-Port"),
    (AttributeType::FramedIpAddress as u8, "Framed-IP-Address"),
    (AttributeType::CalledStationId as u8, "Called-Station-Id"),
    (
        AttributeType::AcctMultiSessionId as u8,
        "Acct-Multi-Session-Id",
    ),
    (CHARGEABLE_USER_IDENTITY, "Chargeable-User-Identity"),
    (FRAMED_INTERFACE_ID, "Framed-Interface-Id"),
];

/// Identification attributes of RFC 5176 §3 that are allowed beside
/// "Authorize Only" and that [`SessionKey`] cannot set.
const OTHER_IDENTIFIERS: [u8; 8] = [
    AttributeType::NasPort as u8,
    AttributeType::FramedIpAddress as u8,
    AttributeType::VendorSpecific as u8,
    AttributeType::CalledStationId as u8,
    AttributeType::AcctMultiSessionId as u8,
    CHARGEABLE_USER_IDENTITY,
    FRAMED_INTERFACE_ID,
    FRAMED_IPV6_PREFIX,
];

/// Refuse changes that RFC 5176 does not allow beside a [`SessionKey`]. Other
/// attribute types, which the management API cannot produce, are up to the
/// caller.
fn check_changes(changes: &[Attribute]) -> Result<(), CoaError> {
    for (kind, name) in SESSION_KEY_TYPES {
        if changes.iter().any(|c| c.attr_type == kind as u8) {
            return Err(CoaError::IdentifierAsChange(name));
        }
    }
    for (kind, name) in SINGLE_CHANGES {
        if changes.iter().filter(|c| c.attr_type == kind).count() > 1 {
            return Err(CoaError::RepeatedChange(name));
        }
    }
    let authorize_only = changes
        .iter()
        .any(|c| c.attr_type == SERVICE_TYPE && c.as_integer().is_ok_and(|v| v == AUTHORIZE_ONLY));
    // RFC 5176 §3.2, §3.3: MUST contain a State, and nothing else but
    // identification attributes.
    if authorize_only {
        let state = changes
            .iter()
            .any(|c| c.attr_type == STATE && !c.value.is_empty());
        let alone = changes.iter().all(|c| {
            [SERVICE_TYPE, STATE].contains(&c.attr_type) || OTHER_IDENTIFIERS.contains(&c.attr_type)
        });
        if !state || !alone {
            return Err(CoaError::AuthorizeOnly);
        }
    }
    Ok(())
}

/// Build a CoA-Request (RFC 5176): apply `changes` (e.g. a new Filter-Id or VLAN)
/// to the matched session in place.
///
/// # Errors
/// As [`SessionKey::to_attributes`]; [`CoaError::IdentifierAsChange`] for a
/// change that belongs in `session`, [`CoaError::RepeatedChange`] if an
/// attribute that may appear once is repeated, [`CoaError::AuthorizeOnly`] for
/// that Service-Type without a State or beside other changes, and
/// [`CoaError::Encode`] if the changes do not fit into a packet.
pub fn coa_request(
    session: &SessionKey,
    changes: Vec<Attribute>,
) -> Result<DynAuthRequest, CoaError> {
    let mut attributes = session.to_attributes()?;
    check_changes(&changes)?;
    attributes.extend(changes);
    DynAuthRequest::new(Code::CoaRequest, session, attributes)
}

/// Registry of live RadSec connections, keyed by the NAS client-cert identity
/// (CN). Shared between the RadSec listener (which registers connections) and the
/// trigger that originates CoA/Disconnect.
#[derive(Debug, Default)]
pub struct NasRegistry {
    // value = (registration token, sender into the connection task). The token
    // lets a connection deregister only its *own* entry, so a reconnect that
    // replaced it isn't clobbered when the stale connection drops.
    conns: DashMap<String, (u64, mpsc::Sender<CoaJob>)>,
    next_token: AtomicU64,
}

impl NasRegistry {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register a connection's job channel under `nas_id`. Returns a guard that
    /// deregisters exactly this registration on drop. A newer registration for
    /// the same id replaces this one (last connection wins).
    ///
    /// TODO(gap): of several connections with one name (RFC 6613 §2.6.1 allows
    /// them), only the newest is known. When it closes, CoA/Disconnect does not
    /// reach the NAS until it opens another connection, although an older one
    /// is still open.
    pub fn register(self: &Arc<Self>, nas_id: String, tx: mpsc::Sender<CoaJob>) -> ConnGuard {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        self.conns.insert(nas_id.clone(), (token, tx));
        ConnGuard {
            registry: Arc::clone(self),
            nas_id,
            token,
        }
    }

    /// The NAS identities (cert CNs) with a live RadSec connection.
    #[must_use]
    pub fn connected(&self) -> Vec<String> {
        self.conns.iter().map(|e| e.key().clone()).collect()
    }

    /// Send a CoA/Disconnect `request` to `nas_id` and await its ACK/NAK.
    ///
    /// # Errors
    /// [`CoaError::NasNotConnected`] if no live connection, [`CoaError::Timeout`]
    /// if the NAS gives no valid answer in `timeout`,
    /// [`CoaError::ConnectionClosed`], or the reason why the connection task did
    /// not send the request.
    pub async fn send(
        &self,
        nas_id: &str,
        request: DynAuthRequest,
        timeout: Duration,
    ) -> Result<Packet, CoaError> {
        let not_connected = || CoaError::NasNotConnected(nas_id.to_string());
        let tx = self
            .conns
            .get(nas_id)
            .map(|e| e.value().1.clone())
            .ok_or_else(not_connected)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        let job = CoaJob {
            nas: nas_id.to_string(),
            request,
            reply: reply_tx,
            timeout,
        };
        // The timeout covers the wait for a place in the job channel too, which
        // a busy connection task may not empty.
        let answer = async {
            // The connection ended before it could take the job: nothing was sent.
            tx.send(job).await.map_err(|_| not_connected())?;
            reply_rx.await.map_err(|_| CoaError::ConnectionClosed)?
        };
        tokio::time::timeout(timeout, answer)
            .await
            .map_err(|_| CoaError::Timeout)?
    }
}

/// Deregisters a connection's registry entry on drop (connection close).
#[derive(Debug)]
pub struct ConnGuard {
    registry: Arc<NasRegistry>,
    nas_id: String,
    token: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        // Only remove if this exact registration is still current — a reconnect
        // may have replaced it with a newer token.
        self.registry
            .conns
            .remove_if(&self.nas_id, |_, (t, _)| *t == self.token);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use super::*;

    fn session(id: &str, station: Option<&str>, port: Option<&str>) -> SessionKey {
        SessionKey {
            acct_session_id: Some(id.to_string()),
            calling_station_id: station.map(str::to_string),
            nas_port_id: port.map(str::to_string),
            ..SessionKey::default()
        }
    }

    /// Octets written by hand from RFC 2866 §5.5, RFC 2865 §5.31, §5.1, §5.4
    /// and §5.32, RFC 2869 §5.17 and RFC 3162 §2.1.
    #[test]
    fn requests_carry_every_identifier() {
        let key = SessionKey {
            user_name: Some("bob".to_string()),
            nas_ip_address: Some(Ipv4Addr::new(192, 0, 2, 7)),
            nas_ipv6_address: Some("2001:db8::7".parse().unwrap()),
            nas_identifier: Some("sw".to_string()),
            ..session("8A01", Some("AA"), Some("e0"))
        };
        #[rustfmt::skip]
        let identifiers = [
            44, 6, b'8', b'A', b'0', b'1', 31, 4, b'A', b'A', 87, 4, b'e', b'0',
            1, 5, b'b', b'o', b'b', 4, 6, 192, 0, 2, 7,
            95, 18, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
            32, 4, b's', b'w',
        ];
        let octets = disconnect_request(&key)
            .unwrap()
            .into_packet()
            .encode()
            .unwrap();
        assert_eq!((octets[0], &octets[20..]), (40, &identifiers[..]));

        let change = Attribute::integer(27, 60).unwrap();
        let octets = coa_request(&key, vec![change])
            .unwrap()
            .into_packet()
            .encode()
            .unwrap();
        assert_eq!(octets[0], 43);
        let (sent, change) = octets[20..].split_at(identifiers.len());
        assert_eq!(sent, identifiers);
        assert_eq!(change, [27, 6, 0, 0, 0, 60]);
    }

    /// RFC 5176 §3: with NAS identification only, every session would match.
    #[test]
    fn a_user_is_a_session_identifier_and_a_nas_is_not() {
        let user = SessionKey {
            user_name: Some("bob".to_string()),
            ..SessionKey::default()
        };
        assert!(disconnect_request(&user).is_ok());
        let nas = SessionKey {
            nas_ip_address: Some(Ipv4Addr::new(192, 0, 2, 7)),
            nas_ipv6_address: Some("2001:db8::7".parse().unwrap()),
            nas_identifier: Some("sw".to_string()),
            ..SessionKey::default()
        };
        assert!(matches!(
            disconnect_request(&nas),
            Err(CoaError::NoSessionIdentifier)
        ));
    }

    #[test]
    fn an_address_that_no_nas_can_have_is_refused() {
        for (address, ok) in [
            ("192.0.2.7", true),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("2001:db8::7", true),
            ("::", false),
            ("ff02::1", false),
            ("::ffff:192.0.2.7", false),
        ] {
            let mut key = session("s", None, None);
            let name = match address.parse().unwrap() {
                IpAddr::V4(ip) => {
                    key.nas_ip_address = Some(ip);
                    "nas_ip_address"
                }
                IpAddr::V6(ip) => {
                    key.nas_ipv6_address = Some(ip);
                    "nas_ipv6_address"
                }
            };
            match disconnect_request(&key) {
                Ok(_) => assert!(ok, "{address}"),
                Err(CoaError::InvalidNasAddress(field)) => {
                    assert!(!ok && field == name, "{address}: {field}");
                }
                Err(e) => panic!("{address}: {e}"),
            }
        }
    }

    /// The form that goes into the log: only what is set, text escaped.
    #[test]
    fn session_key_debug_is_escaped() {
        let key = SessionKey {
            user_name: Some("bob\nx".to_string()),
            nas_ip_address: Some(Ipv4Addr::new(192, 0, 2, 7)),
            nas_ipv6_address: Some("2001:db8::7".parse().unwrap()),
            nas_identifier: Some("sw\"1".to_string()),
            ..SessionKey::default()
        };
        assert_eq!(
            format!("{key:?}"),
            r#"SessionKey { user_name: "bob\nx", nas_identifier: "sw\"1", nas_ip_address: 192.0.2.7, nas_ipv6_address: 2001:db8::7 }"#
        );
    }

    #[test]
    fn no_request_without_a_usable_identifier() {
        let refused = |key: &SessionKey| {
            let error = disconnect_request(key).unwrap_err().to_string();
            assert_eq!(coa_request(key, vec![]).unwrap_err().to_string(), error);
            error
        };
        assert!(refused(&SessionKey::default()).starts_with("no session identifier"));
        let max = "x".repeat(253);
        assert!(disconnect_request(&session(&max, Some(&max), Some(&max))).is_ok());
        // 254 octets, the second time in 127 characters.
        for bad in [String::new(), "x".repeat(254), "é".repeat(127)] {
            for (key, name) in [
                (session(&bad, Some("AA"), None), "acct_session_id"),
                (session("s", Some(&bad), None), "calling_station_id"),
                (session("s", None, Some(&bad)), "nas_port_id"),
                (
                    SessionKey {
                        user_name: Some(bad.clone()),
                        ..session("s", None, None)
                    },
                    "user_name",
                ),
                (
                    SessionKey {
                        nas_identifier: Some(bad.clone()),
                        ..session("s", None, None)
                    },
                    "nas_identifier",
                ),
            ] {
                assert_eq!(
                    refused(&key),
                    format!("invalid {name}: expected text of 1 to 253 octets")
                );
            }
        }
    }

    /// The connection task keeps the names, so they are bounded here.
    #[test]
    fn requested_by_bounds_the_names() {
        let long = "x".repeat(100_000);
        let request = disconnect_request(&session("s", None, None))
            .unwrap()
            .requested_by(&long, IdentitySource::ForwardedHeader, Some(&long));
        let origin = request.origin();
        assert_eq!(origin.principal.as_ref().unwrap().len(), 512);
        assert_eq!(origin.forwarded_user.as_ref().unwrap().len(), 512);
    }

    /// RFC 5176 §3.6: 0-1 of 27, 28 and 29, 0+ of the others.
    #[test]
    fn coa_request_refuses_changes_a_nas_cannot_apply() {
        let key = session("s", None, None);
        for (kind, once) in [(27, true), (28, true), (29, true), (11, false), (64, false)] {
            let change = Attribute::integer(kind, 1).unwrap();
            assert!(coa_request(&key, vec![change.clone()]).is_ok());
            let twice = coa_request(&key, vec![change.clone(), change]);
            let refused = matches!(twice, Err(CoaError::RepeatedChange(_)));
            assert_eq!(refused, once, "{kind}");
        }
        // 20 octets of header, 3 of identifier and 255 for each change.
        let class = Attribute::new(25, vec![1; 253]).unwrap();
        assert!(coa_request(&key, vec![class.clone(); 15]).is_ok());
        assert!(matches!(
            coa_request(&key, vec![class; 16]),
            Err(CoaError::Encode(PacketError::PacketTooLarge(4103)))
        ));
    }

    /// RFC 5176 §3.6: each identification attribute 0-1, and never a change.
    #[test]
    fn coa_request_refuses_a_second_identifier() {
        let key = session("s", None, None);
        for (kind, name) in [
            (44, "acct_session_id"),
            (31, "calling_station_id"),
            (87, "nas_port_id"),
            (1, "user_name"),
            (4, "nas_ip_address"),
            (95, "nas_ipv6_address"),
            (32, "nas_identifier"),
        ] {
            let change = Attribute::new(kind, vec![b'x'; 4]).unwrap();
            match coa_request(&key, vec![change]) {
                Err(CoaError::IdentifierAsChange(field)) => assert_eq!(field, name),
                other => panic!("{kind}: {other:?}"),
            }
        }
        for kind in [5, 6, 8, 24, 30, 50, 89, 96] {
            let change = Attribute::integer(kind, 1).unwrap();
            assert!(
                coa_request(&key, vec![change.clone()]).is_ok(),
                "{kind}: once"
            );
            let twice = coa_request(&key, vec![change.clone(), change]);
            assert!(
                matches!(twice, Err(CoaError::RepeatedChange(_))),
                "{kind}: twice"
            );
        }
    }

    /// RFC 5176 §3.2, §3.3.
    #[test]
    fn authorize_only_needs_a_state_and_nothing_else() {
        let key = session("s", None, None);
        let only = Attribute::integer(6, 17).unwrap();
        let state = Attribute::new(24, vec![1]).unwrap();
        let empty = Attribute::new(24, vec![]).unwrap();
        let port = Attribute::integer(5, 1).unwrap();
        let timeout = Attribute::integer(27, 60).unwrap();
        for (changes, ok) in [
            (vec![only.clone()], false),
            (vec![only.clone(), empty], false),
            (vec![only.clone(), state.clone()], true),
            (vec![state.clone(), only.clone(), port], true),
            (vec![only, state.clone(), timeout.clone()], false),
            // Framed, which is an ordinary change.
            (vec![Attribute::integer(6, 2).unwrap(), timeout], true),
        ] {
            let refused = matches!(
                coa_request(&key, changes.clone()),
                Err(CoaError::AuthorizeOnly)
            );
            assert_eq!(refused, !ok, "{changes:?}");
        }
    }

    #[tokio::test]
    async fn send_tells_not_sent_from_unknown_outcome() {
        const WAIT: Duration = Duration::from_millis(50);
        let registry = NasRegistry::new();
        let request = disconnect_request(&session("s", None, None)).unwrap();
        let send = || registry.send("nas", request.clone(), WAIT);

        // The connection task has ended, but is still registered.
        let (tx, rx) = mpsc::channel(1);
        let guard = registry.register("nas".to_string(), tx);
        drop(rx);
        assert!(matches!(send().await, Err(CoaError::NasNotConnected(_))));
        drop(guard);

        // The first request waits for an answer, the second for a place in the
        // channel. Both end in time.
        let (tx, mut jobs) = mpsc::channel(1);
        let _guard = registry.register("nas".to_string(), tx);
        let both = async { (send().await, send().await) };
        let (first, second) = tokio::time::timeout(Duration::from_secs(5), both)
            .await
            .unwrap();
        assert!(matches!(first, Err(CoaError::Timeout)));
        assert!(matches!(second, Err(CoaError::Timeout)));

        // Taken by the connection task, which ends without an answer.
        let _ = jobs.try_recv();
        let taken = async { drop(jobs.recv().await) };
        let (outcome, ()) = tokio::join!(send(), taken);
        assert!(matches!(outcome, Err(CoaError::ConnectionClosed)));
    }
}
