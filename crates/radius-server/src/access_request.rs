//! Access-Requests that are authentic but cannot be accepted, whatever the
//! credentials are.
//!
//! RFC 2865 §4.1, §4.3: a request from a valid client gets a reply, and one
//! with an unacceptable attribute value gets an Access-Reject. Only a request
//! that is not authentic, not for this listener or not readable is silently
//! discarded, and [`RadiusServer::process_request`] does that before anything
//! here runs: [`refuse`] signs its reply, so it must never see a request that
//! failed the Message-Authenticator rules.
//!
//! [`RadiusServer::process_request`]: crate::server::RadiusServer

use crate::audit::{AuditEntry, AuditEventType};
use crate::config::Client;
use crate::eap_reply::reject_eap_message;
use crate::log_escape::LogEscaped;
use crate::server::{ServerConfig, ServerError, sign_access_reply};
use radius_proto::attributes::AttributeType;
use radius_proto::{Code, Packet, ValidationError, validate_packet};
use std::net::IpAddr;
use tracing::warn;

/// ARAP-Password (RFC 2869 §5.4). This server has no ARAP login.
const ARAP_PASSWORD: u8 = 70;

/// Why an authentic Access-Request is refused. For the log and the audit
/// record only: the peer is not told.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// An attribute is malformed, missing, repeated or not allowed here.
    Validation(ValidationError),
    /// The client's configured `nas_identifier` is not what the request has.
    NasIdentifier,
    /// The proxy cannot re-encrypt User-Password for the home server.
    UserPassword,
    /// CHAP-Password is not 17 octets (RFC 2865 §5.3).
    ChapPassword,
    /// No User-Name to route or authenticate by.
    Unroutable,
}

impl Refusal {
    /// The `details` of the audit record. Static, so it has no peer data.
    fn audit_detail(&self) -> &'static str {
        match self {
            Refusal::Validation(_) => "access-request refused: malformed or incomplete",
            Refusal::NasIdentifier => "access-request refused: NAS-Identifier missing or different",
            Refusal::UserPassword => "access-request refused: User-Password cannot be decrypted",
            Refusal::ChapPassword => "access-request refused: CHAP-Password is not 17 octets",
            Refusal::Unroutable => "access-request refused: no usable User-Name",
        }
    }

    fn log(&self, request: &Packet, client: Option<&Client>, source_ip: IpAddr) {
        let request_id = request.identifier;
        let username = user_name(request).unwrap_or_default();
        match self {
            Refusal::Validation(e) => warn!(
                client_ip = %source_ip,
                request_id,
                error = %e,
                "Rejected malformed packet"
            ),
            Refusal::NasIdentifier => warn!(
                client_ip = %source_ip,
                request_id,
                expected = client.and_then(|c| c.nas_identifier.as_deref()).unwrap_or_default(),
                // Empty if the request has none.
                actual = ?LogEscaped(&nas_identifiers(request)),
                "NAS-Identifier mismatch"
            ),
            Refusal::UserPassword => warn!(
                client_ip = %source_ip,
                request_id,
                username = ?LogEscaped(&username),
                "User-Password cannot be decrypted; request not forwarded"
            ),
            Refusal::ChapPassword => warn!(
                client_ip = %source_ip,
                request_id,
                username = ?LogEscaped(&username),
                "Invalid CHAP-Password attribute"
            ),
            Refusal::Unroutable => warn!(
                client_ip = %source_ip,
                request_id,
                "Access-Request without a usable User-Name"
            ),
        }
    }
}

/// The first User-Name, if it is UTF-8.
fn user_name(request: &Packet) -> Option<String> {
    request
        .find_attribute(AttributeType::UserName as u8)
        .and_then(|a| a.as_string().ok())
}

/// Every NAS-Identifier of the request, for the log.
fn nas_identifiers(request: &Packet) -> String {
    request
        .find_all_attributes(AttributeType::NasIdentifier as u8)
        .iter()
        .map(|a| String::from_utf8_lossy(&a.value))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether the request has an attribute that authenticates a user. RFC 3579
/// §3.3 Note 1: one that has none of them and no Message-Authenticator either
/// SHOULD be silently discarded.
pub(crate) fn has_credentials(request: &Packet) -> bool {
    request.attributes.iter().any(|a| {
        a.attr_type == AttributeType::UserPassword as u8
            || a.attr_type == AttributeType::ChapPassword as u8
            || a.attr_type == AttributeType::EapMessage as u8
            || a.attr_type == ARAP_PASSWORD
    })
}

/// The checks that need no user data. They run before proxy routing, so that a
/// request the server would refuse is not forwarded under its signature.
pub(crate) fn check(
    request: &Packet,
    config: &ServerConfig,
    source_ip: IpAddr,
) -> Result<(), Refusal> {
    validate_packet(request, config.validation_mode()).map_err(Refusal::Validation)?;
    check_nas_identifier(request, find_client(config, source_ip))
}

/// The client's `nas_identifier`, if it has one, is the request's.
///
/// RFC 3579 §4.3.7: a proxy SHOULD check that the NAS identification attributes
/// match the source of the packet. Every NAS-Identifier is compared: RFC 2865
/// §5.44 allows one, and a home server might read another than the first.
fn check_nas_identifier(request: &Packet, client: Option<&Client>) -> Result<(), Refusal> {
    let Some(expected) = client.and_then(|c| c.nas_identifier.as_deref()) else {
        return Ok(());
    };
    let sent = request.find_all_attributes(AttributeType::NasIdentifier as u8);
    if !sent.is_empty() && sent.iter().all(|a| a.value == expected.as_bytes()) {
        Ok(())
    } else {
        Err(Refusal::NasIdentifier)
    }
}

fn find_client(config: &ServerConfig, source_ip: IpAddr) -> Option<&Client> {
    config
        .config
        .as_ref()
        .and_then(|c| c.find_client(source_ip))
}

/// Log and audit `refusal`, and build the Access-Reject for it.
///
/// `request` must have passed the Message-Authenticator rules: this signs a
/// reply to it with `secret`.
pub(crate) async fn refuse(
    request: &Packet,
    config: &ServerConfig,
    source_ip: IpAddr,
    secret: &[u8],
    refusal: Refusal,
) -> Result<Packet, ServerError> {
    let client = find_client(config, source_ip);
    refusal.log(request, client, source_ip);

    let client_name = client.and_then(|c| c.name.as_deref()).unwrap_or("unknown");
    let mut entry = AuditEntry::new(AuditEventType::AuthFailure)
        .with_client_ip(source_ip)
        .with_request_id(request.identifier)
        .with_client_name(client_name)
        .with_details(refusal.audit_detail());
    if let Some(username) = user_name(request) {
        entry = entry.with_username(username);
    }
    config.audit_logger.log(entry).await;

    bare_access_reject(request, secret)
}

/// An Access-Reject that says nothing about the reason. It has no attributes
/// of the authentication handler, so it is little larger than the smallest
/// request that gets one. EAP-Failure ends the supplicant's method (RFC 3579
/// §2.6.3).
pub(crate) fn bare_access_reject(request: &Packet, secret: &[u8]) -> Result<Packet, ServerError> {
    let mut response = Packet::new(Code::AccessReject, request.identifier, [0u8; 16]);
    if let Some(eap) = reject_eap_message(request)? {
        response.add_attribute(eap);
    }
    sign_access_reply(request, &mut response, secret)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLogger;
    use crate::cache::MAX_REPLAYS_PER_REQUEST;
    use crate::config::Config;
    use crate::server::{
        AuthHandler, MessageAuthenticatorCheck, PortRole, RadiusServer, SimpleAuthHandler,
        check_message_authenticator,
    };
    use radius_proto::attributes::Attribute;
    use radius_proto::auth::{
        calculate_accounting_request_authenticator, encrypt_user_password,
        generate_request_authenticator, verify_response_authenticator,
    };
    use radius_proto::calculate_message_authenticator;
    use radius_proto::chap::compute_chap_response;
    use std::net::SocketAddr;
    use std::sync::Arc;

    const SOURCE: &str = "10.0.0.1:1812";
    const NAS_ID: &str = "branch-ap";

    fn random_hex() -> String {
        hex::encode(rand::RngExt::random::<[u8; 16]>(&mut rand::rng()))
    }

    fn attr(kind: AttributeType, value: impl AsRef<[u8]>) -> Attribute {
        Attribute::new(kind as u8, value.as_ref().to_vec()).unwrap()
    }

    /// Adds a text to the reject of a login that failed.
    struct Handler(SimpleAuthHandler);

    impl AuthHandler for Handler {
        fn authenticate(&self, username: &str, password: &str) -> bool {
            self.0.authenticate(username, password)
        }
        fn get_user_password(&self, username: &str) -> Option<String> {
            self.0.get_user_password(username)
        }
        fn get_reject_attributes(&self, _username: &str) -> Vec<Attribute> {
            vec![attr(AttributeType::ReplyMessage, "wrong password")]
        }
    }

    /// A strict server with one client, whose `nas_identifier` is [`NAS_ID`],
    /// and one user, `alice`.
    struct Nas {
        secret: String,
        password: String,
        config: Arc<ServerConfig>,
        audit: tempfile::NamedTempFile,
    }

    impl Nas {
        fn new() -> Self {
            Self::requiring_message_authenticator(None)
        }

        fn requiring_message_authenticator(required: Option<bool>) -> Self {
            let (secret, password) = (random_hex(), random_hex());
            let mut handler = SimpleAuthHandler::new();
            handler.add_user("alice", &password);
            let config = Config {
                strict_rfc_compliance: true,
                clients: vec![Client {
                    address: "10.0.0.1".to_string(),
                    secret: secret.as_str().into(),
                    name: Some("nas".to_string()),
                    enabled: true,
                    nas_identifier: Some(NAS_ID.to_string()),
                    require_message_authenticator: required,
                }],
                ..Config::default()
            };
            let audit = tempfile::NamedTempFile::new().unwrap();
            let mut config = ServerConfig::from_config(config, Arc::new(Handler(handler)))
                .unwrap()
                .with_accounting_handler(Arc::new(
                    crate::accounting::SimpleAccountingHandler::new(),
                ));
            config.audit_logger = Arc::new(
                AuditLogger::new(Some(audit.path().to_str().unwrap().to_string())).unwrap(),
            );
            Nas {
                secret,
                password,
                config: Arc::new(config),
                audit,
            }
        }

        fn request(id: u8, attributes: Vec<Attribute>) -> Packet {
            let mut p = Packet::new(Code::AccessRequest, id, generate_request_authenticator());
            p.attributes = attributes;
            p
        }

        /// A login of `alice` that is accepted, with `extra` attributes.
        fn login(&self, id: u8, extra: Vec<Attribute>) -> Packet {
            let mut p = Self::request(
                id,
                vec![
                    attr(AttributeType::UserName, "alice"),
                    attr(AttributeType::NasIdentifier, NAS_ID),
                ],
            );
            let hidden =
                encrypt_user_password(&self.password, self.secret.as_bytes(), &p.authenticator)
                    .unwrap();
            p.add_attribute(attr(AttributeType::UserPassword, hidden));
            p.attributes.extend(extra);
            p
        }

        async fn send_as(
            &self,
            role: PortRole,
            data: &[u8],
        ) -> Result<Option<Vec<u8>>, ServerError> {
            let source: SocketAddr = SOURCE.parse().unwrap();
            RadiusServer::process_request(data, source, self.secret.as_bytes(), role, &self.config)
                .await
        }

        async fn send(&self, data: &[u8]) -> Result<Option<Vec<u8>>, ServerError> {
            self.send_as(PortRole::Auth, data).await
        }

        /// The `details` of the `auth_failure` records.
        fn failures(&self) -> Vec<String> {
            std::fs::read_to_string(self.audit.path())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|record| record["event_type"] == "auth_failure")
                .map(|record| record["details"].as_str().unwrap().to_string())
                .collect()
        }

        /// Nothing on the wire, in the cache or in the failed logins.
        async fn assert_silent(&self, role: PortRole, data: &[u8], case: &str) {
            let out = self.send_as(role, data).await;
            assert!(!matches!(out, Ok(Some(_))), "{case}: answered");
            assert!(self.config.request_cache.is_empty(), "{case}: cached");
            assert!(self.failures().is_empty(), "{case}: audited as a login");
        }
    }

    /// `request` with a Message-Authenticator under `secret`.
    fn sign(request: &Packet, secret: &str) -> Vec<u8> {
        let mut p = request.clone();
        p.add_attribute(attr(AttributeType::MessageAuthenticator, [0u8; 16]));
        let mac = calculate_message_authenticator(&p.encode().unwrap(), secret.as_bytes());
        p.attributes.last_mut().unwrap().value = mac.to_vec();
        p.encode().unwrap()
    }

    fn eap_identity() -> Attribute {
        attr(AttributeType::EapMessage, [2, 7, 0, 6, 1, b'a'])
    }

    const MALFORMED: &str = "access-request refused: malformed or incomplete";
    const WRONG_NAS: &str = "access-request refused: NAS-Identifier missing or different";
    const BAD_CHAP: &str = "access-request refused: CHAP-Password is not 17 octets";

    /// Every kind of refusal, with its audit detail: rows 7 to 11 of the
    /// request pipeline (those that need a proxy are tested in server.rs).
    fn refused(nas: &Nas) -> Vec<(&'static str, Packet, &'static str)> {
        let without = |id: u8, kind: AttributeType, extra: Vec<Attribute>| {
            let mut p = nas.login(id, extra);
            p.attributes.retain(|a| a.attr_type != kind as u8);
            p
        };
        let state = || attr(AttributeType::State, [1, 2]);
        let password = AttributeType::UserPassword;
        let chap = |len: usize| attr(AttributeType::ChapPassword, vec![7; len]);
        let nas_ip = || attr(AttributeType::NasIpAddress, [10, 0, 0, 1]);
        vec![
            (
                "Service-Type 17",
                nas.login(1, vec![attr(AttributeType::ServiceType, [0, 0, 0, 17])]),
                MALFORMED,
            ),
            (
                "NAS-Port of 2 octets",
                nas.login(2, vec![attr(AttributeType::NasPort, [0, 1])]),
                MALFORMED,
            ),
            (
                "Filter-Id not UTF-8",
                nas.login(3, vec![attr(AttributeType::FilterId, [0xff])]),
                MALFORMED,
            ),
            (
                "no User-Name",
                without(4, AttributeType::UserName, vec![]),
                MALFORMED,
            ),
            ("State only", without(5, password, vec![state()]), MALFORMED),
            (
                "Call Check without a password",
                without(
                    6,
                    password,
                    vec![attr(AttributeType::ServiceType, [0, 0, 0, 10])],
                ),
                MALFORMED,
            ),
            ("two passwords", nas.login(7, vec![chap(17)]), MALFORMED),
            (
                "EAP and a password",
                nas.login(8, vec![eap_identity()]),
                MALFORMED,
            ),
            (
                "two User-Names",
                nas.login(9, vec![attr(AttributeType::UserName, "bob")]),
                MALFORMED,
            ),
            (
                "two States",
                nas.login(10, vec![state(), state()]),
                MALFORMED,
            ),
            (
                "no NAS identification",
                without(11, AttributeType::NasIdentifier, vec![]),
                MALFORMED,
            ),
            (
                "no NAS-Identifier",
                without(12, AttributeType::NasIdentifier, vec![nas_ip()]),
                WRONG_NAS,
            ),
            (
                "another NAS-Identifier",
                without(13, AttributeType::NasIdentifier, vec![]).with_nas_identifier("core-vpn"),
                WRONG_NAS,
            ),
            (
                "a second NAS-Identifier",
                nas.login(14, vec![attr(AttributeType::NasIdentifier, "core-vpn")]),
                WRONG_NAS,
            ),
            (
                "CHAP-Password of 16 octets",
                without(15, password, vec![chap(16)]),
                BAD_CHAP,
            ),
            (
                "EAP with another NAS-Identifier",
                without(16, password, vec![eap_identity()]).with_nas_identifier("core-vpn"),
                WRONG_NAS,
            ),
        ]
    }

    trait WithNasIdentifier {
        fn with_nas_identifier(self, value: &str) -> Self;
    }

    impl WithNasIdentifier for Packet {
        /// The request with `value` as its only NAS-Identifier.
        fn with_nas_identifier(mut self, value: &str) -> Self {
            let nas_id = AttributeType::NasIdentifier;
            self.attributes.retain(|a| a.attr_type != nas_id as u8);
            self.add_attribute(attr(nas_id, value));
            self
        }
    }

    /// RFC 2865 §4.1, §4.3: each is answered, with a signed Access-Reject that
    /// has nothing but EAP-Failure and Proxy-State in it, once in the audit log
    /// and with the same octets for a retransmission.
    #[tokio::test]
    async fn a_refused_request_gets_a_signed_reject_without_a_reason() {
        let nas = Nas::new();
        for (n, (case, mut request, detail)) in refused(&nas).into_iter().enumerate() {
            request.add_attribute(attr(AttributeType::ProxyState, "hop"));
            let eap = request
                .find_attribute(AttributeType::EapMessage as u8)
                .is_some();
            let data = sign(&request, &nas.secret);
            let first = nas.send(&data).await.unwrap().expect(case);
            let reply = Packet::decode(&first).unwrap();
            assert_eq!(reply.code, Code::AccessReject, "{case}");
            assert_eq!(reply.identifier, request.identifier, "{case}");
            let secret = nas.secret.as_bytes();
            assert!(
                verify_response_authenticator(&reply, &request.authenticator, secret),
                "{case}"
            );
            assert!(
                matches!(
                    check_message_authenticator(&reply, &request.authenticator, secret),
                    Ok(MessageAuthenticatorCheck::Valid)
                ),
                "{case}"
            );
            let kinds: Vec<u8> = reply.attributes.iter().map(|a| a.attr_type).collect();
            let expected: &[u8] = if eap { &[80, 79, 33] } else { &[80, 33] };
            assert_eq!(kinds, expected, "{case}");
            if eap {
                assert_eq!(reply.attributes[1].value, [4, 7, 0, 4], "{case}");
            }

            assert_eq!(nas.send(&data).await.unwrap().unwrap(), first, "{case}");
            assert_eq!(nas.config.request_cache.len(), n + 1, "{case}");
            let failures = nas.failures();
            assert_eq!(failures.len(), n + 1, "{case}: one record");
            assert_eq!(failures[n], detail, "{case}");
        }
    }

    /// No reply before the Message-Authenticator rules pass: with a wrong one
    /// the same requests get nothing and are not remembered.
    #[tokio::test]
    async fn a_refusal_needs_a_valid_message_authenticator() {
        let nas = Nas::new();
        for (case, request, _) in refused(&nas) {
            let forged = sign(&request, &random_hex());
            for role in [PortRole::Auth, PortRole::Any] {
                nas.assert_silent(role, &forged, case).await;
            }
            let out = nas.send(&forged).await;
            assert!(out.unwrap_err().is_protocol_fault(), "{case}");
        }
    }

    /// The same without one, where the client requires it.
    #[tokio::test]
    async fn a_refusal_needs_a_required_message_authenticator() {
        let nas = Nas::requiring_message_authenticator(Some(true));
        for (case, request, _) in refused(&nas) {
            let unsigned = request.encode().unwrap();
            nas.assert_silent(PortRole::Auth, &unsigned, case).await;
            let out = nas.send(&unsigned).await;
            assert!(!out.unwrap_err().is_protocol_fault(), "{case}");
        }
    }

    /// Rows 1 to 5: not readable, not served here, or not authentic.
    #[tokio::test]
    async fn an_unauthentic_request_is_discarded_silently() {
        let nas = Nas::new();
        let good = nas.login(1, vec![]);
        let signed = sign(&good, &nas.secret);

        // 1: attribute Length 1, attribute past the end, short packet.
        let mut length_one = signed.clone();
        length_one[21] = 1;
        let mut past_the_end = signed.clone();
        let mac_length = signed.len() - 17;
        past_the_end[mac_length] = 19;
        for data in [&length_one[..], &past_the_end[..], &signed[..19]] {
            nas.assert_silent(PortRole::Auth, data, "undecodable").await;
            assert!(nas.send(data).await.unwrap_err().is_protocol_fault());
        }

        // 2: the wrong port, and a code nobody serves, which RadSec admits.
        nas.assert_silent(PortRole::Accounting, &signed, "accounting port")
            .await;
        for code in [Code::AccessAccept, Code::CoaRequest, Code::StatusClient] {
            let mut other = good.clone();
            other.code = code;
            let data = sign(&other, &nas.secret);
            for role in [PortRole::Auth, PortRole::Accounting, PortRole::Any] {
                nas.assert_silent(role, &data, "unserved code").await;
                assert!(matches!(nas.send_as(role, &data).await, Ok(None)));
            }
        }

        // 3: two Message-Authenticators, one of 15 octets. (A wrong value is
        // in the test above.)
        let mut two = Packet::decode(&signed).unwrap();
        two.add_attribute(attr(AttributeType::MessageAuthenticator, [0u8; 16]));
        let mut short = good.clone();
        short.add_attribute(attr(AttributeType::MessageAuthenticator, [0u8; 15]));
        for p in [two, short] {
            let data = p.encode().unwrap();
            nas.assert_silent(PortRole::Auth, &data, "bad attribute")
                .await;
        }

        // 4: EAP without the attribute.
        let mut eap = good.clone();
        eap.attributes
            .retain(|a| a.attr_type != AttributeType::UserPassword as u8);
        eap.add_attribute(eap_identity());
        nas.assert_silent(PortRole::Any, &eap.encode().unwrap(), "EAP")
            .await;

        // Control: the request they were made from is accepted.
        let reply = nas.send(&signed).await.unwrap().unwrap();
        assert_eq!(reply[0], Code::AccessAccept as u8);
    }

    /// Row 5, RFC 3579 §3.3 Note 1. ARAP-Password counts as a credential, so
    /// that request is answered, with a reject.
    #[tokio::test]
    async fn no_credentials_and_no_message_authenticator_is_silent() {
        let nas = Nas::new();
        let base = vec![
            attr(AttributeType::UserName, "alice"),
            attr(AttributeType::NasIdentifier, NAS_ID),
            attr(AttributeType::State, [1, 2]),
        ];
        let request = Nas::request(1, base.clone());
        for role in [PortRole::Auth, PortRole::Any] {
            nas.assert_silent(role, &request.encode().unwrap(), "State only")
                .await;
        }
        let reply = nas.send(&sign(&request, &nas.secret)).await.unwrap();
        assert_eq!(reply.unwrap()[0], Code::AccessReject as u8);

        let mut arap = Nas::request(2, base);
        arap.add_attribute(Attribute::new(ARAP_PASSWORD, vec![0; 16]).unwrap());
        let reply = nas.send(&arap.encode().unwrap()).await.unwrap();
        assert_eq!(reply.unwrap()[0], Code::AccessReject as u8);
    }

    /// Row 6: a refusal is replayed as often as any other reply, then silence.
    #[tokio::test]
    async fn a_refusal_is_replayed_a_bounded_number_of_times() {
        let nas = Nas::new();
        let bad = nas.login(1, vec![attr(AttributeType::NasPort, [1])]);
        let data = sign(&bad, &nas.secret);
        let first = nas.send(&data).await.unwrap().unwrap();
        for _ in 0..MAX_REPLAYS_PER_REQUEST {
            assert_eq!(nas.send(&data).await.unwrap().unwrap(), first);
        }
        assert!(matches!(
            nas.send(&data).await,
            Err(ServerError::DuplicateRequest)
        ));
        assert_eq!(nas.failures().len(), 1);
    }

    /// Row 12, and lenient mode: a login that is acceptable reaches the
    /// handler, whose attributes are in its reject.
    #[tokio::test]
    async fn an_acceptable_request_reaches_authentication() {
        let nas = Nas::new();
        let accepted = nas.login(1, vec![attr(AttributeType::ServiceType, [0, 0, 0, 2])]);
        let reply = nas.send(&accepted.encode().unwrap()).await.unwrap();
        assert_eq!(reply.unwrap()[0], Code::AccessAccept as u8);

        let mut chap = nas.login(2, vec![]);
        chap.attributes
            .retain(|a| a.attr_type != AttributeType::UserPassword as u8);
        let response = compute_chap_response(9, &nas.password, &chap.authenticator);
        let value = [&[9u8][..], &response].concat();
        chap.add_attribute(attr(AttributeType::ChapPassword, value));
        let reply = nas.send(&chap.encode().unwrap()).await.unwrap();
        assert_eq!(reply.unwrap()[0], Code::AccessAccept as u8);

        let mut wrong = nas.login(3, vec![]);
        wrong.attributes[2].value = vec![0; 16];
        let reply = nas.send(&wrong.encode().unwrap()).await.unwrap();
        let reply = Packet::decode(&reply.unwrap()).unwrap();
        assert_eq!(reply.code, Code::AccessReject);
        let text = reply.find_attribute(AttributeType::ReplyMessage as u8);
        assert!(text.is_some());
        assert_eq!(
            nas.failures(),
            ["access-reject sent: authentication failed or was not completed"]
        );
    }

    /// RFC 5997 §3: attributes without a meaning in a Status-Server are
    /// ignored. The Message-Authenticator is not.
    #[tokio::test]
    async fn status_server_is_answered_whatever_else_it_carries() {
        let nas = Nas::new();
        for (id, extra) in [
            (1, attr(AttributeType::ServiceType, [0, 0, 0, 17])),
            (2, attr(AttributeType::NasPort, [1])),
            (3, attr(AttributeType::UserName, [0xff])),
        ] {
            let mut probe = Packet::new(Code::StatusServer, id, generate_request_authenticator());
            probe.add_attribute(extra);
            let forged = sign(&probe, &random_hex());
            assert!(nas.send(&forged).await.unwrap_err().is_protocol_fault());
            assert!(matches!(nas.send(&probe.encode().unwrap()).await, Ok(None)));
            for (role, code) in [
                (PortRole::Auth, Code::AccessAccept),
                (PortRole::Accounting, Code::AccountingResponse),
            ] {
                probe.authenticator = generate_request_authenticator();
                let data = sign(&probe, &nas.secret);
                let reply = nas.send_as(role, &data).await.unwrap();
                assert_eq!(reply.expect("answered")[0], code as u8);
            }
        }
    }

    /// RFC 2866 §5: accounting has no reject. The entry is released, so the
    /// record is processed again if the NAS sends it again.
    #[tokio::test]
    async fn an_invalid_accounting_request_stays_silent() {
        let nas = Nas::new();
        let start = |extra: Vec<Attribute>| {
            let mut p = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
            p.attributes = vec![
                attr(AttributeType::AcctStatusType, [0, 0, 0, 1]),
                attr(AttributeType::AcctSessionId, "s1"),
                attr(AttributeType::UserName, "alice"),
                attr(AttributeType::NasIdentifier, NAS_ID),
            ];
            p.attributes.extend(extra);
            p.authenticator = calculate_accounting_request_authenticator(&p, nas.secret.as_bytes());
            p.encode().unwrap()
        };
        for bad in [
            attr(AttributeType::NasPort, [1]),
            attr(AttributeType::ServiceType, [0, 0, 0, 17]),
        ] {
            let data = start(vec![bad]);
            for role in [PortRole::Accounting, PortRole::Any] {
                nas.assert_silent(role, &data, "accounting").await;
                let out = nas.send_as(role, &data).await;
                assert!(matches!(out, Err(ServerError::Validation(_))));
            }
        }
        // Control: without the bad attribute it is recorded and answered.
        let out = nas.send_as(PortRole::Accounting, &start(vec![])).await;
        assert!(matches!(out, Ok(Some(_))));
    }

    // Generated by tests/vectors/access_reject_vector.py, an independent
    // implementation: (request, Access-Reject).
    #[cfg(feature = "tls")]
    const KAT_STATE_ONLY: (&str, &str) = (
        "0121003da0a1a2a3a4a5a6a7a8a9aaabacadaeaf20056e6173180401022107686f702d312107686f702d32501223180de869274c320a3426579a93518c",
        "03210034ffbb6d26254e5d62aec132382183e3e7501224c8b325ab86d9184e43d706a29827242107686f702d312107686f702d32",
    );
    #[cfg(feature = "tls")]
    const KAT_EAP: (&str, &str) = (
        "01220033b0b1b2b3b4b5b6b7b8b9babbbcbdbebf20056e61734f0802090006016150128df18313bd70fb204283aeca7311225b",
        "0322002c93e9e730fa82b0a1e1ff27327fef20f45012155bf56b8d05d1eb611a7be18a312e3e4f0604090004",
    );

    /// Octet for octet against packets computed outside this codebase.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn refusals_match_the_known_answer_vectors() {
        use crate::radsec::RADSEC_SECRET;
        let handler = Arc::new(SimpleAuthHandler::new());
        let config = Arc::new(ServerConfig::from_config(Config::default(), handler).unwrap());
        for (request, reply) in [KAT_STATE_ONLY, KAT_EAP] {
            let request = hex::decode(request).unwrap();
            let source: SocketAddr = SOURCE.parse().unwrap();
            let out = RadiusServer::process_request(
                &request,
                source,
                RADSEC_SECRET,
                PortRole::Any,
                &config,
            )
            .await
            .unwrap()
            .expect("a reply is sent");
            assert_eq!(hex::encode(out), reply);
        }
    }
}
