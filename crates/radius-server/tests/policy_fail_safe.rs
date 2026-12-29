//! The authorization policy over UDP: a request whose attributes are missing,
//! repeated or malformed, an empty `policy_sets`, and reply values that cannot
//! be encoded.

use radius_proto::auth::{encrypt_user_password, generate_request_authenticator};
use radius_proto::{Attribute, AttributeType, Code, Packet};
use radius_server::{
    AccountingPort, Config, PolicyConfig, RadiusServer, ServerConfig, SimpleAuthHandler,
};
use rand::RngExt;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::UdpSocket;

fn random_text() -> String {
    (0..16)
        .map(|_| char::from(rand::rng().random_range(b'a'..=b'z')))
        .collect()
}

/// The reply to a correct PAP login with `attributes`, under `policy`.
/// Deserialized without `validate`, so a policy that is refused at load can
/// still be tried.
async fn login(policy: &str, attributes: Vec<Attribute>) -> Packet {
    let (secret, password) = (random_text(), random_text());
    let config = Config {
        accounting_port: AccountingPort::Dedicated(0),
        listen_address: "127.0.0.1".into(),
        listen_port: 0,
        clients: vec![radius_server::config::Client {
            address: "127.0.0.1".into(),
            secret: secret.as_str().into(),
            name: None,
            enabled: true,
            nas_identifier: None,
            require_message_authenticator: None,
        }],
        ..Config::default()
    };
    let mut handler = SimpleAuthHandler::new();
    handler.add_user("user", &password);
    let policy: PolicyConfig = serde_json::from_str(policy).unwrap();
    let config = ServerConfig::from_config(config, Arc::new(handler))
        .unwrap()
        .with_policy(Arc::new(RwLock::new(policy)));
    let server = RadiusServer::new(config).await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move { server.run().await });

    let authenticator = generate_request_authenticator();
    let mut request = Packet::new(Code::AccessRequest, 1, authenticator);
    request.add_attribute(Attribute::string(AttributeType::UserName as u8, "user").unwrap());
    let hidden = encrypt_user_password(&password, secret.as_bytes(), &authenticator).unwrap();
    request.add_attribute(Attribute::new(AttributeType::UserPassword as u8, hidden).unwrap());
    // RFC 2865 §4.1: a request names its NAS.
    request.add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "nas").unwrap());
    for attribute in attributes {
        request.add_attribute(attribute);
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&request.encode().unwrap(), addr)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (length, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("a reply")
        .unwrap();
    Packet::decode(&buffer[..length]).unwrap()
}

/// One set for every request; its rules are `(condition, profile)`.
fn policy(rules: &[(&str, &str)]) -> String {
    let rules: Vec<String> = rules
        .iter()
        .enumerate()
        .map(|(i, (condition, profile))| {
            format!(
                r#"{{"id":"r{i}","name":"r{i}","condition":{condition},"profile":"{profile}"}}"#
            )
        })
        .collect();
    format!(
        r#"{{"authz_profiles":[{{"id":"deny","name":"deny","effect":"reject"}},{{"id":"permit","name":"permit","effect":"accept"}}],"policy_sets":[{{"id":"s","name":"s","rules":[{}]}}]}}"#,
        rules.join(",")
    )
}

const GUEST: &str =
    r#"{"type":"attr","attribute":"Called-Station-Id","operator":"equals","value":"guest"}"#;
const ALWAYS: &str = r#"{"type":"always"}"#;

fn station(value: &str) -> Attribute {
    Attribute::string(AttributeType::CalledStationId as u8, value).unwrap()
}

#[tokio::test]
async fn reject_rule_on_a_missing_attribute_rejects() {
    let p = policy(&[(GUEST, "deny"), (ALWAYS, "permit")]);
    assert_eq!(
        login(&p, vec![station("guest")]).await.code,
        Code::AccessReject
    );
    assert_eq!(
        login(&p, vec![station("staff")]).await.code,
        Code::AccessAccept
    );
    assert_eq!(login(&p, vec![]).await.code, Code::AccessReject);
}

#[tokio::test]
async fn accept_rule_with_not_needs_the_attribute() {
    let not_guest = format!(r#"{{"type":"not","condition":{GUEST}}}"#);
    let p = policy(&[(&not_guest, "permit")]);
    assert_eq!(
        login(&p, vec![station("staff")]).await.code,
        Code::AccessAccept
    );
    assert_eq!(login(&p, vec![]).await.code, Code::AccessReject);
}

/// "Accept unless it is this device" needs to know the device. A PAP login has
/// no EAP type, which the server does know, so the same rule on EAP-Type holds.
#[tokio::test]
async fn not_equals_on_a_missing_attribute_does_not_accept() {
    let other_than = |attribute: &str, value: &str| {
        format!(
            r#"{{"type":"attr","attribute":"{attribute}","operator":"not_equals","value":"{value}"}}"#
        )
    };
    let p = policy(&[(&other_than("Called-Station-Id", "guest"), "permit")]);
    assert_eq!(
        login(&p, vec![station("staff")]).await.code,
        Code::AccessAccept
    );
    assert_eq!(login(&p, vec![]).await.code, Code::AccessReject);

    let p = policy(&[(&other_than("EAP-Type", "EAP-TLS"), "permit")]);
    assert_eq!(login(&p, vec![]).await.code, Code::AccessAccept);
}

/// A reject rule that counts as met sends its own Reply-Message.
#[tokio::test]
async fn undecided_reject_rule_sends_its_reply_message() {
    let p = policy(&[(GUEST, "deny"), (ALWAYS, "permit")]).replace(
        r#""effect":"reject""#,
        r#""effect":"reject","reply_message":"no guests""#,
    );
    let reply = login(&p, vec![]).await;
    assert_eq!(reply.code, Code::AccessReject);
    let messages: Vec<_> = reply
        .find_all_attributes(AttributeType::ReplyMessage as u8)
        .iter()
        .map(|a| a.value.clone())
        .collect();
    assert_eq!(messages, [b"no guests"]);
}

#[tokio::test]
async fn reject_rule_sees_every_instance_of_an_attribute() {
    let p = policy(&[(GUEST, "deny"), (ALWAYS, "permit")]);
    let reply = login(&p, vec![station("staff"), station("guest")]).await;
    assert_eq!(reply.code, Code::AccessReject);
}

#[tokio::test]
async fn repeated_attribute_with_equal_results_is_accepted() {
    let p = policy(&[(GUEST, "deny"), (ALWAYS, "permit")]);
    let reply = login(&p, vec![station("staff"), station("lab")]).await;
    assert_eq!(reply.code, Code::AccessAccept);
}

/// Wireless users get VLAN 20, all others VLAN 10.
#[tokio::test]
async fn profile_that_depends_on_a_missing_attribute_rejects() {
    let wireless =
        r#"{"type":"attr","attribute":"NAS-Port-Type","operator":"contains","value":"wireless"}"#;
    let guarded = format!(
        r#"{{"type":"all","conditions":[{{"type":"present","attribute":"NAS-Port-Type"}},{wireless}]}}"#
    );
    let vlans = |condition: &str| {
        let vlan = |id: &str| {
            format!(
                r#"{{"id":"{id}","name":"{id}","effect":"accept","attributes":[{{"name":"Tunnel-Private-Group-ID","value":"{id}"}}]}}"#
            )
        };
        let set = |id: &str, condition: &str| {
            format!(
                r#"{{"id":"{id}","name":"{id}","condition":{condition},"rules":[{{"id":"r","name":"r","condition":{ALWAYS},"profile":"{id}"}}]}}"#
            )
        };
        format!(
            r#"{{"authz_profiles":[{},{}],"policy_sets":[{},{}]}}"#,
            vlan("20"),
            vlan("10"),
            set("20", condition),
            set("10", ALWAYS)
        )
    };
    let port = |n| vec![Attribute::integer(AttributeType::NasPortType as u8, n).unwrap()];
    // RFC 2868 §3.6: a tag octet, then the string.
    let group = |reply: &Packet| reply.find_attribute(81).map(|a| a.value.clone());

    for condition in [wireless, &guarded] {
        let p = vlans(condition);
        PolicyConfig::from_json(&p).unwrap();
        for (kind, vlan) in [(19, b"\x0120"), (15, b"\x0110")] {
            let reply = login(&p, port(kind)).await;
            assert_eq!(reply.code, Code::AccessAccept);
            assert_eq!(group(&reply), Some(vlan.to_vec()));
        }
    }
    let reply = login(&vlans(wireless), vec![]).await;
    assert_eq!(reply.code, Code::AccessReject);
    assert_eq!(group(&reply), None);
    let reply = login(&vlans(&guarded), vec![]).await;
    assert_eq!(reply.code, Code::AccessAccept);
    assert_eq!(group(&reply), Some(b"\x0110".to_vec()));
}

#[tokio::test]
async fn attribute_of_the_wrong_length_counts_against_the_user() {
    // Of the integer and address attributes a condition may use, packet
    // validation checks the length of all but these two.
    let wireless = r#"{"type":"attr","attribute":"NAS-Port-Type","operator":"equals","value":"Wireless-802.11"}"#;
    let range = r#"{"type":"attr","attribute":"NAS-IPv6-Address","operator":"in_cidr","value":"2001:db8::/32"}"#;
    for (condition, attribute, value) in [
        (wireless, AttributeType::NasPortType, vec![0, 19]),
        (
            range,
            AttributeType::NasIpv6Address,
            vec![0x20, 0x01, 0x0d, 0xb8],
        ),
    ] {
        let p = policy(&[(condition, "deny"), (ALWAYS, "permit")]);
        let malformed = Attribute::new(attribute as u8, value).unwrap();
        assert_eq!(login(&p, vec![malformed]).await.code, Code::AccessReject);
    }
}

#[tokio::test]
async fn default_profile_applies_without_policy_sets() {
    let p = r#"{"authz_profiles":[{"id":"deny","name":"deny","effect":"reject"}],"default_profile":"deny"}"#;
    assert_eq!(login(p, vec![]).await.code, Code::AccessReject);
}

const BAD_TIMEOUT: &str = r#"{"authz_profiles":[{"id":"p","name":"p","effect":"accept","attributes":[{"name":"Session-Timeout","value":"1h"}]}],"policy_sets":[{"id":"s","name":"s","rules":[{"id":"r","name":"r","condition":{"type":"always"},"profile":"p"}]}]}"#;

#[test]
fn reply_value_that_cannot_be_encoded_is_refused_at_load() {
    assert!(PolicyConfig::from_json(BAD_TIMEOUT).is_err());
}

#[tokio::test]
async fn accept_is_not_sent_without_a_reply_attribute() {
    assert_eq!(login(BAD_TIMEOUT, vec![]).await.code, Code::AccessReject);
}
