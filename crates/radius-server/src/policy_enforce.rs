//! Applies the authorization policy to live RADIUS packets: builds a
//! [`RequestContext`] from an Access-Request, evaluates the policy, and encodes
//! the reply attributes of the decision.

use crate::policy::{Decision, Effect, PolicyConfig, ReplyAttribute, RequestContext};
use radius_proto::{Attribute, AttributeType, Packet};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Map common NAS-Port-Type integer codes (RFC 2865) to the names operators
/// author against; falls back to the numeric value.
fn nas_port_type_name(n: u32) -> String {
    match n {
        0 => "Async".into(),
        1 => "Sync".into(),
        2 => "ISDN-Sync".into(),
        5 => "Virtual".into(),
        15 => "Ethernet".into(),
        17 => "Cable".into(),
        18 => "Wireless-Other".into(),
        19 => "Wireless-802.11".into(),
        other => other.to_string(),
    }
}

/// Map Service-Type integer codes (RFC 2865) to names so conditions can be
/// authored against the names the dictionary advertises.
fn service_type_name(n: u32) -> String {
    match n {
        1 => "Login".into(),
        2 => "Framed".into(),
        3 => "Callback-Login".into(),
        4 => "Callback-Framed".into(),
        5 => "Outbound".into(),
        6 => "Administrative".into(),
        7 => "NAS-Prompt".into(),
        8 => "Authenticate-Only".into(),
        9 => "Callback-NAS-Prompt".into(),
        10 => "Call-Check".into(),
        11 => "Callback-Administrative".into(),
        other => other.to_string(),
    }
}

/// Map Framed-Protocol integer codes (RFC 2865) to names.
fn framed_protocol_name(n: u32) -> String {
    match n {
        1 => "PPP".into(),
        2 => "SLIP".into(),
        3 => "ARAP".into(),
        4 => "Gandalf-SLML".into(),
        5 => "Xylogics-IPX-SLIP".into(),
        6 => "X.75-Synchronous".into(),
        other => other.to_string(),
    }
}

/// Map EAP method type numbers (IANA) to names.
fn eap_type_name(t: u8) -> String {
    match t {
        1 => "Identity".into(),
        2 => "Notification".into(),
        4 => "MD5-Challenge".into(),
        6 => "GTC".into(),
        13 => "EAP-TLS".into(),
        21 => "EAP-TTLS".into(),
        25 => "PEAP".into(),
        43 => "EAP-FAST".into(),
        55 => "EAP-TEAP".into(),
        other => format!("EAP-Type-{other}"),
    }
}

/// The EAP packet of a request: its EAP-Message attributes joined in order
/// (RFC 3579 §3.1). `None` if it has none; empty if all of them are.
pub(crate) fn eap_message(request: &Packet) -> Option<Vec<u8>> {
    let parts = request.find_all_attributes(AttributeType::EapMessage as u8);
    (!parts.is_empty()).then(|| parts.iter().flat_map(|a| &a.value).copied().collect())
}

/// The method type of an EAP packet (code, id, length(2), type, ...). Only a
/// Request(1) and a Response(2) have one.
fn eap_type(eap: &[u8]) -> Option<String> {
    match eap {
        [1 | 2, _, _, _, method, ..] => Some(eap_type_name(*method)),
        _ => None,
    }
}

/// Build the policy [`RequestContext`] from an Access-Request packet: every
/// instance of every attribute that the engine's dictionary names. `User-Name`
/// is `username`, the identity that was authenticated.
pub fn request_context(request: &Packet, username: &str) -> RequestContext {
    fn text(a: &Attribute) -> Option<String> {
        a.as_string().ok()
    }

    let mut ctx = RequestContext::default();
    ctx.add("User-Name", Some(username));
    let mut read = |name: &str, ty: AttributeType, value: fn(&Attribute) -> Option<String>| {
        for a in request.find_all_attributes(ty as u8) {
            ctx.add(name, value(a).as_deref());
        }
    };
    read("NAS-Identifier", AttributeType::NasIdentifier, text);
    read("Called-Station-Id", AttributeType::CalledStationId, text);
    read("Calling-Station-Id", AttributeType::CallingStationId, text);
    read("Filter-Id", AttributeType::FilterId, text);
    read("NAS-IP-Address", AttributeType::NasIpAddress, |a| {
        Some(Ipv4Addr::from(a.as_ipv4().ok()?).to_string())
    });
    read("NAS-IPv6-Address", AttributeType::NasIpv6Address, |a| {
        Some(Ipv6Addr::from(a.as_ipv6().ok()?).to_string())
    });
    read("NAS-Port-Type", AttributeType::NasPortType, |a| {
        a.as_integer().ok().map(nas_port_type_name)
    });
    read("Service-Type", AttributeType::ServiceType, |a| {
        a.as_integer().ok().map(service_type_name)
    });
    read("Framed-Protocol", AttributeType::FramedProtocol, |a| {
        a.as_integer().ok().map(framed_protocol_name)
    });
    if let Some(eap) = eap_message(request) {
        ctx.add("EAP-Type", eap_type(&eap).as_deref());
    }
    ctx
}

/// A decision and the attributes to send with it.
pub struct Enforcement {
    pub decision: Decision,
    pub attributes: Vec<Attribute>,
}

/// Evaluate `policy` and encode the reply. An Accept that cannot be sent as
/// configured is a reject: the NAS would otherwise grant access without the
/// restriction. The request path and the dry-run both call this.
pub fn enforce(policy: &PolicyConfig, ctx: &RequestContext) -> Enforcement {
    let decision = policy.evaluate(ctx);
    let message = decision.reply_message.as_deref().map(reply_message);
    if decision.effect == Effect::Reject {
        return Enforcement {
            attributes: message.and_then(Result::ok).into_iter().collect(),
            decision,
        };
    }
    let mut attributes = Vec::new();
    let mut problem = None;
    for a in &decision.attributes {
        match reply_attribute(a) {
            Ok(encoded) => attributes.push(encoded),
            Err(expected) => {
                problem.get_or_insert(format!("attribute '{}' is not {expected}", a.name));
            }
        }
    }
    match message {
        Some(Ok(encoded)) => attributes.push(encoded),
        Some(Err(expected)) => {
            problem.get_or_insert(format!("reply_message is not {expected}"));
        }
        None => {}
    }
    match problem {
        None => Enforcement {
            decision,
            attributes,
        },
        Some(problem) => Enforcement {
            decision: Decision::reject(format!(
                "profile '{}' cannot be sent: {problem}",
                decision.profile.unwrap_or_default()
            )),
            attributes: Vec::new(),
        },
    }
}

/// Tag octet for tunnel attributes. We only ever return a single tunnel group, so
/// a fixed tag of 1 groups Tunnel-Type / Tunnel-Medium-Type / Tunnel-Private-Group-ID
/// together (RFC 2868 §3.1); a tag of 0 would mean "untagged".
pub(crate) const TUNNEL_TAG: u8 = 1;

/// RFC 2868 §3.1: the value of a tagged integer has 3 octets.
const TAGGED_INTEGER_MAX: u32 = 0x00FF_FFFF;

const WHOLE_NUMBER: &str = "a whole number from 0 to 4294967295";
const TAGGED_NUMBER: &str = "a whole number from 0 to 16777215";
const TEXT: &str = "text of 1 to 253 octets";
/// RFC 2868 §3.6: the tag takes one octet.
const TAGGED_TEXT: &str = "text of 1 to 252 octets";

/// Map an authorization profile's returned attribute (name + value) to a RADIUS
/// [`Attribute`]. The error says what was expected, never the value. Keep in
/// sync with [`crate::policy::KNOWN_REPLY_ATTRIBUTES`].
pub fn reply_attribute(ra: &ReplyAttribute) -> Result<Attribute, &'static str> {
    // RFC 2865 §5: a text attribute without a value MUST NOT be sent.
    let text = |ty: AttributeType| {
        (!ra.value.is_empty())
            .then(|| Attribute::string(ty as u8, ra.value.as_str()).ok())
            .flatten()
            .ok_or(TEXT)
    };
    let number = |ty: AttributeType| {
        let n = ra.value.parse().map_err(|_| WHOLE_NUMBER)?;
        Attribute::integer(ty as u8, n).map_err(|_| WHOLE_NUMBER)
    };
    let tagged_number = |ty: u8| {
        let n = ra.value.parse().map_err(|_| TAGGED_NUMBER)?;
        tagged_integer(ty, n).ok_or(TAGGED_NUMBER)
    };
    match ra.name.as_str() {
        "Filter-Id" => text(AttributeType::FilterId),
        "Reply-Message" => text(AttributeType::ReplyMessage),
        "Class" => text(AttributeType::Class),
        "Session-Timeout" => number(AttributeType::SessionTimeout),
        "Idle-Timeout" => number(AttributeType::IdleTimeout),
        // RFC 2865 §5.29: Default(0) terminates the session on Session-Timeout;
        // RADIUS-Request(1) asks the NAS to re-authenticate in place instead.
        "Termination-Action" => {
            const EXPECTED: &str = "Default (0) or RADIUS-Request (1)";
            let n = match ra.value.to_ascii_lowercase().as_str() {
                "default" | "0" => 0,
                "radius-request" | "1" => 1,
                _ => return Err(EXPECTED),
            };
            Attribute::integer(AttributeType::TerminationAction as u8, n).map_err(|_| EXPECTED)
        }
        "Tunnel-Type" => tagged_number(64),
        "Tunnel-Medium-Type" => tagged_number(65),
        "Tunnel-Private-Group-ID" => {
            if ra.value.is_empty() {
                return Err(TAGGED_TEXT);
            }
            // RFC 2868 §3.6: a leading tag octet, then the string.
            let mut v = Vec::with_capacity(1 + ra.value.len());
            v.push(TUNNEL_TAG);
            v.extend_from_slice(ra.value.as_bytes());
            Attribute::new(81, v).map_err(|_| TAGGED_TEXT)
        }
        _ => Err("one of the supported reply attributes"),
    }
}

/// A profile's `reply_message` as Reply-Message.
pub(crate) fn reply_message(text: &str) -> Result<Attribute, &'static str> {
    reply_attribute(&ReplyAttribute {
        name: "Reply-Message".to_string(),
        value: text.to_string(),
    })
}

/// Encode an RFC 2868 §3.1 tagged integer: `[tag, value_hi, value_mid,
/// value_lo]`. `None` if the value needs more than 3 octets.
pub(crate) fn tagged_integer(ty: u8, n: u32) -> Option<Attribute> {
    if n > TAGGED_INTEGER_MAX {
        return None;
    }
    Attribute::new(
        ty,
        vec![TUNNEL_TAG, (n >> 16) as u8, (n >> 8) as u8, n as u8],
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::Code;

    fn req(attrs: Vec<Attribute>) -> Packet {
        let mut p = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        for a in attrs {
            p.add_attribute(a);
        }
        p
    }

    fn text(value: &str) -> Option<String> {
        Some(value.to_string())
    }

    fn eap(value: &[u8]) -> Attribute {
        Attribute::new(AttributeType::EapMessage as u8, value.to_vec()).unwrap()
    }

    fn reply(name: &str, value: &str) -> Result<Attribute, &'static str> {
        reply_attribute(&ReplyAttribute {
            name: name.into(),
            value: value.into(),
        })
    }

    #[test]
    fn context_extracts_named_attributes() {
        let p = req(vec![
            Attribute::ipv4(AttributeType::NasIpAddress as u8, [10, 0, 1, 5]).unwrap(),
            Attribute::integer(AttributeType::NasPortType as u8, 19).unwrap(),
            Attribute::string(AttributeType::CallingStationId as u8, "aa-bb-cc").unwrap(),
        ]);
        let ctx = request_context(&p, "alice");
        assert_eq!(ctx.get("User-Name"), [text("alice")]);
        assert_eq!(ctx.get("NAS-IP-Address"), [text("10.0.1.5")]);
        assert_eq!(ctx.get("NAS-Port-Type"), [text("Wireless-802.11")]);
        assert_eq!(ctx.get("Calling-Station-Id"), [text("aa-bb-cc")]);
        assert!(ctx.get("Called-Station-Id").is_empty());
        assert!(ctx.get("EAP-Type").is_empty());
    }

    #[test]
    fn context_extracts_nas_ipv6_address() {
        // 2001:db8::1 in network byte order.
        let mut octets = [0u8; 16];
        octets[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        octets[15] = 0x01;
        let p = req(vec![
            Attribute::new(AttributeType::NasIpv6Address as u8, octets.to_vec()).unwrap(),
        ]);
        let ctx = request_context(&p, "alice");
        assert_eq!(ctx.get("NAS-IPv6-Address"), [text("2001:db8::1")]);
    }

    /// `Condition::validate` accepts exactly the attributes a full request sets.
    #[test]
    fn request_context_sets_exactly_the_known_attributes() {
        let text = |ty: AttributeType| Attribute::string(ty as u8, "x").unwrap();
        let number = |ty: AttributeType| Attribute::integer(ty as u8, 1).unwrap();
        let p = req(vec![
            Attribute::ipv4(AttributeType::NasIpAddress as u8, [10, 0, 1, 5]).unwrap(),
            Attribute::new(AttributeType::NasIpv6Address as u8, vec![0x20; 16]).unwrap(),
            text(AttributeType::NasIdentifier),
            text(AttributeType::CalledStationId),
            text(AttributeType::CallingStationId),
            text(AttributeType::FilterId),
            number(AttributeType::NasPortType),
            number(AttributeType::ServiceType),
            number(AttributeType::FramedProtocol),
            eap(&[2, 1, 0, 6, 13, 0]),
        ]);
        let ctx = request_context(&p, "alice");
        let mut known: Vec<String> = crate::policy::dictionary()
            .attributes
            .iter()
            .map(|a| a.name.to_ascii_lowercase())
            .collect();
        known.sort_unstable();
        assert_eq!(ctx.names(), known);
    }

    #[test]
    fn context_maps_integer_codes_and_eap_type() {
        let p = req(vec![
            Attribute::integer(AttributeType::ServiceType as u8, 2).unwrap(),
            Attribute::integer(AttributeType::FramedProtocol as u8, 1).unwrap(),
            // EAP-Response/EAP-TLS: code=2, id=1, len=6, type=13.
            eap(&[2, 1, 0, 6, 13, 0]),
        ]);
        let ctx = request_context(&p, "bob");
        assert_eq!(ctx.get("Service-Type"), [text("Framed")]);
        assert_eq!(ctx.get("Framed-Protocol"), [text("PPP")]);
        assert_eq!(ctx.get("EAP-Type"), [text("EAP-TLS")]);
    }

    #[test]
    fn context_keeps_every_instance_and_marks_malformed_ones() {
        for (name, ty, good, read, bad) in [
            (
                "Called-Station-Id",
                AttributeType::CalledStationId,
                b"lab".to_vec(),
                "lab",
                vec![
                    vec![],
                    vec![0xff, 0xfe],
                    b"lab\0".to_vec(),
                    b"l\nab".to_vec(),
                ],
            ),
            (
                "NAS-IP-Address",
                AttributeType::NasIpAddress,
                vec![10, 0, 0, 1],
                "10.0.0.1",
                vec![vec![], vec![10, 0, 0], vec![10, 0, 0, 1, 0]],
            ),
            (
                "NAS-IPv6-Address",
                AttributeType::NasIpv6Address,
                [[0; 15].as_slice(), &[1]].concat(),
                "::1",
                vec![vec![], vec![0; 15], vec![0; 17]],
            ),
            (
                "NAS-Port-Type",
                AttributeType::NasPortType,
                vec![0, 0, 0, 15],
                "Ethernet",
                vec![vec![], vec![0, 0, 15], vec![0, 0, 0, 0, 15]],
            ),
        ] {
            for bad in bad {
                let instances = [good.clone(), bad, good.clone()];
                let attributes = instances.map(|v| Attribute::new(ty as u8, v).unwrap());
                let ctx = request_context(&req(attributes.into()), "alice");
                assert_eq!(ctx.get(name), [text(read), None, text(read)], "{name}");
            }
        }
    }

    /// RFC 3579 §3.1: the EAP packet is the concatenation of the EAP-Messages.
    #[test]
    fn eap_type_is_read_from_the_whole_message() {
        let packet = [2, 7, 0, 6, 13, 0];
        for split in 0..=packet.len() {
            let (first, second) = packet.split_at(split);
            let p = req(vec![eap(first), eap(second)]);
            assert_eq!(eap_message(&p).unwrap(), packet);
            assert_eq!(request_context(&p, "u").get("EAP-Type"), [text("EAP-TLS")]);
        }
        // No type to read: empty, too short, EAP-Success.
        for parts in [
            vec![eap(&[])],
            vec![eap(&[]), eap(&[])],
            vec![eap(&packet[..4])],
            vec![eap(&[3, 7, 0, 4, 13])],
        ] {
            assert_eq!(request_context(&req(parts), "u").get("EAP-Type"), [None]);
        }
        assert_eq!(eap_message(&req(vec![])), None);
    }

    /// Octets written by hand from RFC 2865 §5 and RFC 2868 §3.1, §3.2, §3.6.
    #[test]
    fn reply_attributes_have_the_octets_of_the_rfc() {
        for (name, value, octets) in [
            ("Tunnel-Type", "13", &[64, 6, 1, 0, 0, 13][..]),
            ("Tunnel-Type", "16777215", &[64, 6, 1, 0xff, 0xff, 0xff]),
            ("Tunnel-Medium-Type", "6", &[65, 6, 1, 0, 0, 6]),
            ("Tunnel-Private-Group-ID", "42", &[81, 5, 1, b'4', b'2']),
            ("Session-Timeout", "3600", &[27, 6, 0, 0, 0x0e, 0x10]),
            (
                "Idle-Timeout",
                "4294967295",
                &[28, 6, 0xff, 0xff, 0xff, 0xff],
            ),
            ("Termination-Action", "RADIUS-Request", &[29, 6, 0, 0, 0, 1]),
            ("Termination-Action", "radius-request", &[29, 6, 0, 0, 0, 1]),
            ("Termination-Action", "1", &[29, 6, 0, 0, 0, 1]),
            ("Termination-Action", "Default", &[29, 6, 0, 0, 0, 0]),
            ("Termination-Action", "0", &[29, 6, 0, 0, 0, 0]),
            ("Filter-Id", "f", &[11, 3, b'f']),
            ("Reply-Message", "m", &[18, 3, b'm']),
            ("Class", "c", &[25, 3, b'c']),
        ] {
            assert_eq!(
                reply(name, value).unwrap().encode().unwrap(),
                octets,
                "{name}"
            );
        }
    }

    #[test]
    fn reply_attribute_refuses_what_does_not_fit() {
        for name in ["Filter-Id", "Reply-Message", "Class"] {
            assert!(reply(name, &"x".repeat(253)).is_ok(), "{name}");
            assert_eq!(reply(name, &"x".repeat(254)), Err(TEXT), "{name}");
            assert_eq!(reply(name, ""), Err(TEXT), "{name}");
        }
        let name = "Tunnel-Private-Group-ID";
        assert!(reply(name, &"x".repeat(252)).is_ok());
        assert_eq!(reply(name, &"x".repeat(253)), Err(TAGGED_TEXT));
        assert_eq!(reply(name, ""), Err(TAGGED_TEXT));
        for name in ["Session-Timeout", "Idle-Timeout"] {
            for value in ["4294967296", "-1", "1h", " 1", ""] {
                assert_eq!(reply(name, value), Err(WHOLE_NUMBER), "{name}");
            }
        }
        for name in ["Tunnel-Type", "Tunnel-Medium-Type"] {
            for value in ["16777216", "4294967295", "4294967296", "VLAN", ""] {
                assert_eq!(reply(name, value), Err(TAGGED_NUMBER), "{name}");
            }
        }
        for value in ["2", ""] {
            assert!(reply("Termination-Action", value).is_err());
        }
        assert!(reply("Bogus", "x").is_err());
    }

    #[test]
    fn every_known_reply_attribute_can_be_encoded() {
        for name in crate::policy::KNOWN_REPLY_ATTRIBUTES {
            assert!(reply(name, "1").is_ok(), "{name}");
        }
    }

    /// A policy whose default profile has `effect` and these reply values.
    fn default_policy(effect: Effect, attributes: &[(&str, &str)], message: &str) -> PolicyConfig {
        PolicyConfig {
            policy_sets: Vec::new(),
            authz_profiles: vec![crate::policy::AuthzProfile {
                id: "p".into(),
                name: "p".into(),
                effect,
                attributes: attributes
                    .iter()
                    .map(|(name, value)| ReplyAttribute {
                        name: name.to_string(),
                        value: value.to_string(),
                    })
                    .collect(),
                reply_message: Some(message.into()),
            }],
            default_profile: Some("p".into()),
        }
    }

    #[test]
    fn enforce_encodes_the_reply_or_rejects() {
        let ctx = RequestContext::default();
        let types = |outcome: &Enforcement| -> Vec<u8> {
            outcome.attributes.iter().map(|a| a.attr_type).collect()
        };
        let good = [("Session-Timeout", "60"), ("Class", "c")];

        let outcome = enforce(&default_policy(Effect::Accept, &good, "hello"), &ctx);
        assert_eq!(outcome.decision.effect, Effect::Accept);
        assert_eq!(types(&outcome), [27, 25, 18]);

        let bad = [
            ("Class", "c"),
            ("Session-Timeout", "1h"),
            ("Tunnel-Type", "x"),
        ];
        for (attributes, message, problem) in [
            (
                &bad[..],
                "hello",
                "attribute 'Session-Timeout' is not a whole",
            ),
            (&good, "", "reply_message is not text"),
        ] {
            let outcome = enforce(&default_policy(Effect::Accept, attributes, message), &ctx);
            assert_eq!(outcome.decision.effect, Effect::Reject);
            assert!(outcome.attributes.is_empty() && outcome.decision.attributes.is_empty());
            let expected = format!("profile 'p' cannot be sent: {problem}");
            let reason = outcome.decision.reason;
            assert!(reason.starts_with(&expected), "{reason}");
        }

        // A reject sends only its message, and stays a reject without it.
        let outcome = enforce(&default_policy(Effect::Reject, &bad, "denied"), &ctx);
        assert_eq!(outcome.decision.effect, Effect::Reject);
        assert_eq!(types(&outcome), [18]);
        let outcome = enforce(&default_policy(Effect::Reject, &good, ""), &ctx);
        assert_eq!(outcome.decision.effect, Effect::Reject);
        assert!(outcome.attributes.is_empty());
    }
}
