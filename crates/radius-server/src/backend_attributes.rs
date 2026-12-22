//! Encodes the authorization attributes a credential backend supplies (the
//! PostgreSQL `attributes_query` rows, the LDAP `group_attribute_mapping`) by
//! attribute data type, from one allow-list.
//!
//! A backend value is text (a SQL column, a JSON string). It is encoded the
//! way the attribute's data type requires (RFC 2865 §5, RFC 2868 §3, RFC 8044
//! §3). Every failure is an error the caller fails closed on, never a skipped
//! attribute:
//!
//! - an attribute type that is not on [`BACKEND_REPLY_ATTRIBUTES`];
//! - an empty value;
//! - a value that does not parse as the type;
//! - a value too long for the attribute;
//! - two different values for a single-valued attribute.
//!
//! The allow-list holds only attributes that an Access-Accept may carry
//! (RFC 2865 §5.44) and that the server does not own. The excluded types are:
//!
//! - request-only attributes (User-Password, CHAP-Password, NAS-*);
//! - attributes the server sets itself (User-Name, State, Proxy-State,
//!   EAP-Message, Message-Authenticator);
//! - raw Vendor-Specific, whose MS-MPPE keys must be salted and encrypted
//!   (RFC 2548 §2.4), and Tunnel-Password, likewise encrypted under the
//!   secret and Request Authenticator (RFC 2868 §3.5).
//!
//! Errors name the attribute type, never the value.

use crate::policy_enforce::{TUNNEL_TAG, tagged_integer};
use radius_proto::{Attribute, AttributeType};
use std::net::Ipv4Addr;
use thiserror::Error;

/// How a backend's text value is encoded on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    /// RFC 8044 §3.1 `integer`: decimal digits in, 4 octets big-endian out,
    /// within `min..=max` (an enumeration's defined range).
    Integer { min: u32, max: u32 },
    /// RFC 8044 §3.8 `ipv4addr`: a dotted quad in, 4 octets out.
    Ipv4,
    /// RFC 8044 §3.4 `text` / §3.5 `string`: 1..=253 octets, copied as is.
    Text,
    /// RFC 2868 §3.1: a tag octet, then a 3-octet integer in
    /// `min..=0xFFFFFF`.
    TaggedInteger { min: u32 },
    /// RFC 2868 §3.6: a tag octet, then 1..=252 octets of text.
    TaggedText,
}

/// One attribute a backend may put in an Access-Accept.
#[derive(Debug, Clone, Copy)]
struct ReplyAttributeSpec {
    code: u8,
    name: &'static str,
    kind: ValueKind,
    /// RFC 2865 §5.44 "0-1" in an Access-Accept. The tunnel attributes are
    /// single-valued too, because the server returns one tunnel group (tag 1).
    single_valued: bool,
}

const ANY_U32: ValueKind = ValueKind::Integer {
    min: 0,
    max: u32::MAX,
};

/// An enumeration whose values start at 1 and that IANA extends, so only the
/// lower bound is fixed (0 is not a defined value).
const FROM_ONE: ValueKind = ValueKind::Integer {
    min: 1,
    max: u32::MAX,
};

/// RFC 2868 §3.1 / §3.2: Tunnel-Type and Tunnel-Medium-Type values start at 1.
const TUNNEL_ENUM: ValueKind = ValueKind::TaggedInteger { min: 1 };

/// The attributes a credential backend may supply, and how each is encoded.
/// Everything else is refused (RFC 2865 §5.44; RFC 3579 §3.2; RFC 2548 §2.4).
const BACKEND_REPLY_ATTRIBUTES: &[ReplyAttributeSpec] = &[
    // RFC 2865 §5.6: Service-Type values start at 1 (Login).
    spec(
        AttributeType::ServiceType as u8,
        "Service-Type",
        FROM_ONE,
        true,
    ),
    // RFC 2865 §5.7: Framed-Protocol values start at 1 (PPP).
    spec(
        AttributeType::FramedProtocol as u8,
        "Framed-Protocol",
        FROM_ONE,
        true,
    ),
    spec(
        AttributeType::FramedIpAddress as u8,
        "Framed-IP-Address",
        ValueKind::Ipv4,
        true,
    ),
    spec(
        AttributeType::FramedIpNetmask as u8,
        "Framed-IP-Netmask",
        ValueKind::Ipv4,
        true,
    ),
    spec(
        AttributeType::FramedRouting as u8,
        "Framed-Routing",
        // RFC 2865 §5.10: None (0) .. Send and Listen (3).
        ValueKind::Integer { min: 0, max: 3 },
        true,
    ),
    spec(
        AttributeType::FilterId as u8,
        "Filter-Id",
        ValueKind::Text,
        false,
    ),
    // RFC 2865 §5.12: "values range from 64 to 65535".
    spec(
        AttributeType::FramedMtu as u8,
        "Framed-MTU",
        ValueKind::Integer {
            min: 64,
            max: 65535,
        },
        true,
    ),
    // RFC 2865 §5.13: None (0) .. Stac-LZS compression (3).
    spec(
        AttributeType::FramedCompression as u8,
        "Framed-Compression",
        ValueKind::Integer { min: 0, max: 3 },
        false,
    ),
    spec(
        AttributeType::ReplyMessage as u8,
        "Reply-Message",
        ValueKind::Text,
        false,
    ),
    spec(
        AttributeType::FramedRoute as u8,
        "Framed-Route",
        ValueKind::Text,
        false,
    ),
    spec(AttributeType::Class as u8, "Class", ValueKind::Text, false),
    spec(
        AttributeType::SessionTimeout as u8,
        "Session-Timeout",
        ANY_U32,
        true,
    ),
    spec(
        AttributeType::IdleTimeout as u8,
        "Idle-Timeout",
        ANY_U32,
        true,
    ),
    // RFC 2865 §5.29: Default (0) or RADIUS-Request (1).
    spec(
        AttributeType::TerminationAction as u8,
        "Termination-Action",
        ValueKind::Integer { min: 0, max: 1 },
        true,
    ),
    spec(64, "Tunnel-Type", TUNNEL_ENUM, true),
    spec(65, "Tunnel-Medium-Type", TUNNEL_ENUM, true),
    spec(81, "Tunnel-Private-Group-ID", ValueKind::TaggedText, true),
    // RFC 2869 §5.16 / §5.18.
    spec(85, "Acct-Interim-Interval", ANY_U32, true),
    spec(88, "Framed-Pool", ValueKind::Text, true),
];

const fn spec(
    code: u8,
    name: &'static str,
    kind: ValueKind,
    single_valued: bool,
) -> ReplyAttributeSpec {
    ReplyAttributeSpec {
        code,
        name,
        kind,
        single_valued,
    }
}

/// RFC 2868 §3.1: the value of a tagged integer is 3 octets.
const TAGGED_INTEGER_MAX: u32 = 0x00FF_FFFF;

/// A backend attribute that cannot go in an Access-Accept. The messages name
/// the attribute type, never the value (which may be sensitive policy data).
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum BackendAttributeError {
    /// The type is not an attribute number at all.
    #[error("attribute type {0} is outside 1..=255")]
    OutOfRange(i64),
    /// A valid number, but not on the backend reply-attribute allow-list.
    #[error(
        "attribute type {0} may not be set by a backend (not on the reply-attribute allow-list)"
    )]
    NotAllowed(u8),
    /// RFC 8044 §3.4/§3.5: text and string values are never zero length.
    #[error("{name} ({code}): the value is empty")]
    Empty { code: u8, name: &'static str },
    /// The value does not parse as the attribute's data type.
    #[error("{name} ({code}): the value is not {expected}")]
    Unparseable {
        code: u8,
        name: &'static str,
        expected: &'static str,
    },
    /// RFC 2865 §5: at most 253 octets (252 after an RFC 2868 tag).
    #[error("{name} ({code}): the value is longer than {max} octets")]
    TooLong {
        code: u8,
        name: &'static str,
        max: usize,
    },
    /// RFC 2865 §5.44: a single-valued attribute was given two different
    /// values (for example by two LDAP groups).
    #[error("{name} ({code}) is single-valued but was given conflicting values")]
    Conflicting { code: u8, name: &'static str },
}

/// Encode one backend `(type, value)` pair by the type's data type.
///
/// # Errors
/// [`BackendAttributeError`] for a type off the allow-list, or an empty,
/// unparseable or over-long value.
pub fn encode_backend_attribute(
    attr_type: i64,
    value: &str,
) -> Result<Attribute, BackendAttributeError> {
    let code = u8::try_from(attr_type)
        .ok()
        .filter(|code| *code != 0)
        .ok_or(BackendAttributeError::OutOfRange(attr_type))?;
    let spec = find_spec(code).ok_or(BackendAttributeError::NotAllowed(code))?;
    if value.is_empty() {
        return Err(BackendAttributeError::Empty {
            code,
            name: spec.name,
        });
    }
    let unparseable = |expected| BackendAttributeError::Unparseable {
        code,
        name: spec.name,
        expected,
    };
    let too_long = |max| BackendAttributeError::TooLong {
        code,
        name: spec.name,
        max,
    };
    match spec.kind {
        ValueKind::Integer { min, max } => parse_decimal(value)
            .filter(|n| (min..=max).contains(n))
            .and_then(|n| Attribute::integer(code, n).ok())
            .ok_or_else(|| unparseable("a decimal integer in the attribute's range")),
        ValueKind::Ipv4 => value
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(|ip| Attribute::ipv4(code, ip.octets()).ok())
            .ok_or_else(|| unparseable("a dotted-quad IPv4 address")),
        ValueKind::Text => {
            Attribute::string(code, value).map_err(|_| too_long(Attribute::MAX_VALUE_LENGTH))
        }
        // RFC 2868 §3.1: Tag 0x01 groups the tunnel attributes, then 3 octets.
        ValueKind::TaggedInteger { min } => parse_decimal(value)
            .filter(|n| (min..=TAGGED_INTEGER_MAX).contains(n))
            .and_then(|n| tagged_integer(code, n))
            .ok_or_else(|| unparseable("a decimal integer of at most 3 octets in range")),
        // RFC 2868 §3.6: Tag 0x01, then the string; the tag takes one octet.
        ValueKind::TaggedText => {
            let mut tagged = Vec::with_capacity(1 + value.len());
            tagged.push(TUNNEL_TAG);
            tagged.extend_from_slice(value.as_bytes());
            Attribute::new(code, tagged).map_err(|_| too_long(Attribute::MAX_VALUE_LENGTH - 1))
        }
    }
}

/// Encode every backend `(type, value)` pair, then refuse conflicting values
/// for a single-valued attribute (an identical repeat is kept once). One bad
/// pair fails the whole set: a partial attribute list is never returned.
///
/// # Errors
/// The first [`BackendAttributeError`].
pub fn encode_backend_attributes<'a>(
    pairs: impl IntoIterator<Item = (i64, &'a str)>,
) -> Result<Vec<Attribute>, BackendAttributeError> {
    let mut out: Vec<Attribute> = Vec::new();
    for (attr_type, value) in pairs {
        let attr = encode_backend_attribute(attr_type, value)?;
        let single = find_spec(attr.attr_type).is_some_and(|s| s.single_valued);
        if single && let Some(prior) = out.iter().find(|a| a.attr_type == attr.attr_type) {
            if prior.value != attr.value {
                return Err(BackendAttributeError::Conflicting {
                    code: attr.attr_type,
                    name: find_spec(attr.attr_type).map_or("", |s| s.name),
                });
            }
            continue;
        }
        out.push(attr);
    }
    Ok(out)
}

fn find_spec(code: u8) -> Option<&'static ReplyAttributeSpec> {
    BACKEND_REPLY_ATTRIBUTES.iter().find(|s| s.code == code)
}

/// Strict decimal: ASCII digits only (no sign, space or radix prefix).
fn parse_decimal(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full wire encoding (type, length, value) of a backend pair.
    fn wire(attr_type: i64, value: &str) -> Vec<u8> {
        encode_backend_attribute(attr_type, value)
            .unwrap()
            .encode()
            .unwrap()
    }

    /// Known-answer encodings, one per data type, checked byte for byte
    /// against the layouts in RFC 2865 §5, RFC 2868 §3 and RFC 2869 §5.
    #[test]
    fn known_answer_encodings() {
        // RFC 2865 §5.27: Session-Timeout 3600 = 0x00000E10.
        assert_eq!(wire(27, "3600"), [27, 6, 0x00, 0x00, 0x0e, 0x10]);
        // RFC 2865 §5.6: Service-Type Framed (2).
        assert_eq!(wire(6, "2"), [6, 6, 0, 0, 0, 2]);
        // RFC 2865 §5.28 / §5.29.
        assert_eq!(wire(28, "600"), [28, 6, 0x00, 0x00, 0x02, 0x58]);
        assert_eq!(wire(29, "1"), [29, 6, 0, 0, 0, 1]);
        // RFC 2865 §5.12: Framed-MTU 1500 = 0x05DC.
        assert_eq!(wire(12, "1500"), [12, 6, 0x00, 0x00, 0x05, 0xdc]);
        // RFC 2869 §5.16: Acct-Interim-Interval 300 = 0x012C.
        assert_eq!(wire(85, "300"), [85, 6, 0x00, 0x00, 0x01, 0x2c]);
        // RFC 2865 §5.8 / §5.9: 4 octets in network order.
        assert_eq!(wire(8, "10.1.1.100"), [8, 6, 0x0a, 0x01, 0x01, 0x64]);
        assert_eq!(wire(9, "255.255.255.0"), [9, 6, 0xff, 0xff, 0xff, 0x00]);
        // RFC 2865 §5.11 / §5.18 / §5.25: text copied as is.
        assert_eq!(
            wire(11, "pg-users"),
            [11, 10, b'p', b'g', b'-', b'u', b's', b'e', b'r', b's']
        );
        assert_eq!(wire(25, "c1"), [25, 4, b'c', b'1']);
        // RFC 2869 §5.18: Framed-Pool.
        assert_eq!(wire(88, "p"), [88, 3, b'p']);
        // RFC 2868 §3.1: Tunnel-Type VLAN (13), Tag 1, 3-octet value.
        assert_eq!(wire(64, "13"), [64, 6, 0x01, 0x00, 0x00, 0x0d]);
        // RFC 2868 §3.2: Tunnel-Medium-Type IEEE-802 (6).
        assert_eq!(wire(65, "6"), [65, 6, 0x01, 0x00, 0x00, 0x06]);
        // RFC 2868 §3.6: Tunnel-Private-Group-ID "100", Tag 1.
        assert_eq!(wire(81, "100"), [81, 6, 0x01, b'1', b'0', b'0']);
    }

    /// The boundaries of each data type are inclusive and enforced.
    #[test]
    fn value_bounds() {
        assert_eq!(wire(27, "4294967295"), [27, 6, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(wire(27, "0"), [27, 6, 0, 0, 0, 0]);
        assert_eq!(wire(64, "16777215"), [64, 6, 0x01, 0xff, 0xff, 0xff]);
        let max_text = "a".repeat(253);
        assert_eq!(wire(11, &max_text).len(), 255);
        let max_tagged = "1".repeat(252);
        assert_eq!(wire(81, &max_tagged).len(), 255);

        for (attr_type, value) in [
            (27, "4294967296"),
            (64, "16777216"),
            (29, "2"),
            (27, "-1"),
            (27, "+5"),
            (27, " 3600"),
            (27, "3600 "),
            (27, "0x10"),
            (27, "1h"),
            (8, "10.1.1"),
            (8, "10.1.1.256"),
            (8, "010.1.1.1"),
            (8, "::1"),
            (65, "IEEE-802"),
        ] {
            assert!(
                matches!(
                    encode_backend_attribute(attr_type, value),
                    Err(BackendAttributeError::Unparseable { .. })
                ),
                "type {attr_type} must refuse a malformed value"
            );
        }
        assert_eq!(
            encode_backend_attribute(11, &"a".repeat(254)),
            Err(BackendAttributeError::TooLong {
                code: 11,
                name: "Filter-Id",
                max: 253
            })
        );
        assert_eq!(
            encode_backend_attribute(81, &"1".repeat(253)),
            Err(BackendAttributeError::TooLong {
                code: 81,
                name: "Tunnel-Private-Group-ID",
                max: 252
            })
        );
    }

    /// RFC 8044 §3.4/§3.5: no zero-length value, for any type.
    #[test]
    fn empty_values_are_refused() {
        for spec in BACKEND_REPLY_ATTRIBUTES {
            assert_eq!(
                encode_backend_attribute(i64::from(spec.code), ""),
                Err(BackendAttributeError::Empty {
                    code: spec.code,
                    name: spec.name
                })
            );
        }
    }

    /// Attributes whose value is encrypted under the shared secret and the
    /// Request Authenticator: User-Password (RFC 2865 §5.2), Vendor-Specific
    /// carrying MS-MPPE keys (RFC 2548 §2.4), Tunnel-Password (RFC 2868 §3.5).
    const ENCRYPTED: [u8; 3] = [2, 26, 69];

    /// Request-only, server-owned and encrypted types a backend never sets.
    const SERVER_OWNED: [u8; 14] = [1, 2, 3, 4, 5, 24, 26, 32, 33, 60, 61, 69, 79, 80];

    /// RFC 2865 §5.44 / RFC 3579 §3.2 / RFC 2548 §2.4: request-only types and
    /// the types the server owns are refused, as is anything off the list.
    #[test]
    fn excluded_types_are_refused() {
        // User-Name, User-Password, CHAP-Password, NAS-IP-Address, NAS-Port,
        // State, Vendor-Specific, NAS-Identifier, Proxy-State, CHAP-Challenge,
        // NAS-Port-Type, Tunnel-Password, EAP-Message, Message-Authenticator,
        // and two unassigned numbers. The encrypted types (User-Password 2,
        // MS-MPPE keys inside Vendor-Specific 26, Tunnel-Password 69) are
        // bound to a secret and Request Authenticator, so only the server
        // may build them (RFC 2865 §5.2, RFC 2548 §2.4, RFC 2868 §3.5).
        for code in SERVER_OWNED.iter().copied().chain([200, 255]) {
            assert_eq!(
                encode_backend_attribute(i64::from(code), "x"),
                Err(BackendAttributeError::NotAllowed(code))
            );
        }
        for attr_type in [0i64, -1, 256, 300, i64::from(i32::MAX)] {
            assert_eq!(
                encode_backend_attribute(attr_type, "x"),
                Err(BackendAttributeError::OutOfRange(attr_type))
            );
        }
    }

    /// The allow-list itself never holds a server-owned or request-only type.
    #[test]
    fn allow_list_excludes_server_owned_types() {
        for code in SERVER_OWNED.iter().copied().chain(ENCRYPTED) {
            assert!(find_spec(code).is_none(), "type {code} must not be allowed");
        }
        let mut codes: Vec<u8> = BACKEND_REPLY_ATTRIBUTES.iter().map(|s| s.code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(
            codes.len(),
            BACKEND_REPLY_ATTRIBUTES.len(),
            "no duplicate rows"
        );
    }

    /// A set fails as a whole; a single-valued type with two different values
    /// is refused, an identical repeat collapses, a multi-valued type repeats.
    #[test]
    fn sets_fail_as_a_whole_and_single_valued_types_conflict() {
        let attrs = encode_backend_attributes([
            (64, "13"),
            (65, "6"),
            (81, "100"),
            (27, "3600"),
            (27, "3600"),
            (11, "a"),
            (11, "b"),
        ])
        .unwrap();
        let codes: Vec<u8> = attrs.iter().map(|a| a.attr_type).collect();
        assert_eq!(codes, [64, 65, 81, 27, 11, 11]);

        assert_eq!(
            encode_backend_attributes([(27, "3600"), (27, "60")]),
            Err(BackendAttributeError::Conflicting {
                code: 27,
                name: "Session-Timeout"
            })
        );
        assert!(encode_backend_attributes([(11, "ok"), (80, "x")]).is_err());
        assert!(encode_backend_attributes([]).unwrap().is_empty());
    }

    /// Error messages carry the type, never the value.
    #[test]
    fn errors_never_echo_the_value() {
        let value = format!("{}-{}", "sensitive", "policy");
        for attr_type in [27i64, 8, 64, 80, 0] {
            let e = encode_backend_attribute(attr_type, &value).unwrap_err();
            assert!(!e.to_string().contains(&value), "{e}");
        }
        let long = format!("{value}{}", "x".repeat(300));
        let e = encode_backend_attribute(11, &long).unwrap_err();
        assert!(!e.to_string().contains(&value));
    }

    /// QA, RFC 2865 §5: the length limit is in octets, not characters. A
    /// multi-octet UTF-8 value of fewer than 253 characters but more than
    /// 253 octets is refused; exactly 253 (252 after the tag) is accepted.
    #[test]
    fn qa_length_limits_are_octets_not_characters() {
        // "é" is 2 octets in UTF-8.
        let ok = format!("{}a", "é".repeat(126)); // 253 octets, 127 chars
        assert_eq!(ok.len(), 253);
        assert_eq!(wire(11, &ok).len(), 255);
        let over = "é".repeat(127); // 254 octets, 127 chars
        assert!(matches!(
            encode_backend_attribute(11, &over),
            Err(BackendAttributeError::TooLong { max: 253, .. })
        ));
        let tagged_ok = "é".repeat(126); // 252 octets
        assert_eq!(wire(81, &tagged_ok).len(), 255);
        let tagged_over = format!("{}a", "é".repeat(126)); // 253 octets
        assert!(matches!(
            encode_backend_attribute(81, &tagged_over),
            Err(BackendAttributeError::TooLong { max: 252, .. })
        ));
    }

    /// QA: "strict decimal" means ASCII digits. Unicode decimal digits
    /// (full-width, Arabic-Indic), separators and fractions are refused for
    /// both plain and tagged integers.
    #[test]
    fn qa_non_ascii_digits_and_separators_are_refused() {
        for (attr_type, value) in [
            (27, "３６００"),
            (27, "٣٦٠٠"),
            (27, "3_600"),
            (27, "3,600"),
            (27, "3600.0"),
            (27, "1e3"),
            (64, "１３"),
            (65, "6\n"),
            (29, "\u{0}1"),
        ] {
            assert!(
                matches!(
                    encode_backend_attribute(attr_type, value),
                    Err(BackendAttributeError::Unparseable { .. })
                ),
                "type {attr_type} must refuse {value:?}"
            );
        }
    }

    /// QA, RFC 2868 §3: the server returns one tunnel group (tag 1), so
    /// each tunnel attribute is single-valued. Two different VLANs or
    /// tunnel types are a conflict; the identical triple twice collapses
    /// to one triple. Every single-valued type on the list conflicts.
    #[test]
    fn qa_tunnel_and_every_single_valued_type_conflicts() {
        for (attr_type, a, b) in [(64, "13", "3"), (65, "6", "1"), (81, "100", "200")] {
            assert!(
                matches!(
                    encode_backend_attributes([(attr_type, a), (attr_type, b)]),
                    Err(BackendAttributeError::Conflicting { code, .. }) if i64::from(code) == attr_type
                ),
                "type {attr_type}"
            );
        }
        let triple = [(64, "13"), (65, "6"), (81, "100")];
        let attrs = encode_backend_attributes(triple.iter().chain(triple.iter()).copied()).unwrap();
        assert_eq!(attrs.len(), 3, "an identical repeat collapses");

        // A value valid for each single-valued type, and a second one: the
        // two lowest values of an integer type's range.
        let two_values = |kind: ValueKind| match kind {
            ValueKind::Integer { min, .. } | ValueKind::TaggedInteger { min } => {
                (min.to_string(), (min + 1).to_string())
            }
            ValueKind::Ipv4 => ("10.0.0.1".to_string(), "10.0.0.2".to_string()),
            ValueKind::Text | ValueKind::TaggedText => ("a".to_string(), "b".to_string()),
        };
        for spec in BACKEND_REPLY_ATTRIBUTES.iter().filter(|s| s.single_valued) {
            let (a, b) = two_values(spec.kind);
            let (a, b) = (a.as_str(), b.as_str());
            let code = i64::from(spec.code);
            assert!(
                matches!(
                    encode_backend_attributes([(code, a), (code, b)]),
                    Err(BackendAttributeError::Conflicting { .. })
                ),
                "{} must be single-valued",
                spec.name
            );
            assert_eq!(
                encode_backend_attributes([(code, a), (code, a)])
                    .unwrap()
                    .len(),
                1
            );
        }
        // Multi-valued types repeat (RFC 2865 §5.44: Filter-Id, Reply-Message,
        // Framed-Route, Class, Framed-Compression are 0+).
        for code in [11i64, 13, 18, 22, 25] {
            let (a, b) = if code == 13 { ("0", "1") } else { ("a", "b") };
            assert_eq!(
                encode_backend_attributes([(code, a), (code, b)])
                    .unwrap()
                    .len(),
                2,
                "type {code} is multi-valued"
            );
        }
    }

    /// RFC-007: integer attributes whose RFC defines a range or an
    /// enumeration are bounded by it; each boundary is inclusive.
    #[test]
    fn enumerated_and_ranged_integers_are_bounded() {
        // (type, lowest accepted, highest accepted, refused values)
        let cases: [(i64, &str, &str, &[&str]); 8] = [
            // RFC 2865 §5.12: Framed-MTU "values range from 64 to 65535".
            (12, "64", "65535", &["0", "63", "65536"]),
            // RFC 2868 §3.1 / §3.2: tunnel enumerations start at 1; the
            // value field is 3 octets.
            (64, "1", "16777215", &["0", "16777216"]),
            (65, "1", "16777215", &["0", "16777216"]),
            // RFC 2865 §5.6 / §5.7: Service-Type and Framed-Protocol start
            // at 1 (IANA extends them upward).
            (6, "1", "4294967295", &["0"]),
            (7, "1", "4294967295", &["0"]),
            // RFC 2865 §5.10: Framed-Routing 0..=3.
            (10, "0", "3", &["4"]),
            // RFC 2865 §5.13: Framed-Compression 0..=3.
            (13, "0", "3", &["4"]),
            // RFC 2865 §5.29: Termination-Action 0..=1.
            (29, "0", "1", &["2"]),
        ];
        for (attr_type, low, high, refused) in cases {
            for ok in [low, high] {
                assert!(
                    encode_backend_attribute(attr_type, ok).is_ok(),
                    "type {attr_type} must accept {ok}"
                );
            }
            for bad in refused {
                assert!(
                    matches!(
                        encode_backend_attribute(attr_type, bad),
                        Err(BackendAttributeError::Unparseable { .. })
                    ),
                    "type {attr_type} must refuse {bad}"
                );
            }
        }
        // RFC 2865 §5.12 known answer at the lower bound: 64 = 0x0040.
        assert_eq!(wire(12, "64"), [12, 6, 0, 0, 0x00, 0x40]);
        // RFC 2868 §3.1: Tunnel-Type PPTP (1), Tag 1.
        assert_eq!(wire(64, "1"), [64, 6, 0x01, 0x00, 0x00, 0x01]);
    }

    /// QA, final run (RFC-007): the round-2 ranges hold at the u32 edge, not
    /// only at the RFC bounds. A value that overflows u32, or fits in u32 but
    /// not in the attribute's range or 3-octet tunnel field, is refused
    /// rather than truncated; the inclusive upper bounds encode byte for
    /// byte (RFC 2865 §5.6/§5.10/§5.12, RFC 2868 §3.1/§3.2); and one
    /// out-of-range pair fails the whole set.
    #[test]
    fn qa_final_ranged_integers_at_the_u32_edge() {
        for (attr_type, value) in [
            // Overflows u32 (FROM_ONE / ANY_U32 have no lower upper bound).
            (6, "4294967296"),
            (7, "4294967296"),
            (28, "4294967296"),
            (85, "4294967296"),
            (85, "99999999999999999999"),
            // Fits in u32 but not the attribute: no truncation to 16/24 bits.
            (12, "4294967295"),
            (12, "65600"), // 65600 mod 65536 = 64 would be a valid MTU
            (64, "4294967295"),
            (64, "16777229"), // 0x100000D: low 3 octets are VLAN (13)
            (65, "16777222"), // 0x1000006: low 3 octets are IEEE-802 (6)
            (10, "4294967295"),
            (13, "4294967295"),
            (29, "4294967295"),
            // Signs on bounded types.
            (12, "-64"),
            (12, "+64"),
            (64, "-1"),
            (6, "-1"),
        ] {
            assert!(
                matches!(
                    encode_backend_attribute(attr_type, value),
                    Err(BackendAttributeError::Unparseable { .. })
                ),
                "type {attr_type} must refuse {value}"
            );
        }
        // Inclusive upper bounds, known answers.
        assert_eq!(wire(12, "65535"), [12, 6, 0x00, 0x00, 0xff, 0xff]);
        assert_eq!(wire(65, "16777215"), [65, 6, 0x01, 0xff, 0xff, 0xff]);
        assert_eq!(wire(6, "4294967295"), [6, 6, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(wire(10, "3"), [10, 6, 0, 0, 0, 3]);
        assert_eq!(wire(13, "0"), [13, 6, 0, 0, 0, 0]);
        assert_eq!(wire(29, "0"), [29, 6, 0, 0, 0, 0]);
        // Leading zeros are decimal, not octal: "0064" is 64.
        assert_eq!(wire(12, "0064"), [12, 6, 0, 0, 0x00, 0x40]);
        // One out-of-range pair fails the set; no partial list.
        assert!(matches!(
            encode_backend_attributes([(11, "ok"), (12, "63"), (27, "60")]),
            Err(BackendAttributeError::Unparseable { code: 12, .. })
        ));
    }
}
