//! Strict extraction of the accounting counters a durable store records.
//!
//! One parser for every store (file, PostgreSQL, the composite handler), so
//! a malformed authenticated Accounting-Request is refused the same way in
//! every mode: an `Err`, which gives no Accounting-Response.

use radius_proto::{AccountingError, AttributeType, Packet};
use std::net::IpAddr;

/// The counters and addresses of one Accounting-Request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AcctFields {
    /// Acct-Session-Time (RFC 2866 §5.7), seconds.
    pub session_time: Option<u32>,
    /// Acct-Input-Octets with Acct-Input-Gigawords as the high 32 bits.
    pub input_octets: Option<u64>,
    /// Acct-Output-Octets with Acct-Output-Gigawords as the high 32 bits.
    pub output_octets: Option<u64>,
    /// Acct-Input-Packets (RFC 2866 §5.8).
    pub input_packets: Option<u64>,
    /// Acct-Output-Packets (RFC 2866 §5.9).
    pub output_packets: Option<u64>,
    /// Acct-Terminate-Cause (RFC 2866 §5.10).
    pub terminate_cause: Option<u32>,
    /// Framed-IP-Address (RFC 2865 §5.8).
    pub framed_ip: Option<IpAddr>,
}

impl AcctFields {
    /// Parse every counter of `packet`. Absent attributes are `None`; a
    /// present one of the wrong length is an error naming the attribute
    /// (never its value).
    pub(crate) fn from_packet(packet: &Packet) -> Result<Self, AccountingError> {
        let input_high = u32_attr(packet, AttributeType::AcctInputGigawords, NAME_IN_GIGA)?;
        let output_high = u32_attr(packet, AttributeType::AcctOutputGigawords, NAME_OUT_GIGA)?;
        Ok(AcctFields {
            session_time: u32_attr(packet, AttributeType::AcctSessionTime, NAME_SESSION_TIME)?,
            input_octets: u32_attr(packet, AttributeType::AcctInputOctets, NAME_IN_OCTETS)?
                .map(|low| combine_gigawords(input_high, low)),
            output_octets: u32_attr(packet, AttributeType::AcctOutputOctets, NAME_OUT_OCTETS)?
                .map(|low| combine_gigawords(output_high, low)),
            input_packets: u32_attr(packet, AttributeType::AcctInputPackets, NAME_IN_PACKETS)?
                .map(u64::from),
            output_packets: u32_attr(packet, AttributeType::AcctOutputPackets, NAME_OUT_PACKETS)?
                .map(u64::from),
            terminate_cause: u32_attr(
                packet,
                AttributeType::AcctTerminateCause,
                NAME_TERMINATE_CAUSE,
            )?,
            framed_ip: u32_attr(packet, AttributeType::FramedIpAddress, NAME_FRAMED_IP)?
                .map(|v| IpAddr::from(v.to_be_bytes())),
        })
    }
}

const NAME_SESSION_TIME: &str = "Acct-Session-Time";
const NAME_IN_OCTETS: &str = "Acct-Input-Octets";
const NAME_OUT_OCTETS: &str = "Acct-Output-Octets";
const NAME_IN_PACKETS: &str = "Acct-Input-Packets";
const NAME_OUT_PACKETS: &str = "Acct-Output-Packets";
const NAME_TERMINATE_CAUSE: &str = "Acct-Terminate-Cause";
const NAME_IN_GIGA: &str = "Acct-Input-Gigawords";
const NAME_OUT_GIGA: &str = "Acct-Output-Gigawords";
const NAME_FRAMED_IP: &str = "Framed-IP-Address";

/// RFC 2869 §5.1/§5.2: Gigawords counts how many times the 32-bit octet
/// counter wrapped, so the total is `(high << 32) | low`.
fn combine_gigawords(high: Option<u32>, low: u32) -> u64 {
    (u64::from(high.unwrap_or(0)) << 32) | u64::from(low)
}

/// The first attribute of `kind` as a 32-bit integer.
///
/// RFC 2866 §5 (and RFC 2869 §5.1-5.2, RFC 2865 §5.8): these attributes
/// are exactly 4 octets. Any other length is refused instead of being read
/// from a prefix, so a 3- or 5-octet value is never recorded.
fn u32_attr(
    packet: &Packet,
    kind: AttributeType,
    name: &'static str,
) -> Result<Option<u32>, AccountingError> {
    let Some(attr) = packet.find_attribute(kind as u8) else {
        return Ok(None);
    };
    let bytes: [u8; 4] =
        attr.value
            .as_slice()
            .try_into()
            .map_err(|_| AccountingError::InvalidAttributeValue {
                attribute: name,
                reason: "must be 4 octets".to_string(),
            })?;
    Ok(Some(u32::from_be_bytes(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::{Attribute, Code};

    fn packet_with(attrs: &[(AttributeType, Vec<u8>)]) -> Packet {
        let mut packet = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
        for (kind, value) in attrs {
            packet.add_attribute(Attribute::new(*kind as u8, value.clone()).unwrap());
        }
        packet
    }

    /// Known answer: low 0x000003E8 (1000), high 1 -> 2^32 + 1000.
    #[test]
    fn gigawords_combine() {
        let packet = packet_with(&[
            (AttributeType::AcctInputOctets, vec![0, 0, 0x03, 0xE8]),
            (AttributeType::AcctInputGigawords, vec![0, 0, 0, 1]),
            (AttributeType::AcctOutputOctets, vec![0, 0, 0x03, 0xE8]),
        ]);
        let fields = AcctFields::from_packet(&packet).unwrap();
        assert_eq!(fields.input_octets, Some(4_294_968_296));
        // High absent: the low word only.
        assert_eq!(fields.output_octets, Some(1000));
    }

    #[test]
    fn counter_with_3_or_5_octets_is_refused() {
        let kinds = [
            (AttributeType::AcctSessionTime, NAME_SESSION_TIME),
            (AttributeType::AcctInputOctets, NAME_IN_OCTETS),
            (AttributeType::AcctOutputOctets, NAME_OUT_OCTETS),
            (AttributeType::AcctInputPackets, NAME_IN_PACKETS),
            (AttributeType::AcctOutputPackets, NAME_OUT_PACKETS),
            (AttributeType::AcctTerminateCause, NAME_TERMINATE_CAUSE),
            (AttributeType::AcctInputGigawords, NAME_IN_GIGA),
            (AttributeType::AcctOutputGigawords, NAME_OUT_GIGA),
            (AttributeType::FramedIpAddress, NAME_FRAMED_IP),
        ];
        for (kind, name) in kinds {
            for value in [vec![0xAB, 0xCD, 0xEF], vec![0xAB, 0xCD, 0xEF, 0x12, 0x34]] {
                let err = AcctFields::from_packet(&packet_with(&[(kind, value)])).unwrap_err();
                match &err {
                    AccountingError::InvalidAttributeValue { attribute, reason } => {
                        assert_eq!(*attribute, name);
                        assert_eq!(reason, "must be 4 octets");
                    }
                    other => panic!("{name}: unexpected {other}"),
                }
                let shown = err.to_string().to_lowercase();
                assert!(
                    !shown.contains("abcdef") && !shown.contains("171"),
                    "{shown}"
                );
            }
        }
    }

    #[test]
    fn absent_counters_are_none() {
        let fields = AcctFields::from_packet(&packet_with(&[])).unwrap();
        assert_eq!(fields, AcctFields::default());
    }

    #[test]
    fn every_field_is_read() {
        let packet = packet_with(&[
            (AttributeType::AcctSessionTime, vec![0, 0, 0, 30]),
            (AttributeType::AcctInputPackets, vec![0, 0, 0, 5]),
            (AttributeType::AcctOutputPackets, vec![0, 0, 0, 6]),
            (AttributeType::AcctTerminateCause, vec![0, 0, 0, 1]),
            (AttributeType::FramedIpAddress, vec![192, 0, 2, 10]),
            (AttributeType::AcctOutputOctets, vec![0, 0, 0x07, 0xD0]),
            (AttributeType::AcctOutputGigawords, vec![0, 0, 0, 2]),
        ]);
        let fields = AcctFields::from_packet(&packet).unwrap();
        assert_eq!(fields.session_time, Some(30));
        assert_eq!(fields.input_packets, Some(5));
        assert_eq!(fields.output_packets, Some(6));
        assert_eq!(fields.terminate_cause, Some(1));
        assert_eq!(fields.framed_ip, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(fields.output_octets, Some((2u64 << 32) | 2000));
        assert_eq!(fields.input_octets, None);
    }
}
