//! RFC 3579 rules for the EAP side of an Access-Accept, Access-Challenge or
//! Access-Reject.

use radius_proto::attributes::{Attribute, AttributeType};
use radius_proto::eap::{EapCode, EapPacket, EapType};
use radius_proto::{Packet, PacketError};
use tracing::debug;

/// Whether `packet` has an EAP-Message attribute, an empty one (EAP-Start,
/// RFC 3579 §2.1) included.
pub(crate) fn has_eap_message(packet: &Packet) -> bool {
    packet
        .find_attribute(AttributeType::EapMessage as u8)
        .is_some()
}

/// The EAP packet of a request: its EAP-Message attributes joined in order
/// (RFC 3579 §3.1). `None` if it has none; empty if all of them are.
pub(crate) fn eap_message(request: &Packet) -> Option<Vec<u8>> {
    let parts = request.find_all_attributes(AttributeType::EapMessage as u8);
    (!parts.is_empty()).then(|| parts.iter().flat_map(|a| &a.value).copied().collect())
}

/// The EAP-Message of an Access-Reject for `request`.
///
/// RFC 3579 §2.6.3, §2.2: EAP-Failure, also when the peer's packet is
/// malformed, so that the supplicant ends the method instead of waiting for a
/// timeout. RFC 3579 §2.6.2: an EAP-Request (role reversal) gets an
/// EAP-Response/Nak offering no method instead. The Identifier is that of the
/// peer's packet (RFC 3748 §4.2). `None` if the request has no EAP-Message, or
/// one too short to have an Identifier: a made-up one would match nothing.
pub(crate) fn reject_eap_message(request: &Packet) -> Result<Option<Attribute>, PacketError> {
    let eap = eap_message(request).unwrap_or_default();
    let &[code, identifier, ..] = eap.as_slice() else {
        return Ok(None);
    };
    let answer = if code == EapCode::Request.as_u8() {
        EapPacket::new(EapCode::Response, identifier, Some(EapType::Nak), vec![0])
    } else {
        EapPacket::failure(identifier)
    };
    Attribute::new(AttributeType::EapMessage as u8, answer.to_bytes()).map(Some)
}

/// RFC 3579 §2.6.5: Reply-Message MUST NOT be in a RADIUS message that carries
/// EAP-Message. Call this before the reply is signed.
///
/// `eap_request` says that this server answers an EAP request itself. The text
/// is then removed even if the reply has no EAP-Message (one without an
/// Identifier to answer): the section allows text in an EAP conversation only
/// as an EAP Notification, and names the confusion a NAS causes that turns the
/// Reply-Message of such an Accept or Reject into one.
pub(crate) fn remove_reply_message(response: &mut Packet, eap_request: bool) {
    if !eap_request && !has_eap_message(response) {
        return;
    }
    let before = response.attributes.len();
    response
        .attributes
        .retain(|a| a.attr_type != AttributeType::ReplyMessage as u8);
    let removed = before - response.attributes.len();
    if removed > 0 {
        debug!(
            request_id = response.identifier,
            code = ?response.code,
            removed,
            "Reply-Message left out of the reply to an EAP login (RFC 3579 §2.6.5)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::Code;

    fn packet(attributes: &[(AttributeType, &[u8])]) -> Packet {
        let mut p = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        for (ty, value) in attributes {
            p.add_attribute(Attribute::new(*ty as u8, value.to_vec()).unwrap());
        }
        p
    }

    fn answer(parts: &[&[u8]]) -> Option<Vec<u8>> {
        let parts: Vec<_> = parts
            .iter()
            .map(|p| (AttributeType::EapMessage, *p))
            .collect();
        reject_eap_message(&packet(&parts)).unwrap().map(|a| {
            assert_eq!(a.attr_type, 79);
            a.value
        })
    }

    /// RFC 3579 §3.1: the attributes form one packet, wherever it is split.
    #[test]
    fn identifier_comes_from_the_joined_eap_message() {
        let response = [2, 0x2a, 0, 6, 1, b'a'];
        let request = [1, 0x2a, 0, 5, 1];
        for split in 0..=response.len() {
            let (first, second) = response.split_at(split);
            assert_eq!(answer(&[first, second]), Some(vec![4, 0x2a, 0, 4]));
        }
        for split in 0..=request.len() {
            let (first, second) = request.split_at(split);
            // Code 2, length 6, type 3 (Nak), no method (RFC 3748 §5.3.1).
            assert_eq!(answer(&[first, second]), Some(vec![2, 0x2a, 0, 6, 3, 0]));
        }
        assert_eq!(
            answer(&[&[2], &[], &[7], &[0, 6, 1, b'a']]),
            Some(vec![4, 7, 0, 4])
        );
    }

    #[test]
    fn eap_message_without_an_identifier_gets_no_answer() {
        assert_eq!(answer(&[]), None);
        assert_eq!(answer(&[&[]]), None);
        assert_eq!(answer(&[&[], &[]]), None);
        assert_eq!(answer(&[&[2]]), None);
        assert_eq!(answer(&[&[], &[1], &[]]), None);
    }

    /// The Identifier octet is there even if what follows it is not valid.
    #[test]
    fn malformed_eap_message_gets_a_failure_with_its_own_identifier() {
        let malformed: [&[u8]; 6] = [
            &[2, 9],
            &[2, 9, 0],
            // Length below 4, and beyond the end.
            &[2, 9, 0, 0],
            &[2, 9, 0xff, 0xff, 1],
            // Codes 0 and 255.
            &[0, 9, 0, 4],
            &[255, 9, 0, 4],
        ];
        for eap in malformed {
            assert_eq!(answer(&[eap]), Some(vec![4, 9, 0, 4]), "{eap:?}");
        }
    }

    #[test]
    fn reply_message_is_removed_only_for_eap() {
        use AttributeType::{Class, EapMessage, ReplyMessage};
        let types = |attributes: &[(AttributeType, &[u8])], eap_request| {
            let mut p = packet(attributes);
            remove_reply_message(&mut p, eap_request);
            p.attributes.iter().map(|a| a.attr_type).collect::<Vec<_>>()
        };
        let text: (_, &[u8]) = (ReplyMessage, b"m");
        let class: (_, &[u8]) = (Class, b"c");
        let eap: (_, &[u8]) = (EapMessage, &[4, 1, 0, 4]);

        assert_eq!(types(&[text, class, text], false), [18, 25, 18]);
        assert_eq!(types(&[text, class, text], true), [25]);
        // Before and after the EAP-Message, and beside an empty one.
        assert_eq!(types(&[text, eap, class, text], false), [79, 25]);
        assert_eq!(types(&[text, (EapMessage, &[])], false), [79]);
    }
}
