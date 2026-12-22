//! Which NAS an Accounting-Request is about, and when its event happened.
//!
//! Both come from attributes the sender chooses. The NAS identity is
//! therefore only ever used together with the authenticated source address
//! ([`NasKey`]), and an Acct-Delay-Time only within a bound ([`EventTime`]).

use radius_proto::{AttributeType, Packet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};

/// The NAS of an accounting event: the packet's source address, which its
/// Request Authenticator proves (RFC 2866 §3), and within that the NAS the
/// sender names. A sender can only reach sessions of its own source address,
/// whatever it claims.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NasKey {
    /// Source address of the packet.
    pub source: IpAddr,
    /// [`claimed_nas`], or empty when the packet names no NAS.
    pub nas_id: String,
}

impl NasKey {
    pub(crate) fn from_packet(source: IpAddr, packet: &Packet) -> Self {
        NasKey {
            source,
            nas_id: claimed_nas(packet).unwrap_or_default(),
        }
    }

    /// The claimed identity for display and storage of an event.
    pub(crate) fn claimed(&self) -> Option<String> {
        (!self.nas_id.is_empty()).then(|| self.nas_id.clone())
    }
}

/// The NAS a packet names: NAS-IP-Address (RFC 2865 §5.4), else
/// NAS-IPv6-Address (RFC 3162 §2.1), else NAS-Identifier (RFC 2865 §5.32).
///
/// The prefix (`ip:`, `ipv6:`, `id:`) keeps an identifier that looks like an
/// address apart from the address. An address of the wrong length or
/// unspecified (0.0.0.0, `::`) names nothing and is skipped. An identifier
/// that is not UTF-8 or has a control character is written in hexadecimal
/// (`idhex:`), so that two identifiers never give one text and every text can
/// be stored in PostgreSQL.
fn claimed_nas(packet: &Packet) -> Option<String> {
    let value = |kind: AttributeType| {
        packet
            .find_attribute(kind as u8)
            .map(|attr| attr.value.as_slice())
    };
    let v4 = value(AttributeType::NasIpAddress)
        .and_then(|v| <[u8; 4]>::try_from(v).ok())
        .map(IpAddr::from);
    let v6 = value(AttributeType::NasIpv6Address)
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .map(|v| Ipv6Addr::from(v).to_canonical());
    for address in [v4, v6].into_iter().flatten() {
        if !address.is_unspecified() {
            let kind = if address.is_ipv4() { "ip" } else { "ipv6" };
            return Some(format!("{kind}:{address}"));
        }
    }
    let id = value(AttributeType::NasIdentifier).filter(|v| !v.is_empty())?;
    Some(match std::str::from_utf8(id) {
        Ok(text) if !text.chars().any(char::is_control) => format!("id:{text}"),
        _ => id.iter().fold(String::from("idhex:"), |mut text, octet| {
            // Writing to a String cannot fail.
            let _ = write!(text, "{octet:02x}");
            text
        }),
    })
}

/// Longest Acct-Delay-Time that is believed, in seconds (7 days). A NAS can
/// queue records through an outage; a longer delay is taken for a clock or
/// encoding fault.
pub(crate) const MAX_ACCT_DELAY: u32 = 7 * 86_400;

/// How far the event time of a delayed record can be from the true one: both
/// the arrival and the delay are whole seconds.
const ROUNDING: u64 = 1;

/// What Acct-Delay-Time (RFC 2866 §5.2) says about an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delay {
    /// Absent or 0: the event happened when it arrived.
    None,
    /// Sent this many seconds after the event, at most [`MAX_ACCT_DELAY`].
    Seconds(u32),
    /// Longer than [`MAX_ACCT_DELAY`], or not 4 octets: the time of the event
    /// is not known, only that it is not after the arrival.
    Unknown,
}

/// When an accounting event arrived and when it happened, in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EventTime {
    /// Arrival at this server.
    pub arrival: u64,
    /// Acct-Delay-Time as sent, whether it was believed or not.
    pub delay: Option<u32>,
    kind: Delay,
}

impl EventTime {
    /// The times of `packet`, arriving now.
    pub(crate) fn now(packet: &Packet) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::at(now, packet)
    }

    /// The times of `packet`, arriving at `arrival`.
    pub(crate) fn at(arrival: u64, packet: &Packet) -> Self {
        let sent = packet
            .find_attribute(AttributeType::AcctDelayTime as u8)
            .map(|attr| <[u8; 4]>::try_from(attr.value.as_slice()).map(u32::from_be_bytes));
        let (delay, kind) = match sent {
            None => (None, Delay::None),
            Some(Ok(0)) => (Some(0), Delay::None),
            Some(Ok(d)) if d <= MAX_ACCT_DELAY => (Some(d), Delay::Seconds(d)),
            Some(Ok(d)) => (Some(d), Delay::Unknown),
            Some(Err(_)) => (None, Delay::Unknown),
        };
        EventTime {
            arrival,
            delay,
            kind,
        }
    }

    /// When the event happened: arrival minus Acct-Delay-Time, or the
    /// arrival when the delay is absent or not believed.
    pub(crate) fn event(&self) -> u64 {
        match self.kind {
            Delay::Seconds(d) => self.arrival.saturating_sub(u64::from(d)),
            Delay::None | Delay::Unknown => self.arrival,
        }
    }

    /// Whether the packet has an Acct-Delay-Time that is not believed.
    pub(crate) fn is_unknown(&self) -> bool {
        self.kind == Delay::Unknown
    }

    /// Accounting-On ends the sessions that started at or before this time.
    ///
    /// Never one that started after it: a session of the same second, or
    /// within the rounding of a delayed record, is left alone. `None` when
    /// the time is not known: then nothing is closed.
    pub(crate) fn on_cutoff(&self) -> Option<u64> {
        let margin = match self.kind {
            Delay::None => ROUNDING,
            Delay::Seconds(_) => 2 * ROUNDING,
            Delay::Unknown => return None,
        };
        self.event().checked_sub(margin)
    }

    /// Accounting-Off ends the sessions that started at or before this time.
    /// No session starts between a NAS's Accounting-Off and its restart, so
    /// one of the same second started before it. `None` as in
    /// [`Self::on_cutoff`].
    pub(crate) fn off_cutoff(&self) -> Option<u64> {
        (!self.is_unknown()).then(|| self.event())
    }

    /// For a Start: it belongs to an already closed session with its id if
    /// that session ended at or after this time. `None` when the Start was
    /// not delayed: it then begins a new session.
    pub(crate) fn belongs_if_closed_since(&self) -> Option<u64> {
        match self.kind {
            Delay::None => None,
            Delay::Seconds(_) => Some(self.event().saturating_sub(ROUNDING)),
            Delay::Unknown => Some(self.arrival.saturating_sub(u64::from(MAX_ACCT_DELAY))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::{Attribute, Code};

    fn packet(attrs: &[(AttributeType, &[u8])]) -> Packet {
        let mut packet = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
        for (kind, value) in attrs {
            packet.add_attribute(Attribute::new(*kind as u8, value.to_vec()).unwrap());
        }
        packet
    }

    fn nas_id(attrs: &[(AttributeType, &[u8])]) -> String {
        NasKey::from_packet(IpAddr::from([192, 0, 2, 1]), &packet(attrs)).nas_id
    }

    #[test]
    fn nas_identity_precedence_and_form() {
        use AttributeType::{NasIdentifier, NasIpAddress, NasIpv6Address};
        let v6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mapped: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1];
        for (attrs, want) in [
            (&[][..], ""),
            (
                &[
                    (NasIdentifier, &b"ap-1"[..]),
                    (NasIpv6Address, &v6[..]),
                    (NasIpAddress, &[10, 0, 0, 1][..]),
                ][..],
                "ip:10.0.0.1",
            ),
            (
                &[(NasIdentifier, &b"ap-1"[..]), (NasIpv6Address, &v6[..])][..],
                "ipv6:2001:db8::1",
            ),
            (&[(NasIpv6Address, &mapped[..])][..], "ip:10.0.0.1"),
            (&[(NasIdentifier, &b"ap-1"[..])][..], "id:ap-1"),
            // An identifier that looks like an address is not that address.
            (&[(NasIdentifier, &b"10.0.0.1"[..])][..], "id:10.0.0.1"),
            // Unspecified and malformed addresses name nothing.
            (
                &[
                    (NasIpAddress, &[0, 0, 0, 0][..]),
                    (NasIdentifier, &b"ap-1"[..]),
                ][..],
                "id:ap-1",
            ),
            (
                &[
                    (NasIpAddress, &[10, 0, 0][..]),
                    (NasIpv6Address, &[0; 16][..]),
                ][..],
                "",
            ),
        ] {
            assert_eq!(nas_id(attrs), want);
        }
    }

    /// NUL, other controls and invalid UTF-8 are written in hexadecimal, so
    /// an identifier holding the text of another's encoding stays distinct.
    #[test]
    fn nas_identifier_text_is_unambiguous() {
        use AttributeType::NasIdentifier;
        assert_eq!(nas_id(&[(NasIdentifier, b"a\0b")]), "idhex:610062");
        assert_eq!(nas_id(&[(NasIdentifier, b"a\n")]), "idhex:610a");
        assert_eq!(nas_id(&[(NasIdentifier, &[0xff])]), "idhex:ff");
        assert_eq!(nas_id(&[(NasIdentifier, b"a\\u0000b")]), "id:a\\u0000b");
        assert_eq!(nas_id(&[(NasIdentifier, b"hex:ff")]), "id:hex:ff");
        let long = [0xffu8; 253];
        assert_eq!(nas_id(&[(NasIdentifier, &long)]).len(), 6 + 506);
    }

    fn at(delay: Option<&[u8]>) -> EventTime {
        let attrs: Vec<_> = delay
            .map(|d| (AttributeType::AcctDelayTime, d))
            .into_iter()
            .collect();
        EventTime::at(1_000_000, &packet(&attrs))
    }

    #[test]
    fn event_time_is_arrival_minus_delay_within_the_bound() {
        for absent in [at(None), at(Some(&[0, 0, 0, 0]))] {
            assert_eq!(absent.event(), 1_000_000);
            assert_eq!(absent.on_cutoff(), Some(999_999));
            assert_eq!(absent.off_cutoff(), Some(1_000_000));
            assert_eq!(absent.belongs_if_closed_since(), None);
        }
        let delayed = at(Some(&[0, 0, 0, 30]));
        assert_eq!((delayed.event(), delayed.delay), (999_970, Some(30)));
        assert_eq!(delayed.on_cutoff(), Some(999_968));
        assert_eq!(delayed.off_cutoff(), Some(999_970));
        assert_eq!(delayed.belongs_if_closed_since(), Some(999_969));
    }

    #[test]
    fn an_absurd_or_malformed_delay_closes_nothing() {
        let longest = at(Some(&MAX_ACCT_DELAY.to_be_bytes()));
        assert_eq!(longest.event(), 1_000_000 - u64::from(MAX_ACCT_DELAY));
        assert!(!longest.is_unknown());
        let over = (MAX_ACCT_DELAY + 1).to_be_bytes();
        for (value, sent) in [
            (&over[..], Some(MAX_ACCT_DELAY + 1)),
            (&[0xff; 4][..], Some(u32::MAX)),
            (&[0, 0, 5][..], None),
            (&[0, 0, 0, 0, 5][..], None),
        ] {
            let time = at(Some(value));
            assert!(time.is_unknown());
            assert_eq!((time.event(), time.delay), (1_000_000, sent));
            assert_eq!((time.on_cutoff(), time.off_cutoff()), (None, None));
            assert_eq!(
                time.belongs_if_closed_since(),
                Some(1_000_000 - u64::from(MAX_ACCT_DELAY))
            );
        }
    }

    /// A clock near the epoch does not underflow.
    #[test]
    fn event_time_does_not_underflow() {
        let p = packet(&[(AttributeType::AcctDelayTime, &[0, 0, 0, 30])]);
        let time = EventTime::at(5, &p);
        assert_eq!(time.event(), 0);
        assert_eq!(time.on_cutoff(), None);
        assert_eq!(time.belongs_if_closed_since(), Some(0));
    }
}
