//! The proxy's own RADIUS Identifiers on its upstream hop.
//!
//! A home server tells requests apart by source address, source port and
//! Identifier (RFC 2865 §3), and one TCP connection carries at most 256
//! requests in flight (RFC 6613 §2.6.5). The proxy multiplexes many NASes
//! onto one socket or connection, so it cannot forward their Identifiers: two
//! NASes using the same one would collide. RFC 2865 §2.3 step 2 lets the
//! forwarding server set "the Identifier as needed"; this module hands out
//! one that no other request in flight on the same path holds.
//!
//! An [`IdentifierSpace`] is the 256 values of one path: the shared UDP
//! socket towards one home server address, or one RadSec link. An
//! [`IdentifierLease`] is one value held by one request. It lives in the
//! request's proxy cache entry, so a retransmission keeps its Identifier, and
//! it is given back when the last copy of the entry is dropped, whichever way
//! the request ended (reply, Access-Reject after the retries, expiry).
//! When every value is held, [`IdentifierSpace::allocate`] returns `None` and
//! the request is not forwarded.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Identifier reserved for Status-Server on a RadSec connection (RFC 6613
/// §2.6.5 SHOULD), so that the watchdog can always be sent.
pub const STATUS_SERVER_IDENTIFIER: u8 = 0;

/// How long an Identifier written on a RadSec connection stays unusable after
/// its request was given up without a reply. The home server may still be
/// working on that request, so RFC 6613 §2.6.5 counts it as in flight. A
/// frame with that Identifier or a new connection ends the wait early.
pub const UNANSWERED_QUARANTINE: Duration = Duration::from_secs(60);

/// The Identifiers of each UDP home server address. A server listed in two
/// pools is two `HomeServer`s, but it sees one client address and port, so
/// both must draw from one space.
#[derive(Default)]
pub struct UdpIdentifiers(HashMap<SocketAddr, Arc<IdentifierSpace>>);

impl UdpIdentifiers {
    /// The space for `address`, where an IPv4-mapped IPv6 address is the IPv4
    /// one.
    pub fn for_address(&mut self, address: SocketAddr) -> Arc<IdentifierSpace> {
        let key = SocketAddr::new(address.ip().to_canonical(), address.port());
        Arc::clone(self.0.entry(key).or_insert_with(IdentifierSpace::udp))
    }
}

/// State of one Identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Free,
    /// Held by an [`IdentifierLease`].
    Leased,
    /// Given up without a reply; free again at this time.
    Quarantined(Instant),
}

struct State {
    slots: [Slot; 256],
    /// Where the next search starts, so a released Identifier is reused as
    /// late as possible.
    next: u8,
    /// Counts connections; a request written on an earlier one is not in
    /// flight on this one.
    epoch: u64,
}

/// The Identifiers of one upstream path. See the module documentation.
pub struct IdentifierSpace {
    state: Mutex<State>,
    reserved: Option<u8>,
    quarantine: Duration,
}

impl IdentifierSpace {
    /// For the UDP socket towards one home server: all 256 values. Nothing is
    /// quarantined: a late reply carries its own Proxy-State and is discarded.
    pub fn udp() -> Arc<Self> {
        Self::with(None, Duration::ZERO)
    }

    /// For a RadSec link: 1 to 255, with [`STATUS_SERVER_IDENTIFIER`] reserved
    /// for the watchdog.
    pub fn radsec() -> Arc<Self> {
        Self::with(Some(STATUS_SERVER_IDENTIFIER), UNANSWERED_QUARANTINE)
    }

    pub(crate) fn with(reserved: Option<u8>, quarantine: Duration) -> Arc<Self> {
        Arc::new(IdentifierSpace {
            state: Mutex::new(State {
                slots: [Slot::Free; 256],
                next: 0,
                epoch: 1,
            }),
            reserved,
            quarantine,
        })
    }

    /// Every update leaves the state valid, so a poisoned lock is usable.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn usable(&self, identifier: u8, slot: Slot, now: Instant) -> bool {
        Some(identifier) != self.reserved
            && match slot {
                Slot::Free => true,
                Slot::Leased => false,
                Slot::Quarantined(until) => now >= until,
            }
    }

    /// Take an Identifier no request in flight holds, or `None` when there is
    /// none. The caller must then not forward the request.
    pub fn allocate(self: &Arc<Self>) -> Option<Arc<IdentifierLease>> {
        let now = Instant::now();
        let mut state = self.lock();
        let start = state.next;
        let identifier = (0..=u8::MAX)
            .map(|offset| start.wrapping_add(offset))
            .find(|id| self.usable(*id, state.slots[usize::from(*id)], now))?;
        state.slots[usize::from(identifier)] = Slot::Leased;
        state.next = identifier.wrapping_add(1);
        drop(state);
        Some(Arc::new(IdentifierLease {
            space: Arc::clone(self),
            identifier,
            sent_in: Mutex::new(None),
        }))
    }

    /// How many Identifiers [`Self::allocate`] could hand out now.
    pub fn available(&self) -> usize {
        let now = Instant::now();
        let state = self.lock();
        (0..=u8::MAX)
            .filter(|id| self.usable(*id, state.slots[usize::from(*id)], now))
            .count()
    }

    /// A frame with this Identifier arrived on the connection. If its request
    /// was already given up, the Identifier is free again. One that is leased
    /// stays leased: the frame may be a late reply to an earlier request, and
    /// only the handler can tell, by verifying it.
    pub fn frame_received(&self, identifier: u8) {
        let slot = &mut self.lock().slots[usize::from(identifier)];
        if matches!(slot, Slot::Quarantined(_)) {
            *slot = Slot::Free;
        }
    }

    /// A new connection replaced the old one: nothing given up earlier is in
    /// flight on it. Leases stay, because their requests are still waiting
    /// and will be resent on the new connection under the same Identifier.
    pub fn new_connection(&self) {
        let mut state = self.lock();
        state.epoch += 1;
        for slot in &mut state.slots {
            if matches!(slot, Slot::Quarantined(_)) {
                *slot = Slot::Free;
            }
        }
    }
}

/// One Identifier held by one forwarded request. Dropping it gives the
/// Identifier back.
pub struct IdentifierLease {
    space: Arc<IdentifierSpace>,
    identifier: u8,
    /// Connection epoch the request was last written in and not answered.
    sent_in: Mutex<Option<u64>>,
}

impl IdentifierLease {
    /// The Identifier to put in the forwarded request.
    pub fn identifier(&self) -> u8 {
        self.identifier
    }

    fn set_sent_in(&self, epoch: Option<u64>) {
        *self.sent_in.lock().unwrap_or_else(PoisonError::into_inner) = epoch;
    }

    /// The request is about to be written. Called before the write, because
    /// the reply can be handled before the write call returns. A reconnect
    /// between this call and the write makes the request count as written on
    /// the old connection, so its Identifier is not quarantined; the home
    /// server then sees it reused early at worst.
    pub fn mark_sent(&self) {
        let epoch = self.space.lock().epoch;
        self.set_sent_in(Some(epoch));
    }

    /// Nothing is in flight under this Identifier: a verified reply arrived,
    /// or the write failed.
    pub fn mark_settled(&self) {
        self.set_sent_in(None);
    }
}

impl Drop for IdentifierLease {
    fn drop(&mut self) {
        let sent_in = *self
            .sent_in
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let mut state = self.space.lock();
        let unanswered = sent_in == Some(state.epoch) && !self.space.quarantine.is_zero();
        state.slots[usize::from(self.identifier)] = if unanswered {
            Slot::Quarantined(Instant::now() + self.space.quarantine)
        } else {
            Slot::Free
        };
    }
}

impl std::fmt::Debug for IdentifierLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentifierLease")
            .field("identifier", &self.identifier)
            .finish_non_exhaustive()
    }
}

/// A lease on `identifier` in a UDP space of its own, for cache entries built
/// by tests.
#[cfg(test)]
pub(crate) fn test_lease(identifier: u8) -> Arc<IdentifierLease> {
    let space = IdentifierSpace::udp();
    std::iter::from_fn(|| space.allocate())
        .find(|lease| lease.identifier() == identifier)
        .expect("a new space has every Identifier")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn take(space: &Arc<IdentifierSpace>, count: usize) -> Vec<Arc<IdentifierLease>> {
        (0..count)
            .map(|_| space.allocate().expect("an Identifier is free"))
            .collect()
    }

    #[test]
    fn udp_space_hands_out_all_256_values_once_then_none() {
        let space = IdentifierSpace::udp();
        let leases = take(&space, 256);
        let distinct: HashSet<u8> = leases.iter().map(|l| l.identifier()).collect();
        assert_eq!(distinct.len(), 256);
        assert!(space.allocate().is_none(), "exhausted");
        assert_eq!(space.available(), 0);
    }

    /// RFC 6613 §2.6.5: Identifier 0 is for Status-Server only.
    #[test]
    fn radsec_space_never_hands_out_the_status_server_identifier() {
        let space = IdentifierSpace::radsec();
        let leases = take(&space, 255);
        assert!(
            leases
                .iter()
                .all(|l| l.identifier() != STATUS_SERVER_IDENTIFIER)
        );
        assert!(space.allocate().is_none(), "0 stays reserved");
    }

    #[test]
    fn a_dropped_lease_is_reused_only_after_the_others() {
        let space = IdentifierSpace::udp();
        let first = space.allocate().unwrap();
        let released = first.identifier();
        first.mark_sent();
        drop(first);
        let rest = take(&space, 255);
        assert!(rest.iter().all(|l| l.identifier() != released));
        assert_eq!(space.allocate().unwrap().identifier(), released);
    }

    #[test]
    fn a_lease_is_held_until_its_last_clone_is_dropped() {
        let space = IdentifierSpace::udp();
        let lease = space.allocate().unwrap();
        let copy = Arc::clone(&lease);
        drop(lease);
        assert_eq!(space.available(), 255);
        drop(copy);
        assert_eq!(space.available(), 256);
    }

    #[test]
    fn an_unanswered_identifier_is_quarantined_until_the_time_is_up() {
        let space = IdentifierSpace::with(None, Duration::from_millis(50));
        let lease = space.allocate().unwrap();
        lease.mark_sent();
        drop(lease);
        assert_eq!(space.available(), 255);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(space.available(), 256);
    }

    #[test]
    fn an_answered_or_never_sent_identifier_is_free_at_once() {
        let space = IdentifierSpace::radsec();
        drop(space.allocate().unwrap());
        assert_eq!(space.available(), 255, "never sent");
        let lease = space.allocate().unwrap();
        lease.mark_sent();
        lease.mark_settled();
        drop(lease);
        assert_eq!(space.available(), 255, "answered");
    }

    #[test]
    fn a_late_frame_ends_the_quarantine_but_not_a_lease() {
        let space = IdentifierSpace::radsec();
        let lease = space.allocate().unwrap();
        let id = lease.identifier();
        lease.mark_sent();
        space.frame_received(id);
        assert_eq!(space.available(), 254, "still leased");
        drop(lease);
        assert_eq!(space.available(), 254, "quarantined");
        space.frame_received(id);
        assert_eq!(space.available(), 255);
    }

    #[test]
    fn a_new_connection_frees_quarantined_identifiers_and_keeps_leases() {
        let space = IdentifierSpace::radsec();
        let (given_up, waiting) = (space.allocate().unwrap(), space.allocate().unwrap());
        given_up.mark_sent();
        waiting.mark_sent();
        drop(given_up);
        assert_eq!(space.available(), 253);
        space.new_connection();
        assert_eq!(space.available(), 254, "the waiting request keeps its own");
        // Last written on the old connection: not in flight on this one.
        drop(waiting);
        assert_eq!(space.available(), 255);
    }
}
