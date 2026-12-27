//! Which home server holds which conversation.
//!
//! An Access-Challenge with a State starts or continues a conversation (EAP, a
//! one-time code). RFC 2865 §5.24: the State goes back to the server that sent
//! it. Another server normally does not know it. The proxy must not change the
//! State (§2.3), so it remembers who sent it, and
//! [`HomeServerPool::select_server_for`](crate::proxy::HomeServerPool::select_server_for)
//! sends the next request of the conversation there. RFC 6613 §2.6.6 asks for
//! the same between the connections of one client (SHOULD).
//!
//! A State from an Access-Accept (Termination-Action), a CoA-Request or a
//! Disconnect-Request is not remembered: it can come back after days.
//!
//! The memory is a help and not a security decision. It is lost at a restart
//! and not shared with other proxies; a request whose State is not in it is
//! routed like a new one.

use crate::proxy::home_server::HomeServer;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tracing::warn;

/// Most Access-Challenges remembered at a time. The oldest makes room.
pub(crate) const MAX_CONVERSATIONS: usize = 32_768;

/// How long after its Access-Challenge a conversation is remembered: enough
/// for a one-time code that a person types.
pub(crate) const CONVERSATION_TTL: Duration = Duration::from_secs(300);

/// Shortest time between two warnings that the memory is full.
const WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The NAS's address without the port, which it may change from one request to
/// the next (RFC 2865 §2.5), and the State.
#[derive(PartialEq, Eq, Hash)]
struct Key {
    client: IpAddr,
    state: Box<[u8]>,
}

impl Key {
    fn new(client: IpAddr, state: &[u8]) -> Self {
        Key {
            client: client.to_canonical(),
            state: state.into(),
        }
    }
}

struct Conversation {
    server: Arc<HomeServer>,
    expires: Instant,
    /// The insertion this value is from. A State that is used again has older
    /// items in the queue, which must not remove it.
    sequence: u64,
}

#[derive(Default)]
struct Memory {
    conversations: HashMap<Arc<Key>, Conversation>,
    /// Every insertion, oldest first, so also the first to expire. Each key of
    /// the map is in here, so the limit on this length holds for both.
    order: VecDeque<(Arc<Key>, u64)>,
    next_sequence: u64,
    /// Conversations that made room before they expired, since `warned_at`.
    forgotten: u64,
    warned_at: Option<Instant>,
}

impl Memory {
    /// Remove what has expired or was replaced from the front of the queue,
    /// and then the oldest until fewer than `max` are left.
    fn make_room(&mut self, max: usize, now: Instant) {
        // Every pass removes an item or ends the loop.
        while let Some((key, sequence)) = self.order.front() {
            let current = self
                .conversations
                .get(key)
                .filter(|conversation| conversation.sequence == *sequence);
            let alive = current.is_some_and(|conversation| now < conversation.expires);
            if alive && self.order.len() < max {
                return;
            }
            if alive {
                self.forgotten = self.forgotten.saturating_add(1);
            }
            if current.is_some() {
                self.conversations.remove(key);
            }
            self.order.pop_front();
        }
    }

    /// How many conversations were forgotten too early since the last warning,
    /// if another one is due.
    fn take_forgotten(&mut self, now: Instant) -> Option<u64> {
        let quiet = self
            .warned_at
            .is_some_and(|at| now.saturating_duration_since(at) < WARNING_INTERVAL);
        if quiet || self.forgotten == 0 {
            return None;
        }
        self.warned_at = Some(now);
        Some(std::mem::take(&mut self.forgotten))
    }
}

/// The home servers of the conversations in progress, by NAS and State.
///
/// It has no `Debug`: a State names a session and is never logged.
pub(crate) struct Conversations {
    memory: Mutex<Memory>,
    max: usize,
    ttl: Duration,
}

impl Default for Conversations {
    fn default() -> Self {
        Self::with(MAX_CONVERSATIONS, CONVERSATION_TTL)
    }
}

impl Conversations {
    fn with(max: usize, ttl: Duration) -> Self {
        Conversations {
            memory: Mutex::default(),
            max,
            ttl,
        }
    }

    /// A poisoned lock is usable: at worst a conversation is forgotten.
    fn lock(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `server` sent `client` an Access-Challenge with this State. Only for a
    /// reply that was verified. An empty State names no conversation.
    pub fn remember(&self, client: IpAddr, state: &[u8], server: &Arc<HomeServer>) {
        if state.is_empty() {
            return;
        }
        let key = Arc::new(Key::new(client, state));
        let mut memory = self.lock();
        // Read under the lock, so that the queue is in the order of expiry.
        let now = Instant::now();
        memory.make_room(self.max, now);
        let sequence = memory.next_sequence;
        memory.next_sequence = sequence.wrapping_add(1);
        // Removed first, so that map and queue share the new key.
        memory.conversations.remove(&key);
        memory.conversations.insert(
            Arc::clone(&key),
            Conversation {
                server: Arc::clone(server),
                expires: now + self.ttl,
                sequence,
            },
        );
        memory.order.push_back((key, sequence));
        let forgotten = memory.take_forgotten(now);
        drop(memory);
        if let Some(forgotten) = forgotten {
            warn!(
                forgotten,
                max = self.max,
                "Conversation memory full, oldest conversations forgotten; the next request of one \
                 that is still in progress can go to another home server"
            );
        }
    }

    /// The home server that sent `client` this State, if it is remembered.
    pub fn server_for(&self, client: IpAddr, state: &[u8]) -> Option<Arc<HomeServer>> {
        let key = Key::new(client, state);
        let memory = self.lock();
        memory
            .conversations
            .get(&key)
            .filter(|conversation| Instant::now() < conversation.expires)
            .map(|conversation| Arc::clone(&conversation.server))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::home_server::HomeServerConfig;

    fn server(port: u16) -> Arc<HomeServer> {
        let secret = format!("home-{:016x}", rand::random::<u64>());
        let config = HomeServerConfig::udp(format!("127.0.0.1:{port}"), secret);
        Arc::new(HomeServer::new(config).unwrap())
    }

    fn client(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    impl Conversations {
        fn finds(&self, client: IpAddr, state: &[u8], server: &Arc<HomeServer>) -> bool {
            self.server_for(client, state)
                .is_some_and(|found| Arc::ptr_eq(&found, server))
        }

        /// (conversations, queue items)
        fn sizes(&self) -> (usize, usize) {
            let memory = self.lock();
            (memory.conversations.len(), memory.order.len())
        }
    }

    #[test]
    fn a_state_is_found_for_its_client_only() {
        let memory = Conversations::default();
        let (a, b) = (server(1), server(2));
        memory.remember(client(1), &[1; 16], &a);
        memory.remember(client(2), &[1; 16], &b);
        assert!(memory.finds(client(1), &[1; 16], &a));
        assert!(memory.finds(client(2), &[1; 16], &b), "same State");
        assert!(memory.server_for(client(3), &[1; 16]).is_none());
        assert!(memory.server_for(client(1), &[1; 15]).is_none());
        // A dual-stack socket shows an IPv4 NAS as an IPv4-mapped address.
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert!(memory.finds(mapped, &[1; 16], &a));
    }

    #[test]
    fn an_empty_state_is_not_remembered() {
        let memory = Conversations::default();
        memory.remember(client(1), &[], &server(1));
        assert!(memory.server_for(client(1), &[]).is_none());
        assert_eq!(memory.sizes(), (0, 0));
    }

    #[test]
    fn an_expired_conversation_is_not_found_and_makes_room() {
        let memory = Conversations::with(8, Duration::from_millis(20));
        let a = server(1);
        for state in 0..8 {
            memory.remember(client(1), &[state], &a);
        }
        std::thread::sleep(Duration::from_millis(30));
        assert!(memory.server_for(client(1), &[7]).is_none());
        memory.remember(client(1), &[8], &a);
        assert_eq!(memory.sizes(), (1, 1));
    }

    #[test]
    fn a_full_memory_forgets_the_oldest() {
        let memory = Conversations::with(3, CONVERSATION_TTL);
        let a = server(1);
        for state in 0..10 {
            memory.remember(client(1), &[state], &a);
            let kept = usize::from(state + 1).min(3);
            assert_eq!(memory.sizes(), (kept, kept));
        }
        assert!(memory.server_for(client(1), &[6]).is_none());
        for state in 7..10 {
            assert!(memory.finds(client(1), &[state], &a));
        }
    }

    /// One warning a minute, with a count and nothing from a packet. Expired
    /// and refreshed conversations do not count.
    #[test]
    fn forgetting_a_live_conversation_is_logged_once_a_minute() {
        use crate::log_escape::test_support::{capture_logs, lines_with};
        let state = |n: u8| format!("{n:02x}-{:016x}", rand::random::<u64>());
        let memory = Conversations::with(2, CONVERSATION_TTL);
        let a = server(1);
        let refreshed = state(0);
        let ((), log) = capture_logs(|| {
            for _ in 0..3 {
                memory.remember(client(1), refreshed.as_bytes(), &a);
            }
        });
        assert!(log.is_empty(), "only refreshed");

        let states: Vec<_> = (1..=9).map(state).collect();
        let fill = || {
            for state in &states {
                memory.remember(client(1), state.as_bytes(), &a);
            }
        };
        let ((), log) = capture_logs(fill);
        assert_eq!(lines_with(&log, "WARN").len(), 1);
        assert!(log.contains("forgotten=1 "), "count");
        let ((), quiet) = capture_logs(fill);
        assert!(quiet.is_empty(), "within the minute");
        memory.lock().warned_at = Instant::now().checked_sub(WARNING_INTERVAL);
        let ((), later) = capture_logs(|| memory.remember(client(1), b"x", &a));
        assert_eq!(lines_with(&later, "WARN").len(), 1);
        for line in [&log, &later] {
            assert!(!line.contains("192.0.2."), "address in the log");
            assert!(states.iter().all(|s| !line.contains(s)), "State in the log");
        }

        let expiring = Conversations::with(2, Duration::ZERO);
        let ((), log) = capture_logs(|| {
            for state in &states {
                expiring.remember(client(1), state.as_bytes(), &a);
            }
        });
        assert!(log.is_empty(), "expired");
    }

    /// usg-radius keeps one State for a whole conversation. The last writer
    /// counts, and the older queue items do not remove its entry.
    #[test]
    fn a_state_used_again_is_refreshed() {
        let memory = Conversations::with(3, CONVERSATION_TTL);
        let (a, b) = (server(1), server(2));
        memory.remember(client(1), &[1], &a);
        memory.remember(client(1), &[2], &a);
        memory.remember(client(1), &[1], &b);
        assert_eq!(memory.sizes(), (2, 3));
        memory.remember(client(1), &[3], &a);
        assert!(memory.finds(client(1), &[1], &b), "refreshed");
        assert!(memory.finds(client(1), &[2], &a), "still the oldest");
        memory.remember(client(1), &[4], &a);
        assert!(memory.server_for(client(1), &[2]).is_none());
        assert!(memory.finds(client(1), &[1], &b));
        for _ in 0..100 {
            memory.remember(client(1), &[5], &a);
            assert!(memory.sizes().1 <= 3);
        }
        assert_eq!(memory.sizes().0, 1);
    }

    #[test]
    fn the_default_limit_holds() {
        let memory = Conversations::default();
        let a = server(1);
        for state in 0..MAX_CONVERSATIONS + 10 {
            memory.remember(client(1), &state.to_be_bytes(), &a);
        }
        assert_eq!(memory.sizes(), (MAX_CONVERSATIONS, MAX_CONVERSATIONS));
        assert!(
            memory
                .server_for(client(1), &9usize.to_be_bytes())
                .is_none()
        );
        assert!(memory.finds(client(1), &10usize.to_be_bytes(), &a));
    }
}
