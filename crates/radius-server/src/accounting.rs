//! RADIUS Accounting Handler and Session Management
//!
//! This module provides the trait and implementations for handling RADIUS
//! accounting requests and managing sessions.

use self::attrs::AcctFields;
use self::origin::{EventTime, NasKey};
use radius_proto::{AccountingError, Packet};
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Session information tracked by the accounting system
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Session {
    /// Unique session identifier (Acct-Session-Id)
    pub session_id: String,
    /// Username
    pub username: String,
    /// Source address of the NAS's packets (the RADIUS client)
    pub nas_ip: IpAddr,
    /// The NAS named in the packet: `ip:` NAS-IP-Address, `ipv6:`
    /// NAS-IPv6-Address, `id:` or `idhex:` NAS-Identifier. `None` when it
    /// named none, or for a PostgreSQL session older than this field.
    #[serde(default)]
    pub nas_id: Option<String>,
    /// User's IP address (Framed-IP-Address)
    pub framed_ip: Option<IpAddr>,
    /// Session start time (Unix timestamp): arrival of the Start minus its
    /// Acct-Delay-Time
    pub start_time: u64,
    /// Arrival of the last record of the session (Unix timestamp)
    pub last_update: u64,
    /// Input octets (bytes received)
    pub input_octets: u64,
    /// Output octets (bytes transmitted)
    pub output_octets: u64,
    /// Input packets
    pub input_packets: u64,
    /// Output packets
    pub output_packets: u64,
    /// Session time (seconds)
    pub session_time: u32,
    /// Termination cause (if stopped)
    pub terminate_cause: Option<u32>,
}

/// Result of processing an accounting request
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountingResult {
    /// Accounting request accepted
    Success,
    /// Accounting request rejected with reason
    Failure(String),
}

/// Trait for handling accounting requests
///
/// Implementations can store accounting data in various backends:
/// - In-memory (for testing/development)
/// - File-based logs
/// - Databases (PostgreSQL, MySQL)
/// - External systems
pub trait AccountingHandler: Send + Sync {
    /// Handle an accounting Start request
    ///
    /// Called when a new session begins
    fn handle_start(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>>;

    /// Handle an accounting Stop request
    ///
    /// Called when a session ends
    fn handle_stop(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>>;

    /// Handle an accounting Interim-Update request
    ///
    /// Called periodically during an active session
    fn handle_interim_update(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>>;

    /// Handle an Accounting-On request
    ///
    /// Called when NAS starts up and is ready to accept requests
    fn handle_accounting_on(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>>;

    /// Handle an Accounting-Off request
    ///
    /// Called when NAS is shutting down
    fn handle_accounting_off(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>>;

    /// Get active sessions (optional, for monitoring)
    fn get_active_sessions(&self) -> Pin<Box<dyn Future<Output = Vec<Session>> + Send + '_>> {
        Box::pin(async { Vec::new() })
    }

    /// Get session by ID (optional, for queries). The id is unique per NAS
    /// only: of several sessions with it, the latest started is returned.
    fn get_session(
        &self,
        _session_id: &str,
    ) -> Pin<Box<dyn Future<Output = Option<Session>> + Send + '_>> {
        Box::pin(async { None })
    }
}

/// NAS and Acct-Session-Id: the id alone is unique per NAS only.
type SessionKey = (NasKey, String);

/// Bound on the ended sessions the live view remembers, over all sources.
const MAX_ENDED: usize = 10_000;

/// How long the live view remembers an ended session, in seconds.
const ENDED_MEMORY: u64 = 3600;

/// A session that ended.
struct Ended {
    key: SessionKey,
    /// When it ended (Acct-Delay-Time subtracted).
    event: u64,
    /// When that was reported, which is what its age is counted from: the
    /// event may be days old by then.
    arrival: u64,
}

/// The sessions that ended in the last [`ENDED_MEMORY`] seconds, at most
/// [`MAX_ENDED`], by source address and in order of arrival.
#[derive(Default)]
struct EndedSessions {
    by_source: HashMap<IpAddr, VecDeque<Ended>>,
    total: usize,
}

impl EndedSessions {
    fn insert(&mut self, ended: Ended) {
        if self.total >= MAX_ENDED {
            self.evict();
        }
        let source = ended.key.0.source;
        self.by_source.entry(source).or_default().push_back(ended);
        self.total += 1;
    }

    /// Forget the oldest session of the source that has the most, so that a
    /// client that ends many displaces its own first.
    fn evict(&mut self) {
        let largest = self
            .by_source
            .iter()
            .max_by_key(|(_, ended)| (ended.len(), Reverse(ended.front().map(|e| e.arrival))))
            .map(|(source, _)| *source);
        if let Some(source) = largest
            && let Some(ended) = self.by_source.get_mut(&source)
        {
            if ended.pop_front().is_some() {
                self.total -= 1;
            }
            if ended.is_empty() {
                self.by_source.remove(&source);
            }
        }
    }

    fn expire(&mut self, now: u64) {
        self.by_source.retain(|_, ended| {
            while ended
                .front()
                .is_some_and(|e| now.saturating_sub(e.arrival) > ENDED_MEMORY)
            {
                ended.pop_front();
            }
            !ended.is_empty()
        });
        self.total = self.by_source.values().map(VecDeque::len).sum();
    }

    /// Whether a session with this key ended at or after `since`.
    fn contains_since(&self, key: &SessionKey, since: u64) -> bool {
        self.by_source
            .get(&key.0.source)
            .is_some_and(|ended| ended.iter().any(|e| e.event >= since && e.key == *key))
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Simple in-memory accounting handler for testing
///
/// This handler stores sessions in memory and provides basic
/// accounting functionality. Not recommended for production use.
///
/// A session is one Acct-Session-Id on one NAS (`NasKey`).
pub struct SimpleAccountingHandler {
    sessions: Arc<dashmap::DashMap<SessionKey, Session>>,
    /// When recently ended sessions ended, so that a delayed Start of one
    /// does not show it as active again.
    ended: Mutex<EndedSessions>,
    /// Session timeout in seconds (0 = no timeout)
    session_timeout: u64,
    /// Maximum concurrent sessions per user (0 = unlimited)
    max_sessions_per_user: usize,
}

impl SimpleAccountingHandler {
    /// Create a new simple accounting handler with default settings
    pub fn new() -> Self {
        SimpleAccountingHandler {
            sessions: Arc::new(dashmap::DashMap::new()),
            ended: Mutex::default(),
            session_timeout: 3600,    // Default: 1 hour timeout
            max_sessions_per_user: 0, // Default: unlimited sessions
        }
    }

    /// Create a new accounting handler with custom settings
    pub fn with_config(session_timeout: u64, max_sessions_per_user: usize) -> Self {
        SimpleAccountingHandler {
            sessions: Arc::new(dashmap::DashMap::new()),
            ended: Mutex::default(),
            session_timeout,
            max_sessions_per_user,
        }
    }

    /// Get the number of active sessions
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Clear all sessions (for testing)
    pub fn clear(&self) {
        self.sessions.clear();
        *self.ended() = EndedSessions::default();
    }

    fn ended(&self) -> MutexGuard<'_, EndedSessions> {
        self.ended.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remember that a session ended. Best effort: once it is forgotten, a
    /// delayed Start shows until the session timeout.
    fn note_ended(&self, key: SessionKey, time: &EventTime) {
        self.ended().insert(Ended {
            key,
            event: time.event(),
            arrival: time.arrival,
        });
    }

    /// Accounting-On / Accounting-Off: end the sessions of `nas` that started
    /// at or before `cutoff`.
    fn end_sessions(&self, nas: &NasKey, cutoff: Option<u64>, time: &EventTime) {
        let Some(cutoff) = cutoff else { return };
        let mut ended = Vec::new();
        self.sessions.retain(|key, session| {
            let stale = key.0 == *nas && session.start_time <= cutoff;
            if stale {
                ended.push(key.clone());
            }
            !stale
        });
        for key in ended {
            self.note_ended(key, time);
        }
    }

    /// Clean up stale sessions (sessions that haven't been updated within timeout period)
    pub fn cleanup_stale_sessions(&self) -> usize {
        let now = unix_now();
        self.ended().expire(now);
        if self.session_timeout == 0 {
            return 0; // No timeout configured
        }

        let mut removed_count = 0;
        self.sessions.retain(|_, session| {
            let age = now.saturating_sub(session.last_update);
            if age > self.session_timeout {
                removed_count += 1;
                false // Remove this session
            } else {
                true // Keep this session
            }
        });

        removed_count
    }

    /// Get sessions for a specific user
    pub async fn get_sessions_by_user(&self, username: &str) -> Vec<Session> {
        self.sessions
            .iter()
            .filter(|entry| entry.value().username == username)
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Get sessions for a specific NAS
    pub async fn get_sessions_by_nas(&self, nas_ip: IpAddr) -> Vec<Session> {
        self.sessions
            .iter()
            .filter(|entry| entry.value().nas_ip == nas_ip)
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Get count of active sessions for a user
    fn get_user_session_count(&self, username: &str) -> usize {
        self.sessions
            .iter()
            .filter(|entry| entry.value().username == username)
            .count()
    }

    /// Check if user can start a new session (respects concurrent session limit)
    fn can_start_session(&self, username: &str) -> bool {
        if self.max_sessions_per_user == 0 {
            return true; // No limit
        }

        let current_count = self.get_user_session_count(username);
        current_count < self.max_sessions_per_user
    }
}

impl Default for SimpleAccountingHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// Copy the counters `packet` carries into `session`.
fn apply_counters(session: &mut Session, fields: &AcctFields) {
    session.session_time = fields.session_time.unwrap_or(session.session_time);
    session.input_octets = fields.input_octets.unwrap_or(session.input_octets);
    session.output_octets = fields.output_octets.unwrap_or(session.output_octets);
}

impl AccountingHandler for SimpleAccountingHandler {
    fn handle_start(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let nas = NasKey::from_packet(nas_ip, packet);
        let time = EventTime::now(packet);
        let session_id = session_id.to_string();
        let username = username.to_string();
        Box::pin(async move {
            // Clean up stale sessions before starting new one
            self.cleanup_stale_sessions();

            let session = Session {
                session_id: session_id.clone(),
                username,
                nas_ip,
                nas_id: nas.claimed(),
                framed_ip: None,
                start_time: time.event(),
                last_update: time.arrival,
                input_octets: 0,
                output_octets: 0,
                input_packets: 0,
                output_packets: 0,
                session_time: 0,
                terminate_cause: None,
            };
            let key = (nas, session_id);

            // Check for duplicate session
            if self.sessions.contains_key(&key) {
                return Err(AccountingError::DuplicateSession(key.1));
            }

            // A delayed Start of a session that has already ended
            if let Some(since) = time.belongs_if_closed_since()
                && self.ended().contains_since(&key, since)
            {
                return Ok(AccountingResult::Success);
            }

            // Check concurrent session limit
            if !self.can_start_session(&session.username) {
                let current = self.get_user_session_count(&session.username);
                return Err(AccountingError::SessionLimitExceeded {
                    username: session.username,
                    current,
                    max: self.max_sessions_per_user,
                });
            }

            self.sessions.insert(key, session);
            Ok(AccountingResult::Success)
        })
    }

    fn handle_stop(
        &self,
        session_id: &str,
        _username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let key = (NasKey::from_packet(nas_ip, packet), session_id.to_string());
        let time = EventTime::now(packet);
        Box::pin(async move {
            let known = self.sessions.remove(&key).is_some();
            let session_id = key.1.clone();
            self.note_ended(key, &time);
            if known {
                Ok(AccountingResult::Success)
            } else {
                Err(AccountingError::SessionNotFound(session_id))
            }
        })
    }

    fn handle_interim_update(
        &self,
        session_id: &str,
        _username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let key = (NasKey::from_packet(nas_ip, packet), session_id.to_string());
        let fields = AcctFields::from_packet(packet);
        Box::pin(async move {
            let fields = fields?;
            let mut session = self
                .sessions
                .get_mut(&key)
                .ok_or_else(|| AccountingError::SessionNotFound(key.1.clone()))?;
            session.last_update = unix_now();
            apply_counters(&mut session, &fields);
            Ok(AccountingResult::Success)
        })
    }

    fn handle_accounting_on(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let nas = NasKey::from_packet(nas_ip, packet);
        let time = EventTime::now(packet);
        Box::pin(async move {
            self.end_sessions(&nas, time.on_cutoff(), &time);
            Ok(AccountingResult::Success)
        })
    }

    fn handle_accounting_off(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let nas = NasKey::from_packet(nas_ip, packet);
        let time = EventTime::now(packet);
        Box::pin(async move {
            self.end_sessions(&nas, time.off_cutoff(), &time);
            Ok(AccountingResult::Success)
        })
    }

    fn get_active_sessions(&self) -> Pin<Box<dyn Future<Output = Vec<Session>> + Send + '_>> {
        Box::pin(async move {
            self.sessions
                .iter()
                .map(|entry| entry.value().clone())
                .collect()
        })
    }

    fn get_session(
        &self,
        session_id: &str,
    ) -> Pin<Box<dyn Future<Output = Option<Session>> + Send + '_>> {
        let session_id = session_id.to_string();
        Box::pin(async move {
            self.sessions
                .iter()
                .filter(|entry| entry.key().1 == session_id)
                .max_by_key(|entry| entry.start_time)
                .map(|entry| entry.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::{Attribute, AttributeType, Code};

    fn create_test_packet() -> Packet {
        Packet::new(Code::AccountingRequest, 1, [0u8; 16])
    }

    #[tokio::test]
    async fn test_simple_handler_session_start() {
        let handler = SimpleAccountingHandler::new();
        let packet = create_test_packet();

        let result = handler
            .handle_start(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await;

        assert!(result.is_ok());
        assert_eq!(handler.session_count(), 1);

        let session = handler.get_session("session123").await;
        assert!(session.is_some());
        let session = session.unwrap();
        assert_eq!(session.session_id, "session123");
        assert_eq!(session.username, "testuser");
    }

    #[tokio::test]
    async fn test_simple_handler_duplicate_session() {
        let handler = SimpleAccountingHandler::new();
        let packet = create_test_packet();

        // First start should succeed
        handler
            .handle_start(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await
            .unwrap();

        // Second start with same ID should fail
        let result = handler
            .handle_start(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            AccountingError::DuplicateSession(_)
        ));
    }

    #[tokio::test]
    async fn test_simple_handler_session_stop() {
        let handler = SimpleAccountingHandler::new();
        let mut packet = create_test_packet();

        // Start session
        handler
            .handle_start(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await
            .unwrap();

        // Add accounting attributes to stop packet
        packet.add_attribute(
            Attribute::new(AttributeType::AcctSessionTime as u8, vec![0, 0, 0, 100]).unwrap(),
        );
        packet.add_attribute(
            Attribute::new(AttributeType::AcctInputOctets as u8, vec![0, 0, 1, 0]).unwrap(),
        );

        // Stop session
        let result = handler
            .handle_stop(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await;

        assert!(result.is_ok());
        assert_eq!(handler.session_count(), 0);
    }

    #[tokio::test]
    async fn test_simple_handler_interim_update() {
        let handler = SimpleAccountingHandler::new();
        let mut packet = create_test_packet();

        // Start session
        handler
            .handle_start(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await
            .unwrap();

        // Add accounting attributes for interim update
        packet.add_attribute(
            Attribute::new(AttributeType::AcctSessionTime as u8, vec![0, 0, 0, 50]).unwrap(),
        );
        packet.add_attribute(
            Attribute::new(AttributeType::AcctInputOctets as u8, vec![0, 0, 0, 200]).unwrap(),
        );

        // Send interim update
        let result = handler
            .handle_interim_update(
                "session123",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await;

        assert!(result.is_ok());
        assert_eq!(handler.session_count(), 1);

        // Verify session was updated
        let session = handler.get_session("session123").await.unwrap();
        assert_eq!(session.session_time, 50);
        assert_eq!(session.input_octets, 200);
    }

    #[tokio::test]
    async fn test_simple_handler_accounting_off() {
        let handler = SimpleAccountingHandler::new();
        let packet = create_test_packet();

        // Start multiple sessions on same NAS
        handler
            .handle_start("session1", "user1", "192.168.1.1".parse().unwrap(), &packet)
            .await
            .unwrap();
        handler
            .handle_start("session2", "user2", "192.168.1.1".parse().unwrap(), &packet)
            .await
            .unwrap();
        handler
            .handle_start("session3", "user3", "192.168.1.2".parse().unwrap(), &packet)
            .await
            .unwrap();

        assert_eq!(handler.session_count(), 3);

        // Send Accounting-Off for first NAS
        handler
            .handle_accounting_off("192.168.1.1".parse().unwrap(), &packet)
            .await
            .unwrap();

        // Should only have session from second NAS
        assert_eq!(handler.session_count(), 1);
        assert!(handler.get_session("session3").await.is_some());
        assert!(handler.get_session("session1").await.is_none());
    }

    /// Attributes for a packet of NAS `nas`, sent `delay` seconds late.
    fn from_nas(nas: &str, delay: u32) -> Packet {
        let mut packet = create_test_packet();
        for (kind, value) in [
            (AttributeType::NasIdentifier, nas.as_bytes().to_vec()),
            (AttributeType::AcctDelayTime, delay.to_be_bytes().to_vec()),
        ] {
            packet.add_attribute(Attribute::new(kind as u8, value).unwrap());
        }
        packet
    }

    fn source(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    /// The active sessions as `source nas_id session_id`, sorted.
    async fn active(handler: &SimpleAccountingHandler) -> Vec<String> {
        let mut active: Vec<String> = handler
            .get_active_sessions()
            .await
            .iter()
            .map(|s| {
                let nas = s.nas_id.as_deref().unwrap_or("-");
                format!("{} {nas} {}", s.nas_ip, s.session_id)
            })
            .collect();
        active.sort();
        active
    }

    /// NASes behind one source address, and one name used from two source
    /// addresses, keep their own sessions although the ids are the same.
    #[tokio::test]
    async fn live_sessions_are_keyed_by_source_nas_and_id() {
        let handler = SimpleAccountingHandler::new();
        for (ip, nas) in [(1, "a"), (1, "b"), (2, "a")] {
            handler
                .handle_start("s", "u", source(ip), &from_nas(nas, 0))
                .await
                .unwrap();
        }
        assert_eq!(handler.session_count(), 3);
        // Another client claiming to be NAS b stops nothing.
        let stolen = handler
            .handle_stop("s", "u", source(2), &from_nas("b", 0))
            .await;
        assert!(matches!(stolen, Err(AccountingError::SessionNotFound(_))));
        handler
            .handle_accounting_off(source(2), &from_nas("b", 0))
            .await
            .unwrap();
        assert_eq!(handler.session_count(), 3);
        handler
            .handle_stop("s", "u", source(1), &from_nas("a", 0))
            .await
            .unwrap();
        assert_eq!(
            active(&handler).await,
            ["192.0.2.1 id:b s", "192.0.2.2 id:a s"]
        );
    }

    /// RFC 2866 §5.1: Accounting-On ends the sessions that started before it,
    /// and a late copy leaves those that started after it.
    #[tokio::test]
    async fn live_accounting_on_ends_only_earlier_sessions() {
        let handler = SimpleAccountingHandler::new();
        for (id, nas, delay) in [("old", "a", 100), ("new", "a", 10), ("other", "b", 100)] {
            handler
                .handle_start(id, "u", source(1), &from_nas(nas, delay))
                .await
                .unwrap();
        }
        // Times that are not believed end nothing.
        handler
            .handle_accounting_on(source(1), &from_nas("a", u32::MAX))
            .await
            .unwrap();
        assert_eq!(handler.session_count(), 3);
        handler
            .handle_accounting_on(source(1), &from_nas("a", 50))
            .await
            .unwrap();
        assert_eq!(
            active(&handler).await,
            ["192.0.2.1 id:a new", "192.0.2.1 id:b other"]
        );
        // The Start of the ended session, resent, does not bring it back.
        handler
            .handle_start("old", "u", source(1), &from_nas("a", 101))
            .await
            .unwrap();
        assert_eq!(handler.session_count(), 2);
    }

    /// RFC 2866 §5.2: a delayed Start after its Stop does not show the session
    /// again; a Start that is not delayed is a new session.
    #[tokio::test]
    async fn live_delayed_start_after_stop_is_not_shown() {
        let handler = SimpleAccountingHandler::new();
        // The Stop came first: the live view never saw the Start.
        let stop = handler
            .handle_stop("s", "u", source(1), &from_nas("a", 0))
            .await;
        assert!(stop.is_err());
        handler
            .handle_start("s", "u", source(1), &from_nas("a", 30))
            .await
            .unwrap();
        assert_eq!(handler.session_count(), 0);
        handler
            .handle_start("s", "u", source(1), &from_nas("a", 0))
            .await
            .unwrap();
        assert_eq!(handler.session_count(), 1);
    }

    /// Both records waited in the NAS for longer than ended sessions are
    /// remembered: that time counts from their arrival.
    #[tokio::test]
    async fn live_long_delayed_start_after_stop_is_not_shown() {
        let handler = SimpleAccountingHandler::new();
        let _ = handler
            .handle_stop("s", "u", source(1), &from_nas("a", 7_200))
            .await;
        handler
            .handle_start("s", "u", source(1), &from_nas("a", 10_800))
            .await
            .unwrap();
        assert_eq!(handler.session_count(), 0);
    }

    /// However many sessions one client ends, another client's are still
    /// remembered, and the memory is bounded.
    #[tokio::test]
    async fn live_ended_sessions_are_bounded_and_fair() {
        let handler = SimpleAccountingHandler::new();
        let _ = handler
            .handle_stop("s", "u", source(2), &from_nas("a", 0))
            .await;
        for n in 0..MAX_ENDED {
            let _ = handler
                .handle_stop(&n.to_string(), "u", source(1), &from_nas("a", 0))
                .await;
        }
        assert_eq!(handler.ended().total, MAX_ENDED);
        // The first of source 1 is forgotten, its last and source 2's are not.
        for (id, from) in [
            ("0", source(1)),
            (&(MAX_ENDED - 1).to_string(), source(1)),
            ("s", source(2)),
        ] {
            handler
                .handle_start(id, "u", from, &from_nas("a", 30))
                .await
                .unwrap();
            assert_eq!(handler.session_count(), 1, "{id}");
        }
    }

    /// With one ended session per source the oldest is displaced, a new
    /// source is remembered, and all are forgotten after their time.
    #[test]
    fn ended_sessions_of_many_sources_stay_bounded() {
        let ended = |n: usize| {
            let source = IpAddr::from(std::net::Ipv4Addr::from(n as u32));
            let nas_id = String::new();
            Ended {
                key: (NasKey { source, nas_id }, "s".to_string()),
                event: n as u64,
                arrival: n as u64,
            }
        };
        let mut memory = EndedSessions::default();
        for n in 0..=MAX_ENDED {
            memory.insert(ended(n));
        }
        assert_eq!(
            (memory.total, memory.by_source.len()),
            (MAX_ENDED, MAX_ENDED)
        );
        assert!(!memory.contains_since(&ended(0).key, 0));
        assert!(memory.contains_since(&ended(1).key, 0));
        assert!(memory.contains_since(&ended(MAX_ENDED).key, 0));
        memory.expire(MAX_ENDED as u64 + ENDED_MEMORY);
        assert_eq!((memory.total, memory.by_source.len()), (1, 1));
    }
}

// Strict counter extraction shared by the durable stores
pub(crate) mod attrs;

// NAS identity and event time
pub(crate) mod origin;

// Composite handler: durable store first, then the in-memory live view
pub mod durable;

// File-based accounting backend
pub mod file;

// PostgreSQL accounting backend
pub mod postgres;

// PostgreSQL accounting schema and the startup check of the server's role
pub mod pg_schema;
