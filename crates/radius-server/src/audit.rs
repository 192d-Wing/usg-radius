//! Audit logging for RADIUS authentication events
//!
//! Provides structured JSON logging for security compliance and forensic analysis.
//! All authentication attempts, access decisions, and security events are logged.

use crate::log_escape::TRUNCATION_MARKER;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{error, info};

enum AuditSink {
    File(Arc<Mutex<std::fs::File>>),
    Stdout,
}

/// Audit event type
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    /// Authentication attempt
    AuthAttempt,
    /// Authentication success
    AuthSuccess,
    /// Authentication failure
    AuthFailure,
    /// Rate limit exceeded
    RateLimitExceeded,
    /// Unauthorized client
    UnauthorizedClient,
    /// Concurrency limit exceeded (UDP requests in flight, or RadSec
    /// connections, per source IP)
    ConnectionLimitExceeded,
    /// Access-Request without a Message-Authenticator it needed
    MissingMessageAuthenticator,
    /// Duplicate request detected
    DuplicateRequest,
    /// Server started
    ServerStart,
    /// Server stopped
    ServerStop,
}

/// Where the `username` of a management API record came from. A caller
/// chooses the text of a name but never this value, so a typed name cannot
/// pass for a certificate identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySource {
    /// Common Name of the verified client certificate; several are joined with
    /// `, `.
    ClientCertificateCn,
    /// SHA-256 fingerprint of a verified client certificate without a Common
    /// Name.
    ClientCertificateFingerprint,
    /// `X-Auth-Request-User`, accepted without a client certificate because
    /// `mgmt.trust_forwarded_identity` is on. Not cryptographically verified.
    ForwardedHeader,
    /// No identity the server trusts; `username` is `unknown`.
    None,
}

impl IdentitySource {
    /// The name used in the audit record and the log line.
    pub fn as_str(self) -> &'static str {
        match self {
            IdentitySource::ClientCertificateCn => "client_certificate_cn",
            IdentitySource::ClientCertificateFingerprint => "client_certificate_fingerprint",
            IdentitySource::ForwardedHeader => "forwarded_header",
            IdentitySource::None => "none",
        }
    }
}

/// Upper bound, in bytes, on one identity value in the audit record
/// and with a pending CoA/Disconnect, truncation marker included.
pub(crate) const AUDIT_IDENTITY_MAX_BYTES: usize = 512;

/// `value`, cut at a char boundary to [`AUDIT_IDENTITY_MAX_BYTES`].
pub(crate) fn bounded_identity(value: &str) -> String {
    if value.len() <= AUDIT_IDENTITY_MAX_BYTES {
        return value.to_string();
    }
    let end = value.floor_char_boundary(AUDIT_IDENTITY_MAX_BYTES - TRUNCATION_MARKER.len());
    format!("{}{TRUNCATION_MARKER}", &value[..end])
}

/// Audit log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Timestamp (Unix epoch seconds)
    pub timestamp: u64,
    /// ISO 8601 formatted timestamp
    pub timestamp_iso: String,
    /// Event type
    pub event_type: AuditEventType,
    /// Username (if applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Where `username` came from (management API records only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_source: Option<IdentitySource>,
    /// User that the holder of a verified client certificate (usually the
    /// UI's BFF) forwarded; policy evaluation used it
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_user: Option<String>,
    /// User that the request claimed and policy evaluation ignored: anyone can
    /// have typed it, or there were several (joined with `, `)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unverified_user: Option<String>,
    /// Client IP address
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// Client name (from configuration)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Request identifier
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u8>,
    /// Additional details
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Server version
    pub server_version: String,
}

impl AuditEntry {
    /// Create a new audit entry
    pub fn new(event_type: AuditEventType) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();

        let timestamp = now.as_secs();
        let timestamp_iso = chrono::DateTime::from_timestamp(timestamp as i64, 0)
            .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_else(|| "unknown".to_string());

        AuditEntry {
            timestamp,
            timestamp_iso,
            event_type,
            username: None,
            identity_source: None,
            forwarded_user: None,
            unverified_user: None,
            client_ip: None,
            client_name: None,
            request_id: None,
            details: None,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Set username
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Set client IP
    pub fn with_client_ip(mut self, ip: IpAddr) -> Self {
        self.client_ip = Some(ip.to_string());
        self
    }

    /// Set client name
    pub fn with_client_name(mut self, name: impl Into<String>) -> Self {
        self.client_name = Some(name.into());
        self
    }

    /// Set request ID
    pub fn with_request_id(mut self, id: u8) -> Self {
        self.request_id = Some(id);
        self
    }

    /// Set details
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }
}

/// Window of the per-event-type DoS samplers: at most one record per type
/// per window.
pub const AUDIT_SAMPLE_WINDOW: Duration = Duration::from_secs(10);

/// Decision of [`AuditLogger::sample`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sample {
    /// Emit the log line and audit record; `suppressed` similar events were
    /// dropped since the previous emitted one.
    Emit { suppressed: u64 },
    /// Suppress this occurrence (it is counted into the next `Emit`).
    Suppress,
}

/// One fixed-size sampler: O(1) memory whatever the number of sources, so it
/// cannot itself be grown by a flood. Also used directly to sample `warn!`
/// lines a peer could otherwise flood.
#[derive(Debug, Default)]
pub(crate) struct EventSampler {
    /// Last emit time and events suppressed since.
    state: std::sync::Mutex<(Option<Instant>, u64)>,
}

impl EventSampler {
    pub(crate) const fn new() -> Self {
        EventSampler {
            state: std::sync::Mutex::new((None, 0)),
        }
    }

    /// Emit at most once per [`AUDIT_SAMPLE_WINDOW`].
    pub(crate) fn sample(&self) -> Sample {
        self.sample_at(Instant::now())
    }

    pub(crate) fn sample_at(&self, now: Instant) -> Sample {
        // A poisoned lock never panics here and never loses the event.
        let Ok(mut state) = self.state.lock() else {
            return Sample::Emit { suppressed: 0 };
        };
        let (last, suppressed) = &mut *state;
        match *last {
            Some(t) if now.saturating_duration_since(t) < AUDIT_SAMPLE_WINDOW => {
                *suppressed = suppressed.saturating_add(1);
                Sample::Suppress
            }
            _ => {
                let n = *suppressed;
                *last = Some(now);
                *suppressed = 0;
                Sample::Emit { suppressed: n }
            }
        }
    }
}

/// Audit logger
///
/// Sinks: a filesystem path, or the literal value `"stdout"` / `"-"` to emit
/// JSON-Lines on stdout (12-factor / Kubernetes friendly).
pub struct AuditLogger {
    file_path: Option<String>,
    sink: Option<AuditSink>,
    /// Samplers for the per-packet DoS event types, which an attacker can
    /// otherwise turn into a disk-fill and lock-contention vector.
    rate_limited: EventSampler,
    unauthorized: EventSampler,
    connection_limited: EventSampler,
    missing_message_authenticator: EventSampler,
}

impl AuditLogger {
    pub fn new(file_path: Option<String>) -> std::io::Result<Self> {
        let sink = match file_path.as_deref() {
            None => None,
            Some("stdout") | Some("-") => Some(AuditSink::Stdout),
            Some(path) => {
                let f = OpenOptions::new().create(true).append(true).open(path)?;
                Some(AuditSink::File(Arc::new(Mutex::new(f))))
            }
        };
        Ok(AuditLogger {
            file_path,
            sink,
            rate_limited: EventSampler::default(),
            unauthorized: EventSampler::default(),
            connection_limited: EventSampler::default(),
            missing_message_authenticator: EventSampler::default(),
        })
    }

    /// Whether to emit (log and audit) one occurrence of `event_type`.
    ///
    /// `rate_limit_exceeded`, `unauthorized_client`,
    /// `connection_limit_exceeded` and `missing_message_authenticator` are
    /// sampled at one per type per [`AUDIT_SAMPLE_WINDOW`], with the number
    /// suppressed in between; every other type is always emitted. Sampling
    /// runs even with no sink, because it also gates the matching `warn!`
    /// line. Exact totals are kept by the Prometheus counters.
    pub fn sample(&self, event_type: &AuditEventType) -> Sample {
        self.sample_at(event_type, Instant::now())
    }

    fn sample_at(&self, event_type: &AuditEventType, now: Instant) -> Sample {
        let sampler = match event_type {
            AuditEventType::RateLimitExceeded => &self.rate_limited,
            AuditEventType::UnauthorizedClient => &self.unauthorized,
            AuditEventType::ConnectionLimitExceeded => &self.connection_limited,
            AuditEventType::MissingMessageAuthenticator => &self.missing_message_authenticator,
            _ => return Sample::Emit { suppressed: 0 },
        };
        sampler.sample_at(now)
    }

    pub async fn log(&self, entry: AuditEntry) {
        let Some(ref sink) = self.sink else { return };
        let json = match serde_json::to_string(&entry) {
            Ok(j) => j,
            Err(e) => {
                error!("Failed to serialize audit entry: {}", e);
                return;
            }
        };
        match sink {
            AuditSink::File(file) => {
                let mut f = file.lock().await;
                if let Err(e) = writeln!(f, "{}", json) {
                    error!("Failed to write audit log: {}", e);
                }
            }
            AuditSink::Stdout => {
                info!(target: "audit", "{}", json);
            }
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.sink.is_some()
    }

    pub fn file_path(&self) -> Option<&str> {
        self.file_path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::NamedTempFile;

    #[test]
    fn test_audit_entry_creation() {
        let entry = AuditEntry::new(AuditEventType::AuthSuccess)
            .with_username("testuser")
            .with_client_ip("192.168.1.1".parse().unwrap())
            .with_request_id(42);

        assert_eq!(entry.username, Some("testuser".to_string()));
        assert_eq!(entry.client_ip, Some("192.168.1.1".to_string()));
        assert_eq!(entry.request_id, Some(42));
    }

    /// The log line and the record name a source the same way, and records of
    /// other events do not gain the management API fields.
    #[test]
    fn identity_source_names_match_and_are_optional() {
        for source in [
            IdentitySource::ClientCertificateCn,
            IdentitySource::ClientCertificateFingerprint,
            IdentitySource::ForwardedHeader,
            IdentitySource::None,
        ] {
            assert_eq!(serde_json::to_value(source).unwrap(), source.as_str());
        }
        let entry = AuditEntry::new(AuditEventType::AuthFailure).with_username("testuser");
        let json = serde_json::to_value(&entry).unwrap();
        for key in ["identity_source", "forwarded_user", "unverified_user"] {
            assert!(json.get(key).is_none(), "{key} is absent");
        }
        // A record written before these fields existed still parses.
        assert!(serde_json::from_value::<AuditEntry>(json).is_ok());
    }

    #[test]
    fn test_audit_entry_serialization() {
        let entry = AuditEntry::new(AuditEventType::AuthFailure)
            .with_username("baduser")
            .with_client_ip("10.0.0.1".parse().unwrap())
            .with_details("Invalid password");

        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("auth_failure"));
        assert!(json.contains("baduser"));
        assert!(json.contains("10.0.0.1"));
    }

    #[tokio::test]
    async fn test_audit_logger() {
        let temp_file = NamedTempFile::new().unwrap();
        let path = temp_file.path().to_str().unwrap().to_string();

        let logger = AuditLogger::new(Some(path.clone())).unwrap();
        assert!(logger.is_enabled());

        let entry = AuditEntry::new(AuditEventType::AuthSuccess)
            .with_username("testuser")
            .with_client_ip("192.168.1.1".parse().unwrap());

        logger.log(entry).await;

        // Read the file and verify
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("auth_success"));
        assert!(contents.contains("testuser"));
    }

    #[test]
    fn audit_sampler_emits_first_suppresses_then_reports_count() {
        let logger = AuditLogger::new(None).unwrap();
        let ev = AuditEventType::RateLimitExceeded;
        let t0 = Instant::now();
        assert_eq!(logger.sample_at(&ev, t0), Sample::Emit { suppressed: 0 });
        for i in 1..=5 {
            assert_eq!(
                logger.sample_at(&ev, t0 + Duration::from_millis(i)),
                Sample::Suppress
            );
        }
        // Just inside the window: still suppressed.
        let edge = t0 + AUDIT_SAMPLE_WINDOW - Duration::from_millis(1);
        assert_eq!(logger.sample_at(&ev, edge), Sample::Suppress);
        // At the window: emitted, carrying the count, and the count resets.
        let t1 = t0 + AUDIT_SAMPLE_WINDOW;
        assert_eq!(logger.sample_at(&ev, t1), Sample::Emit { suppressed: 6 });
        assert_eq!(
            logger.sample_at(&ev, t1 + Duration::from_millis(1)),
            Sample::Suppress
        );
        assert_eq!(
            logger.sample_at(&ev, t1 + AUDIT_SAMPLE_WINDOW),
            Sample::Emit { suppressed: 1 }
        );
    }

    #[test]
    fn audit_samplers_are_independent_per_event_type() {
        let logger = AuditLogger::new(None).unwrap();
        let t0 = Instant::now();
        for ev in [
            AuditEventType::RateLimitExceeded,
            AuditEventType::UnauthorizedClient,
            AuditEventType::ConnectionLimitExceeded,
            AuditEventType::MissingMessageAuthenticator,
        ] {
            assert_eq!(logger.sample_at(&ev, t0), Sample::Emit { suppressed: 0 });
            assert_eq!(logger.sample_at(&ev, t0), Sample::Suppress);
        }
    }

    /// Fail-secure: a poisoned sampler mutex never panics and never loses the
    /// security event (it emits), and the other samplers keep sampling.
    #[test]
    fn qa_poisoned_sampler_emits_and_others_unaffected() {
        let logger = Arc::new(AuditLogger::new(None).unwrap());
        let l = Arc::clone(&logger);
        let poisoned = std::thread::spawn(move || {
            let _held = l.rate_limited.state.lock().unwrap();
            panic!("poison the rate_limited sampler");
        })
        .join();
        assert!(poisoned.is_err());
        assert!(logger.rate_limited.state.is_poisoned());

        let t0 = Instant::now();
        for i in 0..5 {
            assert_eq!(
                logger.sample_at(
                    &AuditEventType::RateLimitExceeded,
                    t0 + Duration::from_millis(i)
                ),
                Sample::Emit { suppressed: 0 }
            );
        }
        let ev = AuditEventType::UnauthorizedClient;
        assert_eq!(logger.sample_at(&ev, t0), Sample::Emit { suppressed: 0 });
        assert_eq!(logger.sample_at(&ev, t0), Sample::Suppress);
    }

    /// A clock reading earlier than the last emit (non-monotonic injection)
    /// stays inside the window: it is suppressed, not emitted.
    #[test]
    fn qa_sampler_earlier_instant_is_suppressed() {
        let logger = AuditLogger::new(None).unwrap();
        let ev = AuditEventType::ConnectionLimitExceeded;
        let t1 = Instant::now() + Duration::from_secs(60);
        assert_eq!(logger.sample_at(&ev, t1), Sample::Emit { suppressed: 0 });
        assert_eq!(
            logger.sample_at(&ev, t1 - Duration::from_secs(30)),
            Sample::Suppress
        );
        assert_eq!(
            logger.sample_at(&ev, t1 + AUDIT_SAMPLE_WINDOW),
            Sample::Emit { suppressed: 1 }
        );
    }

    /// Under concurrent use the sampler conserves events: every call is
    /// either the one emit or counted into the next emit's suppressed count.
    #[test]
    fn qa_sampler_counts_every_event_under_contention() {
        let logger = Arc::new(AuditLogger::new(None).unwrap());
        let t0 = Instant::now();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let l = Arc::clone(&logger);
                std::thread::spawn(move || {
                    (0..1_000)
                        .filter(|_| {
                            l.sample_at(&AuditEventType::RateLimitExceeded, t0) != Sample::Suppress
                        })
                        .count()
                })
            })
            .collect();
        let emitted: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(emitted, 1);
        assert_eq!(
            logger.sample_at(&AuditEventType::RateLimitExceeded, t0 + AUDIT_SAMPLE_WINDOW),
            Sample::Emit { suppressed: 7_999 }
        );
    }

    #[test]
    fn non_dos_events_are_never_sampled() {
        let logger = AuditLogger::new(None).unwrap();
        let t0 = Instant::now();
        for ev in [
            AuditEventType::AuthAttempt,
            AuditEventType::AuthSuccess,
            AuditEventType::AuthFailure,
            AuditEventType::DuplicateRequest,
            AuditEventType::ServerStart,
            AuditEventType::ServerStop,
        ] {
            for _ in 0..3 {
                assert_eq!(logger.sample_at(&ev, t0), Sample::Emit { suppressed: 0 });
            }
        }
    }

    #[test]
    fn connection_limit_exceeded_serializes_snake_case() {
        let entry = AuditEntry::new(AuditEventType::ConnectionLimitExceeded)
            .with_client_ip("10.0.0.1".parse().unwrap());
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"event_type\":\"connection_limit_exceeded\""));
    }

    #[test]
    fn test_audit_logger_disabled() {
        let logger = AuditLogger::new(None).unwrap();
        assert!(!logger.is_enabled());
    }
}
