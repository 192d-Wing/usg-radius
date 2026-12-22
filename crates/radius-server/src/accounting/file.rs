//! File-based accounting handler
//!
//! Writes one JSON record per accounting event to a JSON Lines file. A
//! record is acknowledged (the handler returns `Ok`) only after it has been
//! written and `sync_data` has returned, so the server sends the
//! Accounting-Response only for a record on stable storage (RFC 2866 §2).
//!
//! The file is opened once, at construction, with the checks in
//! [`FileAccountingHandler::new`] (no symlinks, regular file, one link,
//! mode 0600, a parent directory other users cannot write to).

use super::attrs::AcctFields;
use super::origin::{EventTime, NasKey};
use super::{AccountingHandler, AccountingResult};
use radius_proto::{AccountingError, Packet};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

/// Accounting event types for file logging
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountingEvent {
    Start,
    Stop,
    InterimUpdate,
    AccountingOn,
    AccountingOff,
}

/// Accounting record written to file
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountingRecord {
    /// Arrival at the server (Unix epoch seconds)
    pub timestamp: u64,
    /// Event type
    pub event: AccountingEvent,
    /// Session ID (if applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Username (if applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// NAS IP address
    pub nas_ip: IpAddr,
    /// Framed IP address (if applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framed_ip: Option<IpAddr>,
    /// Session duration in seconds (for Stop/Interim)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_time: Option<u32>,
    /// Input octets (bytes received)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_octets: Option<u64>,
    /// Output octets (bytes transmitted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_octets: Option<u64>,
    /// Input packets
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_packets: Option<u64>,
    /// Output packets
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_packets: Option<u64>,
    /// Termination cause (for Stop events)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminate_cause: Option<u32>,
    /// The NAS named in the packet, see [`super::Session::nas_id`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nas_id: Option<String>,
    /// When the event happened: `timestamp` minus `acct_delay_time` (Unix
    /// epoch seconds). Equal to `timestamp` when the delay is over 7 days or
    /// malformed; absent in records written before this key existed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time: Option<u64>,
    /// Acct-Delay-Time as sent, in seconds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acct_delay_time: Option<u32>,
}

impl AccountingRecord {
    /// Parse `packet` strictly into a record for `event`, stamped now.
    fn new(
        event: AccountingEvent,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Result<Self, AccountingError> {
        let fields = AcctFields::from_packet(packet)?;
        let time = EventTime::now(packet);
        Ok(AccountingRecord {
            timestamp: time.arrival,
            event,
            session_id: None,
            username: None,
            nas_ip,
            framed_ip: fields.framed_ip,
            session_time: fields.session_time,
            input_octets: fields.input_octets,
            output_octets: fields.output_octets,
            input_packets: fields.input_packets,
            output_packets: fields.output_packets,
            terminate_cause: fields.terminate_cause,
            nas_id: NasKey::from_packet(nas_ip, packet).claimed(),
            event_time: Some(time.event()),
            acct_delay_time: time.delay,
        })
    }

    fn with_session(mut self, session_id: String, username: String) -> Self {
        self.session_id = Some(session_id);
        self.username = Some(username);
        self
    }
}

/// The open file and whether the last write may have left a torn line.
struct FileState {
    file: tokio::fs::File,
    needs_newline: bool,
}

/// File-based accounting handler
///
/// Writes accounting records to a file in JSON Lines format (one JSON object per line).
/// This format is easy to parse and can be processed with standard tools like jq.
pub struct FileAccountingHandler {
    /// The canonical path the file was opened at (for messages only).
    file_path: PathBuf,
    /// File handle; the lock is held for the whole write + sync.
    state: Mutex<FileState>,
}

impl FileAccountingHandler {
    /// Open (creating it with mode 0600 if needed) the accounting file.
    ///
    /// Refused, with an `io::Error` naming the path and the reason:
    /// - a relative path or one without a file name;
    /// - a missing parent directory (directories are never created), or one
    ///   writable by group or others without the sticky bit (CWE-379);
    /// - a symlink as the final component, dangling or not (`O_NOFOLLOW`,
    ///   CWE-59); the parent is canonicalized once and only the canonical
    ///   path is used afterwards (CWE-367);
    /// - a FIFO, device or directory (the open is non-blocking, so a FIFO
    ///   cannot stall startup), a hard-linked file, or a file with any
    ///   group/other permission bit (run `chmod 600`).
    pub async fn new(file_path: PathBuf) -> Result<Self, io::Error> {
        #[cfg(unix)]
        {
            let path = resolve_path(&file_path)?;
            let parent = path.parent().unwrap_or_else(|| Path::new("/"));
            check_parent_dir(parent)?;
            let file = open_append(&path).await?;
            check_opened_file(&path, &file).await?;
            Ok(Self::from_parts(path, file))
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "accounting_log_path {}: file accounting needs a Unix platform (O_NOFOLLOW)",
                    file_path.display()
                ),
            ))
        }
    }

    fn from_parts(file_path: PathBuf, file: tokio::fs::File) -> Self {
        FileAccountingHandler {
            file_path,
            state: Mutex::new(FileState {
                file,
                needs_newline: false,
            }),
        }
    }

    /// Test-only constructor around an already open file, without the open
    /// checks (they refuse character devices such as `/dev/full` by design).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn from_file_for_test(file: tokio::fs::File) -> Self {
        Self::from_parts(PathBuf::from("<test>"), file)
    }

    /// The canonical path of the accounting file.
    pub fn path(&self) -> &Path {
        &self.file_path
    }

    /// Append one record and sync it to stable storage (RFC 2866 §2: the
    /// caller answers only after this returns `Ok`). The lock is held for
    /// the whole write, so records never interleave.
    async fn write_record(&self, record: &AccountingRecord) -> Result<(), io::Error> {
        let line = encode_line(record)?;
        let mut state = self.state.lock().await;
        let framed = frame_line(&line, state.needs_newline);
        match write_and_sync(&mut state.file, framed.as_bytes()).await {
            Ok(()) => {
                state.needs_newline = false;
                Ok(())
            }
            Err(e) => {
                // Part of the line may be on disk: terminate it before the
                // next record so the two are never merged.
                state.needs_newline = true;
                Err(e)
            }
        }
    }

    /// Write `record` and map an I/O failure to a store error. The reason
    /// is the I/O error only, never record content.
    async fn store(&self, record: AccountingRecord) -> Result<AccountingResult, AccountingError> {
        self.write_record(&record)
            .await
            .map_err(|e| AccountingError::InvalidAttributeValue {
                attribute: "file_write",
                reason: e.to_string(),
            })?;
        Ok(AccountingResult::Success)
    }

    /// Parse `packet` strictly and store a session event.
    fn session_event(
        &self,
        event: AccountingEvent,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let parsed = AccountingRecord::new(event, nas_ip, packet)
            .map(|record| record.with_session(session_id.to_string(), username.to_string()));
        Box::pin(async move { self.store(parsed?).await })
    }

    /// Store a NAS event (Accounting-On / Accounting-Off).
    fn nas_event(
        &self,
        event: AccountingEvent,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let parsed = AccountingRecord::new(event, nas_ip, packet);
        Box::pin(async move { self.store(parsed?).await })
    }
}

async fn write_and_sync(file: &mut tokio::fs::File, bytes: &[u8]) -> Result<(), io::Error> {
    file.write_all(bytes).await?;
    file.flush().await?;
    file.sync_data().await
}

/// One record as one JSON line ending in exactly one `\n`.
///
/// `serde_json` escapes `"`, `\` and U+0000-U+001F (so CR and LF), but
/// passes U+007F, U+0085 (NEL), U+2028 and U+2029 through raw, and some
/// JSON Lines readers split on them. They are escaped here as `\uXXXX`,
/// which is valid JSON with the same decoded value; serde_json emits them
/// only inside strings. A User-Name or Acct-Session-Id therefore cannot add
/// or split a record (CWE-93, CWE-117).
pub(crate) fn encode_line(record: &AccountingRecord) -> Result<String, io::Error> {
    let json = serde_json::to_string(record)?;
    let mut line = String::with_capacity(json.len() + 1);
    for c in json.chars() {
        match c {
            '\u{7f}' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                line.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            _ => line.push(c),
        }
    }
    debug_assert!(!line.contains(['\n', '\r']));
    if line.contains(['\n', '\r']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "accounting record encodes to more than one line",
        ));
    }
    line.push('\n');
    Ok(line)
}

/// Prefix a `\n` when the previous write failed part-way, so a torn line is
/// terminated and never continued by the next record.
pub(crate) fn frame_line(line: &str, needs_newline: bool) -> String {
    if needs_newline {
        let mut framed = String::with_capacity(line.len() + 1);
        framed.push('\n');
        framed.push_str(line);
        framed
    } else {
        line.to_string()
    }
}

fn refusal(kind: io::ErrorKind, path: &Path, reason: impl std::fmt::Display) -> io::Error {
    // CWE-117: the path is printed escaped, as `describe_accounting` does,
    // so a control character in it cannot split the startup log line.
    io::Error::new(
        kind,
        format!(
            "accounting_log_path {}: {reason}",
            crate::ldap_auth::LogEscaped(&path.to_string_lossy())
        ),
    )
}

/// An absolute path with a file name, its parent canonicalized once.
#[cfg(unix)]
fn resolve_path(path: &Path) -> Result<PathBuf, io::Error> {
    let invalid = || {
        refusal(
            io::ErrorKind::InvalidInput,
            path,
            "must be an absolute path to a file",
        )
    };
    if !path.is_absolute() {
        return Err(invalid());
    }
    let name = path.file_name().ok_or_else(invalid)?;
    let parent = path.parent().ok_or_else(invalid)?;
    let parent = std::fs::canonicalize(parent).map_err(|e| {
        refusal(
            e.kind(),
            path,
            format_args!("cannot resolve the parent directory: {e}"),
        )
    })?;
    Ok(parent.join(name))
}

/// CWE-379: another uid able to write to the parent could replace the file.
/// The parent must be a directory, not writable by group or others unless
/// the sticky bit is set (same rule as the PostgreSQL bridge's socket_dir).
#[cfg(unix)]
fn check_parent_dir(parent: &Path) -> Result<(), io::Error> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(parent).map_err(|e| {
        refusal(
            e.kind(),
            parent,
            format_args!("cannot inspect the parent directory: {e}"),
        )
    })?;
    if !meta.is_dir() {
        return Err(refusal(
            io::ErrorKind::InvalidInput,
            parent,
            "the parent is not a directory",
        ));
    }
    if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
        return Err(refusal(
            io::ErrorKind::PermissionDenied,
            parent,
            format_args!(
                "the parent directory is writable by group or others without the sticky bit \
                 (mode {:o})",
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

/// Open for append, creating with mode 0600. `O_NOFOLLOW` refuses a symlink
/// in the final component (ELOOP); `O_NONBLOCK` keeps a planted FIFO from
/// blocking the open (it has no effect on a regular file).
#[cfg(unix)]
async fn open_append(path: &Path) -> Result<tokio::fs::File, io::Error> {
    tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .await
        .map_err(|e| refusal(e.kind(), path, format_args!("cannot open: {e}")))
}

/// `fstat` on the open descriptor, so the checks apply to the file that was
/// actually opened: a regular file with one link and no group/other bits.
#[cfg(unix)]
async fn check_opened_file(path: &Path, file: &tokio::fs::File) -> Result<(), io::Error> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .await
        .map_err(|e| refusal(e.kind(), path, format_args!("cannot inspect: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(refusal(
            io::ErrorKind::InvalidInput,
            path,
            "not a regular file",
        ));
    }
    if meta.nlink() != 1 {
        return Err(refusal(
            io::ErrorKind::PermissionDenied,
            path,
            format_args!("has {} hard links; expected 1", meta.nlink()),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(refusal(
            io::ErrorKind::PermissionDenied,
            path,
            format_args!("mode {mode:o} gives group or others access; run chmod 600"),
        ));
    }
    Ok(())
}

impl AccountingHandler for FileAccountingHandler {
    fn handle_start(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        self.session_event(AccountingEvent::Start, session_id, username, nas_ip, packet)
    }

    fn handle_stop(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        self.session_event(AccountingEvent::Stop, session_id, username, nas_ip, packet)
    }

    fn handle_interim_update(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        self.session_event(
            AccountingEvent::InterimUpdate,
            session_id,
            username,
            nas_ip,
            packet,
        )
    }

    fn handle_accounting_on(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        self.nas_event(AccountingEvent::AccountingOn, nas_ip, packet)
    }

    fn handle_accounting_off(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        self.nas_event(AccountingEvent::AccountingOff, nas_ip, packet)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use radius_proto::{Attribute, AttributeType, Code};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::Arc;
    use tempfile::TempDir;

    fn create_test_packet() -> Packet {
        Packet::new(Code::AccountingRequest, 1, [0u8; 16])
    }

    fn nas() -> IpAddr {
        "192.168.1.1".parse().unwrap()
    }

    /// A temp directory restricted to 0700 (tempfile's default mode can
    /// depend on the platform).
    fn private_dir() -> TempDir {
        let dir = TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn lines(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    async fn open_err(path: PathBuf) -> String {
        match FileAccountingHandler::new(path).await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected a refusal"),
        }
    }

    #[tokio::test]
    async fn test_file_handler_creates_file() {
        let temp_dir = private_dir();
        let file_path = temp_dir.path().join("accounting.log");

        let handler = FileAccountingHandler::new(file_path.clone())
            .await
            .expect("Failed to create handler");

        assert!(file_path.exists());

        let packet = create_test_packet();
        let result = handler
            .handle_start("session123", "testuser", nas(), &packet)
            .await;
        assert!(result.is_ok());

        let content = tokio::fs::read_to_string(&file_path)
            .await
            .expect("Failed to read file");

        assert!(content.contains("\"event\":\"start\""));
        assert!(content.contains("\"session_id\":\"session123\""));
        assert!(content.contains("\"username\":\"testuser\""));
    }

    #[tokio::test]
    async fn test_file_handler_stop_event() {
        let temp_dir = private_dir();
        let file_path = temp_dir.path().join("accounting.log");

        let handler = FileAccountingHandler::new(file_path.clone())
            .await
            .expect("Failed to create handler");

        let mut packet = create_test_packet();
        packet.add_attribute(
            Attribute::new(AttributeType::AcctSessionTime as u8, vec![0, 0, 0, 100]).unwrap(),
        );
        packet.add_attribute(
            Attribute::new(AttributeType::AcctInputOctets as u8, vec![0, 0, 1, 0]).unwrap(),
        );
        packet.add_attribute(
            Attribute::new(AttributeType::FramedIpAddress as u8, vec![192, 0, 2, 10]).unwrap(),
        );

        let result = handler
            .handle_stop("session123", "testuser", nas(), &packet)
            .await;
        assert!(result.is_ok());

        let content = tokio::fs::read_to_string(&file_path)
            .await
            .expect("Failed to read file");

        assert!(content.contains("\"event\":\"stop\""));
        assert!(content.contains("\"session_time\":100"));
        assert!(content.contains("\"input_octets\":256"));
        assert!(content.contains("\"framed_ip\":\"192.0.2.10\""));
    }

    /// The new keys are additions: `timestamp` stays the arrival, and a line
    /// of an earlier version still parses.
    #[tokio::test]
    async fn record_has_nas_identity_and_event_time() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let mut packet = create_test_packet();
        for (kind, value) in [
            (AttributeType::NasIpAddress, vec![10, 0, 0, 1]),
            (AttributeType::AcctDelayTime, vec![0, 0, 0, 30]),
        ] {
            packet.add_attribute(Attribute::new(kind as u8, value).unwrap());
        }
        handler.handle_accounting_on(nas(), &packet).await.unwrap();
        handler
            .handle_accounting_on(nas(), &create_test_packet())
            .await
            .unwrap();
        let records: Vec<AccountingRecord> = lines(&path)
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records[0].nas_ip, nas());
        assert_eq!(records[0].nas_id.as_deref(), Some("ip:10.0.0.1"));
        assert_eq!(records[0].acct_delay_time, Some(30));
        assert_eq!(records[0].event_time, Some(records[0].timestamp - 30));
        assert_eq!(
            (&records[1].nas_id, records[1].acct_delay_time),
            (&None, None)
        );
        assert_eq!(records[1].event_time, Some(records[1].timestamp));

        let old = r#"{"timestamp":1,"event":"accounting_on","nas_ip":"192.0.2.1"}"#;
        let old: AccountingRecord = serde_json::from_str(old).unwrap();
        assert_eq!((old.nas_id, old.event_time), (None, None));
    }

    #[tokio::test]
    async fn creates_file_mode_0600() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let _handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn appends_one_line_per_event() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let packet = create_test_packet();
        assert!(handler.handle_start("s", "u", nas(), &packet).await.is_ok());
        assert!(
            handler
                .handle_interim_update("s", "u", nas(), &packet)
                .await
                .is_ok()
        );
        assert!(handler.handle_stop("s", "u", nas(), &packet).await.is_ok());
        assert!(handler.handle_accounting_on(nas(), &packet).await.is_ok());
        assert!(handler.handle_accounting_off(nas(), &packet).await.is_ok());
        let lines = lines(&path);
        assert_eq!(lines.len(), 5);
        let events: Vec<AccountingEvent> = lines
            .iter()
            .map(|l| serde_json::from_str::<AccountingRecord>(l).unwrap().event)
            .collect();
        assert_eq!(
            events,
            [
                AccountingEvent::Start,
                AccountingEvent::InterimUpdate,
                AccountingEvent::Stop,
                AccountingEvent::AccountingOn,
                AccountingEvent::AccountingOff,
            ]
        );
        assert!(lines[1].contains("\"event\":\"interim_update\""));
        assert!(lines[3].contains("\"event\":\"accounting_on\""));
    }

    #[tokio::test]
    async fn existing_private_file_is_appended() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        std::fs::write(&path, "{\"earlier\":1}\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let packet = create_test_packet();
        assert!(handler.handle_start("s", "u", nas(), &packet).await.is_ok());
        assert_eq!(lines(&path).len(), 2);
    }

    #[tokio::test]
    async fn refuses_symlink_final_component() {
        let dir = private_dir();
        let target = dir.path().join("target.jsonl");
        std::fs::write(&target, "keep\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("acct.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let msg = open_err(link).await;
        assert!(msg.contains("cannot open"), "{msg}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep\n");
    }

    #[tokio::test]
    async fn refuses_dangling_symlink() {
        let dir = private_dir();
        let target = dir.path().join("absent.jsonl");
        let link = dir.path().join("acct.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let msg = open_err(link).await;
        assert!(msg.contains("cannot open"), "{msg}");
        assert!(!target.exists(), "the symlink target must not be created");
    }

    #[tokio::test]
    async fn refuses_directory_at_path() {
        let dir = private_dir();
        let sub = dir.path().join("acct.jsonl");
        std::fs::create_dir(&sub).unwrap();
        let msg = open_err(sub).await;
        assert!(msg.contains("accounting_log_path"), "{msg}");
    }

    #[tokio::test]
    async fn refuses_fifo_at_path() {
        let dir = private_dir();
        let fifo = dir.path().join("acct.jsonl");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            FileAccountingHandler::new(fifo),
        )
        .await
        .expect("opening a FIFO must not block");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn refuses_hard_linked_file() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&path, dir.path().join("alias")).unwrap();
        let msg = open_err(path).await;
        assert!(msg.contains("hard links"), "{msg}");
    }

    #[tokio::test]
    async fn refuses_existing_file_with_group_or_other_bits() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let msg = open_err(path).await;
        assert!(msg.contains("chmod 600"), "{msg}");
        assert!(msg.contains("mode 644"), "{msg}");
    }

    #[tokio::test]
    async fn refuses_parent_writable_by_others_without_sticky() {
        let dir = private_dir();
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let msg = open_err(shared.join("acct.jsonl")).await;
        assert!(msg.contains("without the sticky bit"), "{msg}");
        assert!(!shared.join("acct.jsonl").exists());
    }

    #[tokio::test]
    async fn accepts_parent_with_sticky_bit() {
        let dir = private_dir();
        let shared = dir.path().join("sticky");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(
            FileAccountingHandler::new(shared.join("acct.jsonl"))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn refuses_missing_parent() {
        let dir = private_dir();
        let path = dir.path().join("missing").join("acct.jsonl");
        let msg = open_err(path).await;
        assert!(msg.contains("cannot resolve the parent directory"), "{msg}");
        assert!(!dir.path().join("missing").exists());
    }

    #[tokio::test]
    async fn refuses_relative_path() {
        let msg = open_err(PathBuf::from("acct.jsonl")).await;
        assert!(msg.contains("must be an absolute path"), "{msg}");
    }

    /// Hostile values cannot add or split a record. The expected text is
    /// written by hand, independent of serde.
    #[test]
    fn encode_line_escapes_line_separators() {
        let username = "a\nb\rc\u{85}d\u{2028}e\u{2029}f\u{7f}g\"},{\"event\":\"stop";
        let session_id = "s\n{\"event\":\"forged\"}";
        let record = AccountingRecord::new(AccountingEvent::Start, nas(), &create_test_packet())
            .unwrap()
            .with_session(session_id.to_string(), username.to_string());
        let line = encode_line(&record).unwrap();

        assert!(
            line.contains(
                r#""username":"a\nb\rc\u0085d\u2028e\u2029f\u007fg\"},{\"event\":\"stop""#
            )
        );
        assert!(line.contains(r#""session_id":"s\n{\"event\":\"forged\"}""#));
        let body = line.strip_suffix('\n').unwrap();
        for c in ['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}', '\u{7f}'] {
            assert!(!body.contains(c), "raw U+{:04X} in the line", u32::from(c));
        }
        assert!(line.ends_with('\n') && !body.ends_with('\n'));

        let back: AccountingRecord = serde_json::from_str(body).unwrap();
        assert_eq!(back.username.as_deref(), Some(username));
        assert_eq!(back.session_id.as_deref(), Some(session_id));
    }

    #[test]
    fn frame_line_terminates_torn_line() {
        assert_eq!(frame_line("{}\n", true), "\n{}\n");
        assert_eq!(frame_line("{}\n", false), "{}\n");
    }

    #[tokio::test]
    async fn malformed_counter_writes_nothing() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let mut packet = create_test_packet();
        packet.add_attribute(
            Attribute::new(AttributeType::AcctInputOctets as u8, vec![0, 0, 1]).unwrap(),
        );
        let result = handler.handle_stop("s", "u", nas(), &packet).await;
        assert!(matches!(
            result,
            Err(AccountingError::InvalidAttributeValue {
                attribute: "Acct-Input-Octets",
                ..
            })
        ));
        assert!(lines(&path).is_empty());
    }

    // --- QA additions ---

    /// Each single group or other permission bit on an existing file is
    /// refused (boundary of `mode & 0o077`), and the file is left as is.
    #[tokio::test]
    async fn qa_refuses_each_group_or_other_bit() {
        for mode in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601] {
            let dir = private_dir();
            let path = dir.path().join("acct.jsonl");
            std::fs::write(&path, "keep\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let msg = open_err(path.clone()).await;
            assert!(msg.contains("chmod 600"), "{mode:o}: {msg}");
            assert!(msg.contains(&format!("mode {mode:o}")), "{mode:o}: {msg}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep\n");
            let meta = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!(meta.mode() & 0o777, mode, "mode not changed");
        }
    }

    /// A group-writable parent without the sticky bit is refused as well as
    /// a world-writable one; a 0755 parent is accepted.
    #[tokio::test]
    async fn qa_parent_mode_boundaries() {
        let dir = private_dir();
        for (mode, ok) in [
            (0o770, false),
            (0o730, false),
            (0o703, false),
            (0o755, true),
        ] {
            let sub = dir.path().join(format!("p{mode:o}"));
            std::fs::create_dir(&sub).unwrap();
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(mode)).unwrap();
            let result = FileAccountingHandler::new(sub.join("acct.jsonl")).await;
            assert_eq!(result.is_ok(), ok, "parent mode {mode:o}");
            if !ok {
                assert!(!sub.join("acct.jsonl").exists(), "nothing created");
            }
        }
    }

    /// The parent is canonicalized before it is checked: a symlinked parent
    /// that leads to a world-writable directory is refused, and one that
    /// leads to a private directory resolves to the canonical path.
    #[tokio::test]
    async fn qa_symlinked_parent_is_checked_at_its_target() {
        let dir = private_dir();
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let via = dir.path().join("via");
        std::os::unix::fs::symlink(&shared, &via).unwrap();
        let msg = open_err(via.join("acct.jsonl")).await;
        assert!(msg.contains("without the sticky bit"), "{msg}");
        assert!(!shared.join("acct.jsonl").exists());

        let private = dir.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&private, &alias).unwrap();
        let handler = FileAccountingHandler::new(alias.join("acct.jsonl"))
            .await
            .unwrap();
        let canonical = std::fs::canonicalize(&private).unwrap().join("acct.jsonl");
        assert_eq!(handler.path(), canonical.as_path());
    }

    /// A parent that is a regular file, and a path with no file name, are
    /// refused.
    #[tokio::test]
    async fn qa_refuses_file_as_parent_and_root() {
        let dir = private_dir();
        let file = dir.path().join("plain");
        std::fs::write(&file, "").unwrap();
        let msg = open_err(file.join("acct.jsonl")).await;
        assert!(msg.contains("accounting_log_path"), "{msg}");
        let msg = open_err(PathBuf::from("/")).await;
        assert!(msg.contains("must be an absolute path"), "{msg}");
    }

    /// CWE-117: a control character in the configured path is escaped in
    /// the refusal, so the startup log line cannot be split.
    #[tokio::test]
    async fn refusal_escapes_the_path() {
        let msg = open_err(PathBuf::from("relative\nforged: line")).await;
        assert!(msg.contains(r"relative\nforged: line"), "{msg}");
        assert!(!msg.contains('\n'), "{msg}");
    }

    /// Every C0 control, DEL, NEL, LINE SEPARATOR and PARAGRAPH SEPARATOR
    /// (and the other C1 controls) in User-Name and Acct-Session-Id: the
    /// body has no raw line-breaking or C0/DEL character, it is a single
    /// line, and it decodes back to the original values.
    #[test]
    fn qa_encode_line_escapes_every_control_and_separator() {
        let mut hostile: String = (0u32..0x20).filter_map(char::from_u32).collect();
        hostile.extend((0x7fu32..=0x9f).filter_map(char::from_u32));
        hostile.push_str("\u{2028}\u{2029}\"}\n{\"event\":\"forged\"}");
        let record = AccountingRecord::new(AccountingEvent::Stop, nas(), &create_test_packet())
            .unwrap()
            .with_session(hostile.clone(), hostile.clone());
        let line = encode_line(&record).unwrap();
        let body = line.strip_suffix('\n').unwrap();
        assert_eq!(line.matches('\n').count(), 1, "exactly one terminator");
        for c in body.chars() {
            let cp = u32::from(c);
            assert!(
                cp >= 0x20 && cp != 0x7f && cp != 0x85 && cp != 0x2028 && cp != 0x2029,
                "raw U+{cp:04X} in the line"
            );
        }
        assert!(body.contains(r"\u0085") && body.contains(r"\u2028") && body.contains(r"\u007f"));
        let back: AccountingRecord = serde_json::from_str(body).unwrap();
        assert_eq!(back.username.as_deref(), Some(hostile.as_str()));
        assert_eq!(back.session_id.as_deref(), Some(hostile.as_str()));
        assert_eq!(back.event, AccountingEvent::Stop);
    }

    /// Through the handler: hostile values on Start, Interim-Update and
    /// Stop give exactly three lines, each one record with the original
    /// values and the right event (no forged or split record).
    #[tokio::test]
    async fn qa_hostile_values_through_handler_stay_one_line_per_event() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let user = "u\r\n{\"event\":\"forged\"}\u{85}\u{2028}x\u{2029}\u{7f}";
        let sess = "s\n{\"event\":\"accounting_off\"}";
        let packet = create_test_packet();
        handler
            .handle_start(sess, user, nas(), &packet)
            .await
            .unwrap();
        handler
            .handle_interim_update(sess, user, nas(), &packet)
            .await
            .unwrap();
        handler
            .handle_stop(sess, user, nas(), &packet)
            .await
            .unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw.iter().filter(|b| **b == b'\n').count(), 3);
        assert!(!raw.contains(&b'\r'));
        let text = String::from_utf8(raw).unwrap();
        for bad in ['\u{85}', '\u{2028}', '\u{2029}', '\u{7f}'] {
            assert!(!text.contains(bad));
        }
        let events: Vec<AccountingEvent> = text
            .lines()
            .map(|l| {
                let r: AccountingRecord = serde_json::from_str(l).unwrap();
                assert_eq!(r.username.as_deref(), Some(user));
                assert_eq!(r.session_id.as_deref(), Some(sess));
                r.event
            })
            .collect();
        assert_eq!(
            events,
            [
                AccountingEvent::Start,
                AccountingEvent::InterimUpdate,
                AccountingEvent::Stop
            ]
        );
    }

    /// Concurrent events never interleave: the lock is held across write
    /// and sync, so N concurrent large records give N whole lines.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn qa_concurrent_writes_never_interleave() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = Arc::new(FileAccountingHandler::new(path.clone()).await.unwrap());
        let big = "x".repeat(16 * 1024);
        let mut tasks = Vec::new();
        for i in 0..32 {
            let handler = Arc::clone(&handler);
            let user = format!("{i}-{big}");
            tasks.push(tokio::spawn(async move {
                handler
                    .handle_start(&format!("s{i}"), &user, nas(), &create_test_packet())
                    .await
                    .unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let lines = lines(&path);
        assert_eq!(lines.len(), 32);
        let mut ids: Vec<String> = lines
            .iter()
            .map(|l| {
                serde_json::from_str::<AccountingRecord>(l)
                    .unwrap()
                    .session_id
                    .unwrap()
            })
            .collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 32, "every record whole and distinct");
    }

    /// After a failed write (`needs_newline`), the next record starts on a
    /// fresh line and the flag is cleared by the successful write.
    #[tokio::test]
    async fn qa_torn_line_is_terminated_before_next_record() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        // Simulate a torn previous write.
        {
            let mut state = handler.state.lock().await;
            state.file.write_all(b"{\"torn").await.unwrap();
            state.needs_newline = true;
        }
        handler
            .handle_start("s", "u", nas(), &create_test_packet())
            .await
            .unwrap();
        assert!(!handler.state.lock().await.needs_newline);
        let lines = lines(&path);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "{\"torn");
        let rec: AccountingRecord = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(rec.event, AccountingEvent::Start);
    }

    /// A malformed Framed-IP-Address (not 4 octets) is refused for NAS
    /// events too, and nothing is written.
    #[tokio::test]
    async fn qa_malformed_framed_ip_writes_nothing() {
        let dir = private_dir();
        let path = dir.path().join("acct.jsonl");
        let handler = FileAccountingHandler::new(path.clone()).await.unwrap();
        let mut packet = create_test_packet();
        packet.add_attribute(
            Attribute::new(AttributeType::FramedIpAddress as u8, vec![192, 0, 2]).unwrap(),
        );
        assert!(handler.handle_accounting_on(nas(), &packet).await.is_err());
        assert!(
            handler
                .handle_start("s", "u", nas(), &packet)
                .await
                .is_err()
        );
        assert!(lines(&path).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn write_failure_on_dev_full_is_err() {
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .await
            .unwrap();
        let handler = FileAccountingHandler::from_file_for_test(file);
        let packet = create_test_packet();
        let username = ["dev-full-user-", &std::process::id().to_string()].concat();
        for _ in 0..2 {
            let err = handler
                .handle_start("s-full", &username, nas(), &packet)
                .await
                .unwrap_err();
            assert!(!err.to_string().contains(&username));
        }
        assert!(handler.state.lock().await.needs_newline);
    }
}
