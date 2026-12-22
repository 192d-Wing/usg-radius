//! Composite accounting handler: the durable store first, then the
//! in-memory live view.
//!
//! RFC 2866 §2: the server answers an Accounting-Request only once it has
//! recorded it. [`DurableAccounting`] awaits the selected store (file or
//! PostgreSQL) first and returns its error or `Failure` unchanged, so the
//! server sends nothing. Only after the store succeeded is the event
//! applied to the live view behind `/api/v1/sessions`; the live view's
//! semantic errors (a Stop for an unknown session, a re-sent Start, a
//! session limit) are logged and never suppress the response, because the
//! record is already stored. With no store (`accounting_backend =
//! "memory"`) the live view is the only, non-durable, record.

use super::attrs::AcctFields;
use super::origin::EventTime;
use super::{AccountingHandler, AccountingResult, Session, SimpleAccountingHandler};
use crate::ldap_auth::LogEscaped;
use radius_proto::{AccountingError, Packet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use tracing::{debug, warn};

type AcctFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + 'a>>;

/// Durable store, then live view. See the module documentation.
pub struct DurableAccounting {
    live: Arc<SimpleAccountingHandler>,
    store: Option<Arc<dyn AccountingHandler>>,
}

impl DurableAccounting {
    /// `store` is the durable backend (`None` in memory mode); `live` is the
    /// per-pod view served by the management API.
    pub fn new(
        live: Arc<SimpleAccountingHandler>,
        store: Option<Arc<dyn AccountingHandler>>,
    ) -> Self {
        DurableAccounting { live, store }
    }

    /// The in-memory live view.
    pub fn live(&self) -> &Arc<SimpleAccountingHandler> {
        &self.live
    }

    /// Whether a durable store is configured.
    pub fn has_store(&self) -> bool {
        self.store.is_some()
    }

    /// Run one event: the store, then the live view. The live view's
    /// future (ours, with no effect until polled) is awaited only after the
    /// store's succeeded, so the order here is the order of effects.
    fn compose<'a>(
        &'a self,
        event: &'static str,
        (nas_ip, packet): (IpAddr, &Packet),
        store: Option<AcctFuture<'a>>,
        live: AcctFuture<'a>,
    ) -> AcctFuture<'a> {
        let time = EventTime::now(packet);
        Box::pin(async move {
            if time.is_unknown() {
                warn!(
                    event,
                    client_ip = ?nas_ip,
                    acct_delay_time = ?time.delay,
                    "Acct-Delay-Time is over 7 days or malformed: the event is recorded with \
                     its arrival time, and Accounting-On or -Off closes no session"
                );
            }
            if let Some(store) = store
                && let Some(refused) = store_outcome(store.await)
            {
                return refused;
            }
            note_live(event, live.await);
            Ok(AccountingResult::Success)
        })
    }
}

/// Malformed counters are refused in every mode, before the store or the
/// live view is even called: `Some` holds the ready refusal.
fn refuse_malformed(packet: &Packet) -> Option<AcctFuture<'static>> {
    AcctFields::from_packet(packet)
        .err()
        .map(|e| -> AcctFuture<'static> { Box::pin(std::future::ready(Err(e))) })
}

/// `None` when the store recorded the event; otherwise the result to return
/// as is (an `Err` or a `Failure`), so that no response is sent.
fn store_outcome(
    result: Result<AccountingResult, AccountingError>,
) -> Option<Result<AccountingResult, AccountingError>> {
    match result {
        Ok(AccountingResult::Success) => None,
        other => Some(other),
    }
}

/// Log, at debug and escaped, a live-view result that is not a success. It
/// never changes the outcome: the event is already recorded.
fn note_live(event: &'static str, result: Result<AccountingResult, AccountingError>) {
    match result {
        Ok(AccountingResult::Success) => {}
        Ok(AccountingResult::Failure(reason)) => debug!(
            event,
            reason = ?LogEscaped(&reason),
            "accounting live view did not apply the event; the record is not affected"
        ),
        Err(e) => debug!(
            event,
            error = ?LogEscaped(&e.to_string()),
            "accounting live view did not apply the event; the record is not affected"
        ),
    }
}

impl AccountingHandler for DurableAccounting {
    fn handle_start(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> AcctFuture<'_> {
        if let Some(refused) = refuse_malformed(packet) {
            return refused;
        }
        let store = self
            .store
            .as_ref()
            .map(|s| s.handle_start(session_id, username, nas_ip, packet));
        let live = self.live.handle_start(session_id, username, nas_ip, packet);
        self.compose("start", (nas_ip, packet), store, live)
    }

    fn handle_stop(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> AcctFuture<'_> {
        if let Some(refused) = refuse_malformed(packet) {
            return refused;
        }
        let store = self
            .store
            .as_ref()
            .map(|s| s.handle_stop(session_id, username, nas_ip, packet));
        let live = self.live.handle_stop(session_id, username, nas_ip, packet);
        self.compose("stop", (nas_ip, packet), store, live)
    }

    fn handle_interim_update(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> AcctFuture<'_> {
        if let Some(refused) = refuse_malformed(packet) {
            return refused;
        }
        let store = self
            .store
            .as_ref()
            .map(|s| s.handle_interim_update(session_id, username, nas_ip, packet));
        let live = self
            .live
            .handle_interim_update(session_id, username, nas_ip, packet);
        self.compose("interim_update", (nas_ip, packet), store, live)
    }

    fn handle_accounting_on(&self, nas_ip: IpAddr, packet: &Packet) -> AcctFuture<'_> {
        if let Some(refused) = refuse_malformed(packet) {
            return refused;
        }
        let store = self
            .store
            .as_ref()
            .map(|s| s.handle_accounting_on(nas_ip, packet));
        let live = self.live.handle_accounting_on(nas_ip, packet);
        self.compose("accounting_on", (nas_ip, packet), store, live)
    }

    fn handle_accounting_off(&self, nas_ip: IpAddr, packet: &Packet) -> AcctFuture<'_> {
        if let Some(refused) = refuse_malformed(packet) {
            return refused;
        }
        let store = self
            .store
            .as_ref()
            .map(|s| s.handle_accounting_off(nas_ip, packet));
        let live = self.live.handle_accounting_off(nas_ip, packet);
        self.compose("accounting_off", (nas_ip, packet), store, live)
    }

    fn get_active_sessions(&self) -> Pin<Box<dyn Future<Output = Vec<Session>> + Send + '_>> {
        self.live.get_active_sessions()
    }

    fn get_session(
        &self,
        session_id: &str,
    ) -> Pin<Box<dyn Future<Output = Option<Session>> + Send + '_>> {
        self.live.get_session(session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::{Attribute, AttributeType, Code};
    use std::sync::Mutex;

    /// What the recording store answers.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Ok,
        Err,
        Failure,
    }

    /// A store that records the order of calls into a shared log.
    struct Recording {
        log: Arc<Mutex<Vec<String>>>,
        mode: Mutex<Mode>,
    }

    impl Recording {
        fn new(log: Arc<Mutex<Vec<String>>>, mode: Mode) -> Self {
            Recording {
                log,
                mode: Mutex::new(mode),
            }
        }

        fn answer(&self, event: &str) -> AcctFuture<'_> {
            self.log.lock().unwrap().push(format!("store:{event}"));
            let mode = *self.mode.lock().unwrap();
            Box::pin(async move {
                match mode {
                    Mode::Ok => Ok(AccountingResult::Success),
                    Mode::Err => Err(AccountingError::InvalidAttributeValue {
                        attribute: "file_write",
                        reason: "disk full".to_string(),
                    }),
                    Mode::Failure => Ok(AccountingResult::Failure("refused".to_string())),
                }
            })
        }
    }

    impl AccountingHandler for Recording {
        fn handle_start(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
            self.answer("start")
        }
        fn handle_stop(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
            self.answer("stop")
        }
        fn handle_interim_update(&self, _: &str, _: &str, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
            self.answer("interim_update")
        }
        fn handle_accounting_on(&self, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
            self.answer("accounting_on")
        }
        fn handle_accounting_off(&self, _: IpAddr, _: &Packet) -> AcctFuture<'_> {
            self.answer("accounting_off")
        }
    }

    fn packet() -> Packet {
        Packet::new(Code::AccountingRequest, 1, [0u8; 16])
    }

    fn nas() -> IpAddr {
        "192.0.2.40".parse().unwrap()
    }

    fn durable(mode: Mode) -> (DurableAccounting, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let store: Arc<dyn AccountingHandler> = Arc::new(Recording::new(Arc::clone(&log), mode));
        let live = Arc::new(SimpleAccountingHandler::new());
        (DurableAccounting::new(live, Some(store)), log)
    }

    fn memory() -> DurableAccounting {
        DurableAccounting::new(Arc::new(SimpleAccountingHandler::new()), None)
    }

    #[tokio::test]
    async fn store_is_written_before_live() {
        let (acct, log) = durable(Mode::Ok);
        let r = acct.handle_start("s1", "u", nas(), &packet()).await;
        assert_eq!(r.unwrap(), AccountingResult::Success);
        assert_eq!(*log.lock().unwrap(), ["store:start"]);
        assert!(acct.live().get_session("s1").await.is_some());
        assert!(acct.has_store());
    }

    #[tokio::test]
    async fn store_error_is_returned_and_live_untouched() {
        let (acct, log) = durable(Mode::Err);
        let r = acct.handle_start("s1", "u", nas(), &packet()).await;
        assert!(r.is_err());
        assert_eq!(*log.lock().unwrap(), ["store:start"]);
        assert_eq!(acct.live().session_count(), 0);
    }

    #[tokio::test]
    async fn store_failure_result_is_returned_and_live_untouched() {
        let (acct, _log) = durable(Mode::Failure);
        let r = acct.handle_start("s1", "u", nas(), &packet()).await;
        assert_eq!(r.unwrap(), AccountingResult::Failure("refused".to_string()));
        assert_eq!(acct.live().session_count(), 0);
    }

    /// The old behaviour this replaces: a Stop for a session the live view
    /// never saw got no Accounting-Response.
    #[tokio::test]
    async fn live_session_not_found_is_not_fatal() {
        let acct = memory();
        let r = acct.handle_stop("unknown", "u", nas(), &packet()).await;
        assert_eq!(r.unwrap(), AccountingResult::Success);
        let r = acct
            .handle_interim_update("unknown", "u", nas(), &packet())
            .await;
        assert_eq!(r.unwrap(), AccountingResult::Success);
        assert!(!acct.has_store());
    }

    #[tokio::test]
    async fn live_duplicate_session_is_not_fatal() {
        let (acct, log) = durable(Mode::Ok);
        for _ in 0..2 {
            let r = acct.handle_start("dup", "u", nas(), &packet()).await;
            assert_eq!(r.unwrap(), AccountingResult::Success);
        }
        assert_eq!(log.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn live_session_limit_is_not_fatal() {
        let live = Arc::new(SimpleAccountingHandler::with_config(3600, 1));
        let acct = DurableAccounting::new(live, None);
        assert!(acct.handle_start("a", "u", nas(), &packet()).await.is_ok());
        let r = acct.handle_start("b", "u", nas(), &packet()).await;
        assert_eq!(r.unwrap(), AccountingResult::Success);
        assert_eq!(acct.live().session_count(), 1);
    }

    #[tokio::test]
    async fn malformed_counter_is_refused_in_every_mode() {
        let mut bad = packet();
        bad.add_attribute(
            Attribute::new(AttributeType::AcctSessionTime as u8, vec![0, 0, 1]).unwrap(),
        );
        let (with_store, log) = durable(Mode::Ok);
        for acct in [&with_store, &memory()] {
            let r = acct.handle_stop("s", "u", nas(), &bad).await;
            assert!(matches!(
                r,
                Err(AccountingError::InvalidAttributeValue {
                    attribute: "Acct-Session-Time",
                    ..
                })
            ));
        }
        assert!(log.lock().unwrap().is_empty(), "the store is never called");
    }

    #[tokio::test]
    async fn active_sessions_come_from_live() {
        let (acct, _log) = durable(Mode::Ok);
        acct.handle_start("s1", "u", nas(), &packet())
            .await
            .unwrap();
        let sessions = acct.get_active_sessions().await;
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, "s1");
        assert!(acct.get_session("s1").await.is_some());
    }

    #[tokio::test]
    async fn accounting_on_off_reach_store_and_live() {
        let (acct, log) = durable(Mode::Ok);
        acct.handle_start("s1", "u", nas(), &packet())
            .await
            .unwrap();
        assert!(acct.handle_accounting_on(nas(), &packet()).await.is_ok());
        assert!(acct.handle_accounting_off(nas(), &packet()).await.is_ok());
        assert_eq!(
            *log.lock().unwrap(),
            ["store:start", "store:accounting_on", "store:accounting_off"]
        );
        // Accounting-Off closed the NAS's sessions in the live view.
        assert_eq!(acct.live().session_count(), 0);
    }

    /// QA: for every event, a store `Err` or `Failure` is returned unchanged
    /// and the live view is not touched: a session already in the live view
    /// is neither stopped, updated nor closed by Accounting-Off.
    #[tokio::test]
    async fn qa_store_refusal_on_every_event_leaves_live_untouched() {
        for mode in [Mode::Err, Mode::Failure] {
            let (acct, log) = durable(Mode::Ok);
            acct.handle_start("s1", "u", nas(), &packet())
                .await
                .unwrap();
            assert_eq!(acct.live().session_count(), 1);
            // Switch the store to the refusing mode via a fresh composite
            // sharing the same live view.
            let refusing: Arc<dyn AccountingHandler> =
                Arc::new(Recording::new(Arc::clone(&log), mode));
            let acct = DurableAccounting::new(Arc::clone(acct.live()), Some(refusing));
            let results = [
                acct.handle_interim_update("s1", "u", nas(), &packet())
                    .await,
                acct.handle_stop("s1", "u", nas(), &packet()).await,
                acct.handle_accounting_on(nas(), &packet()).await,
                acct.handle_accounting_off(nas(), &packet()).await,
                acct.handle_start("s2", "u", nas(), &packet()).await,
            ];
            for r in results {
                match mode {
                    Mode::Err => assert!(r.is_err()),
                    _ => assert_eq!(r.unwrap(), AccountingResult::Failure("refused".into())),
                }
            }
            assert_eq!(acct.live().session_count(), 1, "s1 untouched, s2 absent");
            assert!(acct.live().get_session("s2").await.is_none());
            assert_eq!(
                *log.lock().unwrap(),
                [
                    "store:start",
                    "store:interim_update",
                    "store:stop",
                    "store:accounting_on",
                    "store:accounting_off",
                    "store:start",
                ]
            );
        }
    }

    /// QA: the strict counter parse refuses a malformed packet for every
    /// event type, with or without a store, and the store is never called.
    #[tokio::test]
    async fn qa_malformed_counter_refused_for_every_event() {
        let mut bad = packet();
        bad.add_attribute(
            Attribute::new(AttributeType::AcctOutputOctets as u8, vec![0, 0, 0, 0, 1]).unwrap(),
        );
        let (with_store, log) = durable(Mode::Ok);
        for acct in [&with_store, &memory()] {
            let results = [
                acct.handle_start("s", "u", nas(), &bad).await,
                acct.handle_interim_update("s", "u", nas(), &bad).await,
                acct.handle_stop("s", "u", nas(), &bad).await,
                acct.handle_accounting_on(nas(), &bad).await,
                acct.handle_accounting_off(nas(), &bad).await,
            ];
            for r in results {
                assert!(matches!(
                    r,
                    Err(AccountingError::InvalidAttributeValue {
                        attribute: "Acct-Output-Octets",
                        ..
                    })
                ));
            }
            assert_eq!(acct.live().session_count(), 0);
        }
        assert!(log.lock().unwrap().is_empty(), "the store is never called");
    }

    /// QA: with a durable store, live-view semantic errors (Stop and
    /// Interim-Update for a session the live view never saw) never turn a
    /// stored record into a refusal; the store is called exactly once each.
    #[tokio::test]
    async fn qa_live_errors_never_override_stored_record() {
        let (acct, log) = durable(Mode::Ok);
        let r = acct
            .handle_interim_update("ghost", "u", nas(), &packet())
            .await;
        assert_eq!(r.unwrap(), AccountingResult::Success);
        let r = acct.handle_stop("ghost", "u", nas(), &packet()).await;
        assert_eq!(r.unwrap(), AccountingResult::Success);
        assert_eq!(*log.lock().unwrap(), ["store:interim_update", "store:stop"]);
    }

    /// RFC 2866 §2 through the whole pipeline with a store that cannot
    /// write (`/dev/full`): no Accounting-Response, the counter moves, the
    /// retransmission is processed again, and the live view stays empty.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dev_full_pipeline_sends_no_response_and_reprocesses() {
        use crate::accounting::file::FileAccountingHandler;
        use crate::server::{
            ACCOUNTING_RECORDS_NOT_STORED, PortRole, RadiusServer, ServerConfig, ServerError,
            SimpleAuthHandler,
        };
        use radius_proto::auth::calculate_accounting_request_authenticator;
        use std::sync::atomic::Ordering;

        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .await
            .unwrap();
        let store: Arc<dyn AccountingHandler> =
            Arc::new(FileAccountingHandler::from_file_for_test(file));
        let live = Arc::new(SimpleAccountingHandler::new());
        let acct = Arc::new(DurableAccounting::new(Arc::clone(&live), Some(store)));
        let secret = ["dev-full-", &std::process::id().to_string()].concat();
        let config = Arc::new(
            ServerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                secret.as_bytes(),
                Arc::new(SimpleAuthHandler::new()),
            )
            .with_accounting_handler(acct),
        );

        let mut request = Packet::new(Code::AccountingRequest, 9, [0u8; 16]);
        for (kind, value) in [
            (AttributeType::AcctStatusType, vec![0, 0, 0, 1]),
            (AttributeType::AcctSessionId, b"full-1".to_vec()),
            (AttributeType::UserName, b"full-user".to_vec()),
        ] {
            request.add_attribute(Attribute::new(kind as u8, value).unwrap());
        }
        request.authenticator =
            calculate_accounting_request_authenticator(&request, secret.as_bytes());
        let bytes = request.encode().unwrap();
        let source = "127.0.0.1:40000".parse().unwrap();

        let before = ACCOUNTING_RECORDS_NOT_STORED.load(Ordering::Relaxed);
        for _ in 0..2 {
            let r = RadiusServer::process_request(
                &bytes,
                source,
                secret.as_bytes(),
                PortRole::Any,
                &config,
            )
            .await;
            assert!(matches!(r, Err(ServerError::AccountingNotStored)));
        }
        assert!(ACCOUNTING_RECORDS_NOT_STORED.load(Ordering::Relaxed) >= before + 2);
        assert_eq!(live.session_count(), 0);
    }

    /// CWE-117: a live-view refusal or error, which can carry peer text,
    /// stays inside one quoted field.
    #[test]
    fn live_view_log_quotes_reason_and_error() {
        use crate::log_escape::test_support::{
            assert_hostile_field_contained, capture_logs, hostile_value,
        };
        const LIVE: &str = "accounting live view did not apply the event";
        let (_, log) = capture_logs(|| {
            note_live(
                "start",
                Ok(AccountingResult::Failure(hostile_value("refused"))),
            );
        });
        assert_hostile_field_contained(&log, LIVE, "reason");
        let (_, log) = capture_logs(|| {
            note_live(
                "start",
                Err(AccountingError::InvalidAttributeValue {
                    attribute: "x",
                    reason: hostile_value("bad"),
                }),
            );
        });
        assert_hostile_field_contained(&log, LIVE, "error");
    }
}
