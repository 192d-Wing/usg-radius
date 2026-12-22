//! Accounting retention (`accounting_retention_days`, PostgreSQL only).
//!
//! NIST SP 800-53 AU-11: completed sessions and events older than the
//! retention period are deleted at startup and then every
//! [`RETENTION_INTERVAL`]. An error is logged and the task carries on; the
//! next run retries. Every replica runs the task: the DELETEs are
//! idempotent and lock per row, so replicas do not conflict.

use super::postgres::PostgresAccountingHandler;
use crate::ldap_auth::LogEscaped;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Time between two retention runs.
pub const RETENTION_INTERVAL: Duration = Duration::from_secs(3600);

/// The result of one cleanup: (sessions deleted, events deleted).
pub type CleanupFuture<'a> = Pin<Box<dyn Future<Output = Result<(u64, u64), String>> + Send + 'a>>;

/// A store whose old accounting data can be deleted. Implemented for
/// [`PostgresAccountingHandler`]; the trait lets the loop be tested
/// without a database.
pub trait RetentionStore: Send + Sync {
    /// Delete completed sessions and events older than `days` days.
    fn cleanup(&self, days: u32) -> CleanupFuture<'_>;
}

impl RetentionStore for PostgresAccountingHandler {
    fn cleanup(&self, days: u32) -> CleanupFuture<'_> {
        Box::pin(async move { self.cleanup_old_data(days).await.map_err(|e| e.to_string()) })
    }
}

/// Run retention now and then every [`RETENTION_INTERVAL`] until the
/// runtime stops. A missed tick is delayed, not burst.
pub fn spawn(store: Arc<dyn RetentionStore>, days: u32) -> JoinHandle<()> {
    spawn_every(store, days, RETENTION_INTERVAL)
}

/// [`spawn`] with the period as a parameter (tests use a short one).
fn spawn_every(store: Arc<dyn RetentionStore>, days: u32, period: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // The first tick completes immediately: the startup run.
            interval.tick().await;
            run_once(store.as_ref(), days).await;
        }
    })
}

/// One retention run; never fails, so the loop never ends on an error.
async fn run_once(store: &dyn RetentionStore, days: u32) {
    match store.cleanup(days).await {
        Ok((sessions, events)) => info!(
            "accounting retention: deleted {sessions} session(s) and {events} event(s) older \
             than {days} day(s)"
        ),
        Err(e) => warn!(
            error = %LogEscaped(&e),
            "accounting retention failed; retrying in 1 h"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records each call's `days`; the first call fails.
    struct FakeStore {
        calls: Mutex<Vec<u32>>,
    }

    impl RetentionStore for FakeStore {
        fn cleanup(&self, days: u32) -> CleanupFuture<'_> {
            let mut calls = self.calls.lock().unwrap();
            calls.push(days);
            let first = calls.len() == 1;
            Box::pin(async move {
                if first {
                    Err("connection refused".to_string())
                } else {
                    Ok((1, 2))
                }
            })
        }
    }

    fn fake() -> Arc<FakeStore> {
        Arc::new(FakeStore {
            calls: Mutex::new(Vec::new()),
        })
    }

    const PERIOD: Duration = Duration::from_millis(50);

    fn calls(store: &FakeStore) -> usize {
        store.calls.lock().unwrap().len()
    }

    /// Wait (bounded) until `store` has seen `n` calls.
    async fn wait_for_calls(store: &FakeStore, n: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while calls(store) < n && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn runs_at_startup_then_every_period() {
        let store = fake();
        // A long period: only the immediate startup run can happen.
        let handle = spawn_every(store.clone(), 30, Duration::from_secs(3600));
        wait_for_calls(&store, 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(calls(&store), 1, "one startup run, then wait a period");
        handle.abort();

        let store = fake();
        let handle = spawn_every(store.clone(), 30, PERIOD);
        wait_for_calls(&store, 3).await;
        assert!(calls(&store) >= 3);
        handle.abort();
        assert_eq!(RETENTION_INTERVAL, Duration::from_secs(3600));
    }

    #[tokio::test]
    async fn continues_after_error() {
        let store = fake();
        let handle = spawn_every(store.clone(), 7, PERIOD);
        wait_for_calls(&store, 2).await;
        assert!(
            calls(&store) >= 2,
            "the first call failed; the task ran again"
        );
        assert!(!handle.is_finished(), "the task survives an error");
        handle.abort();
    }

    /// QA: a store that fails on every run (database down for hours) never
    /// ends the task; it keeps retrying each period.
    #[tokio::test]
    async fn qa_keeps_running_when_every_run_fails() {
        struct AlwaysFails(Mutex<usize>);
        impl RetentionStore for AlwaysFails {
            fn cleanup(&self, _days: u32) -> CleanupFuture<'_> {
                *self.0.lock().unwrap() += 1;
                Box::pin(async { Err("connection refused".to_string()) })
            }
        }
        let store = Arc::new(AlwaysFails(Mutex::new(0)));
        let handle = spawn_every(store.clone(), 30, PERIOD);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while *store.0.lock().unwrap() < 4 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(*store.0.lock().unwrap() >= 4, "retried after each failure");
        assert!(!handle.is_finished(), "the task survives repeated errors");
        handle.abort();
    }

    /// QA: `run_once` returns normally on both outcomes (it never panics or
    /// propagates), so the loop cannot end on an error.
    #[tokio::test]
    async fn qa_run_once_absorbs_errors() {
        let store = fake();
        run_once(store.as_ref(), 3).await; // first call fails
        run_once(store.as_ref(), 3).await; // second succeeds
        assert_eq!(*store.calls.lock().unwrap(), [3, 3]);
    }

    #[tokio::test]
    async fn passes_retention_days() {
        let store = fake();
        let handle = spawn_every(store.clone(), 365, PERIOD);
        wait_for_calls(&store, 2).await;
        handle.abort();
        let seen = store.calls.lock().unwrap().clone();
        assert!(!seen.is_empty() && seen.iter().all(|d| *d == 365));
    }
}
