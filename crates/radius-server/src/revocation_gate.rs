//! Where CRL and OCSP network requests wait.
//!
//! rustls calls the certificate verifier synchronously, so a slow responder
//! blocks the thread that runs the handshake. [`RevocationGate`] hands that
//! thread's other tasks to another one meanwhile, and bounds how many
//! requests wait at once, so a responder that never answers can use up
//! neither the async workers nor the blocking thread pool.

use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::audit::{EventSampler, Sample};

/// Most network requests one verifier has waiting. Each occupies a thread of
/// tokio's blocking pool (512 by default, shared by every gate), and a worker
/// that found the pool full would stall. Below the default
/// `max_concurrent_connections` (100), so that slow checks cannot use up a
/// NAS's whole allowance.
pub(crate) const MAX_WAITING_REQUESTS: usize = 32;

/// Bounds the revocation requests of one verifier and runs them off the async
/// workers.
#[derive(Debug)]
pub(crate) struct RevocationGate {
    permits: Semaphore,
    /// Whose certificates the verifier checks, for the log.
    peer: &'static str,
    /// Peers decide how often a check is refused. Per gate, so that refusals
    /// by one do not hide those by another.
    refused_log: EventSampler,
}

impl RevocationGate {
    /// The gate of a verifier that checks the certificates of `peer`.
    pub(crate) fn new(peer: &'static str) -> Self {
        Self {
            permits: Semaphore::new(MAX_WAITING_REQUESTS),
            peer,
            refused_log: EventSampler::new(),
        }
    }

    /// Fill the gate, as [`MAX_WAITING_REQUESTS`] waiting requests do, until
    /// the returned permit is dropped.
    #[cfg(all(test, feature = "revocation"))]
    pub(crate) fn fill(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.permits
            .try_acquire_many(MAX_WAITING_REQUESTS as u32)
            .expect("no request is waiting")
    }

    /// Run `request`, or return without running it when
    /// [`MAX_WAITING_REQUESTS`] are waiting: queueing here would only move
    /// the unbounded wait. The permit is released also when `request` panics.
    pub(crate) fn run(&self, request: impl FnOnce()) {
        let Ok(_permit) = self.permits.try_acquire() else {
            if let Sample::Emit { suppressed } = self.refused_log.sample() {
                warn!(
                    peer = self.peer,
                    suppressed,
                    "revocation check refused: too many are waiting for a CRL server or OCSP responder"
                );
            }
            return;
        };
        // `block_in_place` panics on a current-thread runtime, which has no
        // other thread to hand its tasks to.
        match Handle::try_current().map(|handle| handle.runtime_flavor()) {
            Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(request),
            _ => request(),
        }
    }
}

#[cfg(feature = "revocation")]
impl radius_proto::revocation::NetworkGate for RevocationGate {
    fn run(&self, request: &mut dyn FnMut()) {
        RevocationGate::run(self, request);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::PROMPT;
    use std::sync::{Arc, mpsc};
    use std::thread::JoinHandle;

    /// Whether `gate` runs a request now.
    fn runs(gate: &RevocationGate) -> bool {
        let mut ran = false;
        gate.run(|| ran = true);
        ran
    }

    /// A request that waits in the gate, on a thread of its own, until it is
    /// told to end: `true` ends it with a panic.
    struct Waiting {
        end: mpsc::Sender<bool>,
        thread: JoinHandle<()>,
    }

    impl Waiting {
        fn start(gate: &Arc<RevocationGate>) -> Self {
            let gate = Arc::clone(gate);
            let (started, has_started) = mpsc::channel();
            let (end, ended) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                gate.run(move || {
                    started.send(()).unwrap();
                    let panics = ended.recv().unwrap_or(false);
                    assert!(!panics, "the test asked this request to panic");
                });
            });
            has_started
                .recv_timeout(PROMPT)
                .expect("the gate runs the request");
            Self { end, thread }
        }

        /// End the request; whether it returned without a panic.
        fn finish(self, panics: bool) -> bool {
            self.end.send(panics).unwrap();
            self.thread.join().is_ok()
        }
    }

    /// The gate runs as many requests at once as its bound says, refuses the
    /// next one without waiting, and has room again after one ended, by
    /// returning or by a panic.
    #[test]
    fn bound_is_enforced_and_every_end_releases_a_permit() {
        let gate = Arc::new(RevocationGate::new("test"));
        let mut waiting: Vec<_> = (0..MAX_WAITING_REQUESTS)
            .map(|_| Waiting::start(&gate))
            .collect();
        assert!(!runs(&gate), "one more than the bound");

        for panics in [false, true] {
            assert_eq!(waiting.pop().unwrap().finish(panics), !panics);
            assert!(runs(&gate), "room after an end, by panic: {panics}");
            waiting.push(Waiting::start(&gate));
            assert!(!runs(&gate), "full again");
        }
        for request in waiting {
            assert!(request.finish(false));
        }
        assert_eq!(gate.permits.available_permits(), MAX_WAITING_REQUESTS);
    }

    /// `block_in_place` would panic on a current-thread runtime.
    #[test]
    fn requests_run_with_and_without_a_runtime() {
        assert!(runs(&RevocationGate::new("test")), "no runtime");
        let current_thread = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            current_thread.block_on(async { runs(&RevocationGate::new("test")) }),
            "current-thread runtime"
        );
    }

    /// While a request waits on the only worker, the runtime runs its other
    /// tasks; a panic in a request there releases the permit as well.
    #[test]
    fn waiting_request_leaves_the_only_worker_free() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let gate = Arc::new(RevocationGate::new("test"));
        let in_task = Arc::clone(&gate);
        let other_task_ran = runtime.block_on(runtime.spawn(async move {
            let mut ran = false;
            in_task.run(|| {
                let (tx, rx) = mpsc::channel();
                tokio::spawn(async move { tx.send(()) });
                ran = rx.recv_timeout(PROMPT).is_ok();
            });
            ran
        }));
        assert!(other_task_ran.unwrap(), "the worker was occupied");

        let in_task = Arc::clone(&gate);
        let panicked = runtime.block_on(runtime.spawn(async move {
            in_task.run(|| panic!("the test asked this request to panic"));
        }));
        assert!(panicked.unwrap_err().is_panic());
        assert_eq!(gate.permits.available_permits(), MAX_WAITING_REQUESTS);
    }
}
