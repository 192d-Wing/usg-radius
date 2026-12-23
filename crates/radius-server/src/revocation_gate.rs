//! Where certificate checks wait for CRL and OCSP requests.
//!
//! rustls calls the certificate verifier synchronously, so a slow responder
//! blocks the thread that runs the handshake. [`RevocationGate`] hands that
//! thread's other tasks to another one meanwhile, and bounds how many checks
//! wait at once, so a responder that never answers can use up neither the
//! async workers nor the blocking thread pool.
//!
//! Checks that need the same answer at the same time share one request
//! (`radius_proto::revocation`), so there are two kinds of places: for a check
//! that sends a request, and for one that waits for another's.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::runtime::{Handle, RuntimeFlavor};
use tracing::warn;

use crate::audit::{EventSampler, Sample};

/// Most network requests one verifier has open.
///
/// This and [`MAX_WAITING`] are together below the default
/// `max_concurrent_connections` (100), so that slow checks cannot use up a
/// NAS's whole allowance. Each place occupies a thread of tokio's blocking
/// pool (512 by default, shared by every gate), and a worker that found the
/// pool full would stall.
pub(crate) const MAX_REQUESTS: usize = 32;

/// Most checks of one verifier that wait for the request of another one.
pub(crate) const MAX_WAITING: usize = 64;

/// Most places one client certificate holds, of both kinds together. A check
/// runs before the peer proves that it has the private key, so a copy of a
/// certificate is enough to start one; it must not fill the gate.
pub(crate) const MAX_PER_CERTIFICATE: usize = 8;

/// What a place is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// To send a request.
    Request,
    /// To wait for the request of another check.
    Wait,
}

#[cfg(feature = "revocation")]
impl From<radius_proto::revocation::NetworkPurpose> for Purpose {
    fn from(purpose: radius_proto::revocation::NetworkPurpose) -> Self {
        match purpose {
            radius_proto::revocation::NetworkPurpose::Request => Self::Request,
            radius_proto::revocation::NetworkPurpose::Wait => Self::Wait,
        }
    }
}

/// The limit a refused check ran into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    Certificate,
    Requests,
    Waiting,
}

impl Limit {
    /// Its name in the log.
    fn name(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Requests => "requests",
            Self::Waiting => "waiting",
        }
    }
}

/// The places that are taken.
#[derive(Default)]
struct Places {
    requests: usize,
    waiting: usize,
    /// By certificate, only those that hold a place.
    per_certificate: HashMap<Vec<u8>, usize>,
}

impl Places {
    fn take(&mut self, certificate: &[u8], purpose: Purpose) -> Result<(), Limit> {
        // First, so that a full gate is reported only when it is the reason.
        let held = self.per_certificate.get(certificate).copied().unwrap_or(0);
        if held >= MAX_PER_CERTIFICATE {
            return Err(Limit::Certificate);
        }
        let (taken, most, limit) = match purpose {
            Purpose::Request => (&mut self.requests, MAX_REQUESTS, Limit::Requests),
            Purpose::Wait => (&mut self.waiting, MAX_WAITING, Limit::Waiting),
        };
        if *taken >= most {
            return Err(limit);
        }
        *taken += 1;
        self.per_certificate.insert(certificate.to_vec(), held + 1);
        Ok(())
    }

    fn give_back(&mut self, certificate: &[u8], purpose: Purpose) {
        let taken = match purpose {
            Purpose::Request => &mut self.requests,
            Purpose::Wait => &mut self.waiting,
        };
        *taken = taken.saturating_sub(1);
        if let Some(held) = self.per_certificate.get_mut(certificate) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.per_certificate.remove(certificate);
            }
        }
    }
}

/// Counts only: the certificates are not for logs.
impl std::fmt::Debug for Places {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Places")
            .field("requests", &self.requests)
            .field("waiting", &self.waiting)
            .field("certificates", &self.per_certificate.len())
            .finish()
    }
}

/// Nothing panics while it changes the counts, so a poisoned lock is as good.
fn lock(places: &Mutex<Places>) -> MutexGuard<'_, Places> {
    places.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A place in the gate. Dropping it, also in a panic, gives it back.
pub(crate) struct Place {
    places: Arc<Mutex<Places>>,
    certificate: Vec<u8>,
    purpose: Purpose,
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.places).give_back(&self.certificate, self.purpose);
    }
}

/// Without the certificate, which is not for logs.
impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// Bounds the checks of one verifier that need the network and runs them off
/// the async workers.
#[derive(Debug)]
pub(crate) struct RevocationGate {
    places: Arc<Mutex<Places>>,
    /// Whose certificates the verifier checks, for the log.
    peer: &'static str,
    /// Peers decide how often a check is refused. Per gate and [`Limit`], so
    /// that refusals of one certificate do not hide that the gate is full.
    refused_log: [EventSampler; 3],
}

impl RevocationGate {
    /// The gate of a verifier that checks the certificates of `peer`.
    pub(crate) fn new(peer: &'static str) -> Self {
        Self {
            places: Arc::default(),
            peer,
            refused_log: [const { EventSampler::new() }; 3],
        }
    }

    /// A place for a check of `certificate`, or `None` when a limit is
    /// reached: queueing here would only move the unbounded wait.
    pub(crate) fn admit(&self, certificate: &[u8], purpose: Purpose) -> Option<Place> {
        let taken = lock(&self.places).take(certificate, purpose);
        match taken {
            Ok(()) => Some(Place {
                places: Arc::clone(&self.places),
                certificate: certificate.to_vec(),
                purpose,
            }),
            Err(limit) => {
                self.log_refusal(limit);
                None
            }
        }
    }

    fn log_refusal(&self, limit: Limit) {
        let [certificate, requests, waiting] = &self.refused_log;
        let sampler = match limit {
            Limit::Certificate => certificate,
            Limit::Requests => requests,
            Limit::Waiting => waiting,
        };
        if let Sample::Emit { suppressed } = sampler.sample() {
            warn!(
                peer = self.peer,
                limit = limit.name(),
                suppressed,
                "revocation check refused: too many are waiting for a CRL server or OCSP responder"
            );
        }
    }

    /// Run `wait`, which blocks, away from the async workers.
    pub(crate) fn block(&self, wait: impl FnOnce()) {
        // `block_in_place` panics on a current-thread runtime, which has no
        // other thread to hand its tasks to.
        match Handle::try_current().map(|handle| handle.runtime_flavor()) {
            Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(wait),
            _ => wait(),
        }
    }

    /// Run `request` for `certificate`, as the verifier runs a request of its
    /// own; whether it was admitted.
    #[cfg(test)]
    pub(crate) fn run(&self, certificate: &[u8], request: impl FnOnce()) -> bool {
        let Some(_place) = self.admit(certificate, Purpose::Request) else {
            return false;
        };
        self.block(request);
        true
    }

    /// Take every place for a request, for made-up certificates, until the
    /// result is dropped.
    #[cfg(all(test, feature = "revocation"))]
    pub(crate) fn fill(&self) -> Vec<Place> {
        (0..MAX_REQUESTS)
            .map(|n| {
                let certificate = format!("made up {}", n / MAX_PER_CERTIFICATE);
                self.admit(certificate.as_bytes(), Purpose::Request)
                    .expect("no request is open")
            })
            .collect()
    }

    /// The places taken for requests and for waiting.
    #[cfg(test)]
    pub(crate) fn taken(&self) -> (usize, usize) {
        let places = lock(&self.places);
        (places.requests, places.waiting)
    }
}

#[cfg(feature = "revocation")]
impl radius_proto::revocation::NetworkGate for RevocationGate {
    fn admit(
        &self,
        certificate: &[u8],
        purpose: radius_proto::revocation::NetworkPurpose,
    ) -> Option<Box<dyn Send>> {
        let place = RevocationGate::admit(self, certificate, purpose.into())?;
        Some(Box::new(place))
    }

    fn block(&self, wait: &mut dyn FnMut()) {
        RevocationGate::block(self, wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::PROMPT;
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    const PURPOSES: [Purpose; 2] = [Purpose::Request, Purpose::Wait];

    /// Whether `gate` has a place for `certificate` now.
    fn admits(gate: &RevocationGate, certificate: &str, purpose: Purpose) -> bool {
        gate.admit(certificate.as_bytes(), purpose).is_some()
    }

    /// Whether `gate` runs a request now.
    fn runs(gate: &RevocationGate) -> bool {
        let mut ran = false;
        let admitted = gate.run(b"some certificate", || ran = true);
        assert_eq!(admitted, ran);
        ran
    }

    /// Nothing is counted any more, and no certificate is remembered.
    fn assert_empty(gate: &RevocationGate) {
        assert_eq!(gate.taken(), (0, 0));
        assert!(lock(&gate.places).per_certificate.is_empty());
    }

    /// A check that blocks in the gate, on a thread of its own, until it is
    /// told to end: `true` ends it with a panic.
    struct Waiting {
        end: mpsc::Sender<bool>,
        thread: JoinHandle<()>,
    }

    impl Waiting {
        fn start(gate: &Arc<RevocationGate>, certificate: &str, purpose: Purpose) -> Self {
            let (gate, certificate) = (Arc::clone(gate), certificate.to_string());
            let (started, has_started) = mpsc::channel();
            let (end, ended) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                let _place = gate.admit(certificate.as_bytes(), purpose);
                assert!(_place.is_some(), "the gate has a place");
                gate.block(move || {
                    started.send(()).unwrap();
                    let panics = ended.recv().unwrap_or(false);
                    assert!(!panics, "the test asked this check to panic");
                });
            });
            has_started
                .recv_timeout(PROMPT)
                .expect("the gate admits and runs the check");
            Self { end, thread }
        }

        /// End the check; whether it returned without a panic.
        fn finish(self, panics: bool) -> bool {
            self.end.send(panics).unwrap();
            self.thread.join().is_ok()
        }
    }

    /// Fill `gate` up to `bound` with checks that `start(n)` begins; the next
    /// one, of `certificate`, is refused without waiting, and has room again
    /// after one ended, by returning or by a panic.
    fn assert_bound(
        gate: &Arc<RevocationGate>,
        bound: usize,
        start: impl Fn(usize) -> Waiting,
        certificate: &str,
        purpose: Purpose,
    ) {
        let mut waiting: Vec<_> = (0..bound).map(&start).collect();
        assert!(
            !admits(gate, certificate, purpose),
            "one more than the bound"
        );
        for panics in [false, true] {
            assert_eq!(waiting.pop().unwrap().finish(panics), !panics);
            assert!(
                admits(gate, certificate, purpose),
                "room after an end, by panic: {panics}"
            );
            waiting.push(start(bound - 1));
            assert!(!admits(gate, certificate, purpose), "full again");
        }
        for check in waiting {
            assert!(check.finish(false));
        }
        assert_empty(gate);
    }

    /// The gate has as many places of each kind as its bounds say, and one
    /// kind does not use up the other's.
    #[test]
    fn bound_is_enforced_and_every_end_releases_a_place() {
        assert_eq!((MAX_REQUESTS, MAX_WAITING), (32, 64));
        for (purpose, bound) in [
            (Purpose::Request, MAX_REQUESTS),
            (Purpose::Wait, MAX_WAITING),
        ] {
            let gate = Arc::new(RevocationGate::new("test"));
            // Each of another certificate, so that only this bound counts.
            let start = |n: usize| Waiting::start(&gate, &format!("certificate {n}"), purpose);
            assert_bound(&gate, bound, start, "the next", purpose);

            let full: Vec<_> = (0..bound).map(start).collect();
            for other in PURPOSES {
                let has_room = admits(&gate, "the next", other);
                assert_eq!(has_room, other != purpose, "{other:?} beside {purpose:?}");
            }
            for check in full {
                assert!(check.finish(false));
            }
        }
    }

    /// One certificate has a bound of its own, for both kinds of places
    /// together. Others are not affected by it.
    #[test]
    fn one_certificate_cannot_fill_the_gate() {
        assert_eq!(MAX_PER_CERTIFICATE, 8);
        let gate = Arc::new(RevocationGate::new("test"));
        let start = |n: usize| Waiting::start(&gate, "copied", PURPOSES[n % 2]);
        for purpose in PURPOSES {
            assert_bound(&gate, MAX_PER_CERTIFICATE, start, "copied", purpose);
        }

        let full: Vec<_> = (0..MAX_PER_CERTIFICATE).map(start).collect();
        for purpose in PURPOSES {
            assert!(!admits(&gate, "copied", purpose));
            assert!(admits(&gate, "another", purpose));
        }
        // What the certificate was refused did not use up anything.
        assert_eq!(gate.taken(), (4, 4));
        for check in full {
            assert!(check.finish(false));
        }
        assert_empty(&gate);
    }

    /// The certificates are compared and never printed, as text or as octets.
    #[test]
    fn debug_output_has_no_certificate() {
        let gate = RevocationGate::new("test");
        let certificate = "certificate name";
        let place = gate.admit(certificate.as_bytes(), Purpose::Wait).unwrap();
        let printed = format!("{gate:?} {gate:#?} {place:?} {place:#?}");
        assert!(printed.contains("certificates: 1"));
        let octets = format!("{:?}", certificate.as_bytes());
        assert!(!printed.contains(certificate));
        assert!(!printed.contains(octets.trim_matches(['[', ']'])));
    }

    /// Each limit is logged by its name and sampled for itself: refusals of
    /// one certificate do not hide that the gate is full. The certificate is
    /// not in the log.
    #[test]
    fn refusals_are_logged_once_for_each_limit() {
        let gate = RevocationGate::new("test");
        let take = |name: &str, count: usize, purpose| -> Vec<Place> {
            (0..count)
                .map(|n| {
                    let certificate = format!("{name} {}", n / MAX_PER_CERTIFICATE);
                    gate.admit(certificate.as_bytes(), purpose)
                        .expect("the gate has a place")
                })
                .collect()
        };
        let ((), log) = crate::log_escape::test_support::capture_logs(|| {
            let refused_twice = |certificate: &str, purpose| {
                for _ in 0..2 {
                    assert!(!admits(&gate, certificate, purpose));
                }
            };
            let _copied = take("subject-a", MAX_PER_CERTIFICATE, Purpose::Request);
            refused_twice("subject-a 0", Purpose::Request);
            let rest = MAX_REQUESTS - MAX_PER_CERTIFICATE;
            let _requests = take("subject-b", rest, Purpose::Request);
            refused_twice("subject-d", Purpose::Request);
            let _waiting = take("subject-c", MAX_WAITING, Purpose::Wait);
            refused_twice("subject-d", Purpose::Wait);
        });
        let lines: Vec<_> = log
            .lines()
            .filter(|line| line.contains("revocation check refused"))
            .collect();
        assert_eq!(lines.len(), 3, "one line for each limit");
        for (line, limit) in lines.iter().zip(["certificate", "requests", "waiting"]) {
            assert!(line.contains(&format!("limit=\"{limit}\"")), "{limit}");
        }
        assert!(!log.contains("subject-"));
        let octets = format!("{:?}", b"subject-");
        assert!(!log.contains(octets.trim_matches(['[', ']'])));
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

    /// While a check blocks on the only worker, the runtime runs its other
    /// tasks; a panic there gives the place back as well.
    #[test]
    fn waiting_check_leaves_the_only_worker_free() {
        for purpose in PURPOSES {
            check_leaves_the_only_worker_free(purpose);
        }
    }

    fn check_leaves_the_only_worker_free(purpose: Purpose) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let gate = Arc::new(RevocationGate::new("test"));
        let in_task = Arc::clone(&gate);
        let other_task_ran = runtime.block_on(runtime.spawn(async move {
            let mut ran = false;
            let _place = in_task.admit(b"some certificate", purpose);
            in_task.block(|| {
                let (tx, rx) = mpsc::channel();
                tokio::spawn(async move { tx.send(()) });
                ran = rx.recv_timeout(PROMPT).is_ok();
            });
            ran
        }));
        assert!(
            other_task_ran.unwrap(),
            "{purpose:?}: the worker was occupied"
        );

        let in_task = Arc::clone(&gate);
        let panicked = runtime.block_on(runtime.spawn(async move {
            let _place = in_task.admit(b"some certificate", purpose);
            in_task.block(|| panic!("the test asked this check to panic"));
        }));
        assert!(panicked.unwrap_err().is_panic());
        assert_empty(&gate);
    }
}
