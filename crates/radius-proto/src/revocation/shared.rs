//! Requests shared by the checks that need them at the same time.
//!
//! The first check that needs a CRL or OCSP response sends the request; the
//! others that need the same one wait for it instead of sending their own
//! ([`Flights`]). Only verified data is shared: each check then decides for
//! itself what it means for its certificate.
//!
//! Lock order: the map of flights first, then a cache or the gate. A flight's
//! outcome is never locked while the map is, and nothing that holds one of
//! the other locks takes the map's. A panic can end the holder of any lock
//! here, but not halfway through a change, so a poisoned one is used on.

use super::error::RevocationError;
use super::verifier::{NetworkGate, NetworkPurpose, is_final};
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// What a check concludes about its certificate.
pub(super) type Verdict = Result<(), RevocationError>;

/// How long a request may take beyond the fetch timeout: the time to parse
/// the answer and verify its signature.
const MARGIN: Duration = Duration::from_secs(5);

/// A check's way to the network: the [`NetworkGate`], if any, and the
/// certificate its places count against.
#[derive(Clone, Copy)]
pub(super) struct Network<'a> {
    pub gate: Option<&'a dyn NetworkGate>,
    pub certificate: &'a [u8],
}

impl Network<'_> {
    /// A place for `purpose`, held until it is dropped. Without a gate there
    /// is no limit and no place.
    fn admit(&self, purpose: NetworkPurpose) -> Result<Option<Box<dyn Send>>, RevocationError> {
        self.gate
            .map(|gate| {
                gate.admit(self.certificate, purpose)
                    .ok_or(RevocationError::CheckLimitReached)
            })
            .transpose()
    }

    /// Run `work`, which blocks, where the gate wants it. A gate that returns
    /// without having run it refused it.
    fn block<T>(
        &self,
        work: impl FnOnce() -> Result<T, RevocationError>,
    ) -> Result<T, RevocationError> {
        let Some(gate) = self.gate else {
            return work();
        };
        let mut work = Some(work);
        let mut outcome = Err(RevocationError::CheckLimitReached);
        gate.block(&mut || {
            if let Some(work) = work.take() {
                outcome = work();
            }
        });
        outcome
    }
}

/// What [`Flights::join`] found.
pub(super) enum Joined<T> {
    /// A cached answer decided the check; no request was needed.
    Cached(Verdict),
    /// The result of the request, this check's own or a shared one.
    Answer(T),
}

/// The requests of one kind that are running, by what they ask for.
#[derive(Debug)]
pub(super) struct Flights<K, T> {
    running: Mutex<HashMap<K, Arc<Flight<T>>>>,
    /// Longest time checks wait for a request, from its start.
    limit: Duration,
}

/// One request. `outcome` is set once, when it has ended.
#[derive(Debug)]
struct Flight<T> {
    started: Instant,
    outcome: Mutex<Option<Outcome<T>>>,
    ended: Condvar,
}

#[derive(Debug, Clone)]
enum Outcome<T> {
    Done(T),
    /// It failed with an error of this [`RevocationError::kind`]. The error
    /// itself stays with the check that made the request.
    Failed(&'static str),
    /// It has no result: the check that made it panicked, or was refused.
    Abandoned,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T> Flight<T> {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            outcome: Mutex::new(None),
            ended: Condvar::new(),
        }
    }

    /// Time left of `limit`; zero once it has passed. Not computed as an
    /// `Instant`, which would overflow for a very long configured timeout.
    fn time_left(&self, limit: Duration) -> Duration {
        limit.saturating_sub(self.started.elapsed())
    }
}

impl<T: Clone> Flight<T> {
    /// Wait for the outcome, until `limit` has passed since the start. A
    /// request that ended without a result, or too late, is final: peers can
    /// cause overload, so it must not lead to "allowed" under fail-open.
    fn wait(&self, limit: Duration) -> Result<T, RevocationError> {
        let (outcome, _) = self
            .ended
            .wait_timeout_while(lock(&self.outcome), self.time_left(limit), |outcome| {
                outcome.is_none()
            })
            .unwrap_or_else(PoisonError::into_inner);
        match &*outcome {
            Some(Outcome::Done(value)) => Ok(value.clone()),
            Some(Outcome::Failed(kind)) => Err(RevocationError::SharedRequestFailed(kind)),
            Some(Outcome::Abandoned) | None => Err(RevocationError::SharedRequestAbandoned),
        }
    }
}

/// Ends the flight of the check that makes the request, when dropped: also
/// when the request panics, so nobody waits for a result that will not come.
struct Leading<'a, K: Eq + Hash, T> {
    flights: &'a Flights<K, T>,
    key: K,
    flight: Arc<Flight<T>>,
    outcome: Option<Outcome<T>>,
}

impl<K: Eq + Hash, T> Drop for Leading<'_, K, T> {
    fn drop(&mut self) {
        // The flight leaves the map before its outcome is published: a check
        // that arrives in between makes a request of its own rather than
        // inherit a failure that is over.
        let mut running = lock(&self.flights.running);
        // An overdue flight has been replaced; the new one is not ours.
        if running
            .get(&self.key)
            .is_some_and(|flight| Arc::ptr_eq(flight, &self.flight))
        {
            running.remove(&self.key);
        }
        drop(running);
        *lock(&self.flight.outcome) = Some(self.outcome.take().unwrap_or(Outcome::Abandoned));
        self.flight.ended.notify_all();
    }
}

impl<K: Eq + Hash + Clone, T: Clone> Flights<K, T> {
    /// No flights yet, for requests that end after `fetch_timeout`.
    pub(super) fn new(fetch_timeout: Duration) -> Self {
        Self::with_limit(fetch_timeout.saturating_add(MARGIN))
    }

    fn with_limit(limit: Duration) -> Self {
        Self {
            running: Mutex::default(),
            limit,
        }
    }

    /// The answer to the request `key` stands for: from the cache, from the
    /// check that is already asking, or by running `request`.
    ///
    /// Which of these it is, and the place it needs, are decided in one step
    /// under the map's lock, so that two checks cannot both start the same
    /// request, and a refused one leaves nothing behind for others to wait
    /// for. `cached` runs under that lock and must be quick. `request` must
    /// put its result into the cache before it returns, and must not call
    /// `join`.
    ///
    /// A failure is shared with the checks that wait for it, so that they do
    /// not all repeat the request at once, but it is not remembered: the next
    /// check asks again.
    pub(super) fn join(
        &self,
        key: K,
        network: Network<'_>,
        cached: impl FnOnce() -> Option<Verdict>,
        request: impl FnOnce() -> Result<T, RevocationError>,
    ) -> Result<Joined<T>, RevocationError> {
        let mut running = lock(&self.running);
        // Before looking for a flight: one that has filled the cache but not
        // yet left the map must not cost a place.
        if let Some(verdict) = cached() {
            return Ok(Joined::Cached(verdict));
        }
        if let Some(flight) = running.get(&key)
            && !flight.time_left(self.limit).is_zero()
        {
            let _place = network.admit(NetworkPurpose::Wait)?;
            let flight = Arc::clone(flight);
            drop(running);
            return network
                .block(|| flight.wait(self.limit))
                .map(Joined::Answer);
        }

        // Declared before `leading`, so that it is given back last.
        let _place = network.admit(NetworkPurpose::Request)?;
        let flight = Arc::new(Flight::new());
        running.insert(key.clone(), Arc::clone(&flight));
        let mut leading = Leading {
            flights: self,
            key,
            flight,
            outcome: None,
        };
        drop(running);
        let result = network.block(request);
        leading.outcome = Some(match &result {
            Ok(value) => Outcome::Done(value.clone()),
            // Not to be taken for an inconclusive answer by those who wait.
            Err(e) if is_final(e) => Outcome::Abandoned,
            Err(e) => Outcome::Failed(e.kind()),
        });
        drop(leading);
        result.map(Joined::Answer)
    }

    /// Number of requests that are running.
    #[cfg(test)]
    pub(super) fn running(&self) -> usize {
        lock(&self.running).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::test_pki::{PROMPT, RecordingGate, join_promptly};
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    type Numbers = Flights<&'static str, u32>;
    type Joining = JoinHandle<Result<u32, RevocationError>>;

    /// How many checks wait for one request in these tests.
    const WAITERS: usize = 12;

    fn network(gate: &RecordingGate) -> Network<'_> {
        Network {
            gate: Some(gate),
            certificate: b"some certificate",
        }
    }

    /// Join the flight "crl" with `request`; nothing is cached.
    fn join(
        flights: &Numbers,
        gate: &RecordingGate,
        request: impl FnOnce() -> Result<u32, RevocationError>,
    ) -> Result<u32, RevocationError> {
        match flights.join("crl", network(gate), || None, request)? {
            Joined::Answer(value) => Ok(value),
            Joined::Cached(_) => panic!("nothing is cached"),
        }
    }

    /// A request that is running, on a thread of its own, until the test
    /// tells it how to end.
    struct Running {
        end: mpsc::Sender<fn() -> Result<u32, RevocationError>>,
        leader: Joining,
    }

    impl Running {
        fn start(flights: &Arc<Numbers>, gate: &Arc<RecordingGate>) -> Self {
            let (flights, gate) = (Arc::clone(flights), Arc::clone(gate));
            let (started, has_started) = mpsc::channel();
            let (end, ending) = mpsc::channel::<fn() -> _>();
            let leader = std::thread::spawn(move || {
                join(&flights, &gate, || {
                    started.send(()).unwrap();
                    ending.recv().unwrap()()
                })
            });
            has_started
                .recv_timeout(PROMPT)
                .expect("the request is made");
            Self { end, leader }
        }

        /// End the request; what its own check got, or that it panicked.
        fn end(
            self,
            with: fn() -> Result<u32, RevocationError>,
        ) -> std::thread::Result<Result<u32, RevocationError>> {
            self.end.send(with).unwrap();
            self.leader.join()
        }
    }

    /// `n` checks that wait for the running request.
    fn waiters(flights: &Arc<Numbers>, gate: &Arc<RecordingGate>, n: usize) -> Vec<Joining> {
        let before = gate.admitted().len();
        let waiters = (0..n)
            .map(|_| {
                let (flights, gate) = (Arc::clone(flights), Arc::clone(gate));
                std::thread::spawn(move || {
                    join(&flights, &gate, || panic!("the request is made twice"))
                })
            })
            .collect();
        gate.wait_admitted(before + n);
        waiters
    }

    fn results(waiters: Vec<Joining>) -> impl Iterator<Item = Result<u32, RevocationError>> {
        waiters
            .into_iter()
            .map(|waiter| join_promptly(waiter).expect("a waiter does not panic"))
    }

    fn setup() -> (Arc<Numbers>, Arc<RecordingGate>) {
        (
            Arc::new(Flights::new(Duration::from_secs(60))),
            Arc::default(),
        )
    }

    /// Nothing is left of the flights that ended.
    fn assert_clean(flights: &Numbers, gate: &RecordingGate) {
        assert_eq!(flights.running(), 0);
        assert_eq!(gate.places(), 0);
    }

    #[test]
    fn one_request_answers_all_who_wait() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let waiting = waiters(&flights, &gate, WAITERS);
        assert_eq!(gate.places(), 1 + WAITERS);
        assert_eq!(flights.running(), 1);

        assert_eq!(running.end(|| Ok(7)).unwrap().unwrap(), 7);
        for result in results(waiting) {
            assert_eq!(result.unwrap(), 7);
        }
        assert_clean(&flights, &gate);
        let purposes: Vec<_> = gate.admitted().into_iter().map(|(_, p)| p).collect();
        assert_eq!(purposes[0], NetworkPurpose::Request);
        assert!(purposes[1..].iter().all(|p| *p == NetworkPurpose::Wait));
    }

    /// Another key is another request, at the same time.
    #[test]
    fn different_requests_are_not_shared() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let other = flights.join("another crl", network(&gate), || None, || Ok(8));
        assert!(matches!(other, Ok(Joined::Answer(8))));
        assert_eq!(running.end(|| Ok(7)).unwrap().unwrap(), 7);
        assert_clean(&flights, &gate);
    }

    /// A failure reaches all who wait, without the text of the error, which
    /// can hold a URL or response bytes. The next check asks again.
    #[test]
    fn failure_is_shared_but_not_remembered() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let waiting = waiters(&flights, &gate, WAITERS);

        let own = running.end(|| Err(RevocationError::HttpError("a detail".to_string())));
        assert!(matches!(own.unwrap(), Err(RevocationError::HttpError(_))));
        for result in results(waiting) {
            let error = result.unwrap_err();
            assert!(
                matches!(error, RevocationError::SharedRequestFailed("HttpError")),
                "{}",
                error.kind()
            );
            assert!(!is_final(&error));
            assert!(!format!("{error} {error:?}").contains("detail"));
        }
        assert_clean(&flights, &gate);
        assert_eq!(join(&flights, &gate, || Ok(9)).unwrap(), 9);
    }

    /// A request that hangs holds those who wait no longer than the limit,
    /// and does not stop the next check from asking again. When it ends after
    /// all, it does not end the flight that replaced it.
    #[test]
    fn overdue_request_is_given_up_and_replaced() {
        let gate = Arc::<RecordingGate>::default();
        let flights = Arc::new(Flights::with_limit(Duration::from_millis(500)));
        let hanging = Running::start(&flights, &gate);
        // On a busy machine the limit may be over before this check arrives;
        // it then makes a request itself, which is the next step anyway.
        if let Err(error) = join(&flights, &gate, || Ok(1)) {
            assert!(
                matches!(error, RevocationError::SharedRequestAbandoned),
                "{}",
                error.kind()
            );
            assert!(is_final(&error));
        }

        while flights
            .running
            .lock()
            .unwrap()
            .get("crl")
            .is_some_and(|flight| !flight.time_left(flights.limit).is_zero())
        {
            std::thread::yield_now();
        }
        let replacement = Running::start(&flights, &gate);
        assert_eq!(hanging.end(|| Ok(1)).unwrap().unwrap(), 1);
        assert_eq!(flights.running(), 1, "the replacement still runs");
        assert_eq!(replacement.end(|| Ok(2)).unwrap().unwrap(), 2);
        assert_clean(&flights, &gate);
    }

    #[test]
    fn panicking_request_releases_all_who_wait() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let waiting = waiters(&flights, &gate, WAITERS);

        assert!(
            running
                .end(|| panic!("the test asked this request to panic"))
                .is_err()
        );
        for result in results(waiting) {
            assert!(matches!(
                result,
                Err(RevocationError::SharedRequestAbandoned)
            ));
        }
        assert_clean(&flights, &gate);
        assert_eq!(join(&flights, &gate, || Ok(9)).unwrap(), 9);
    }

    /// An error that is final for the check that asked is not taken for an
    /// inconclusive one by those who wait.
    #[test]
    fn final_error_is_final_for_all() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let waiting = waiters(&flights, &gate, 2);
        let own = running.end(|| Err(RevocationError::CheckLimitReached));
        assert!(matches!(
            own.unwrap(),
            Err(RevocationError::CheckLimitReached)
        ));
        for result in results(waiting) {
            assert!(is_final(&result.unwrap_err()));
        }
        assert_clean(&flights, &gate);
    }

    /// The cache is asked before a flight is looked for: an answer that is
    /// there costs no place, even while a flight for it still runs.
    #[test]
    fn cached_answer_needs_no_place() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let full = RecordingGate::refusing(NetworkPurpose::Wait);
        let joined = flights.join(
            "crl",
            network(&full),
            || Some(Ok(())),
            || panic!("no request is needed"),
        );
        assert!(matches!(joined, Ok(Joined::Cached(Ok(())))));
        assert_eq!(running.end(|| Ok(7)).unwrap().unwrap(), 7);
    }

    /// Whoever is refused, to ask or to wait, leaves nothing behind and does
    /// not disturb the others.
    #[test]
    fn refused_check_changes_nothing() {
        let (flights, gate) = setup();
        let refused = |purpose| {
            let gate = RecordingGate::refusing(purpose);
            let result = join(&flights, &gate, || panic!("the request was refused"));
            assert!(matches!(result, Err(RevocationError::CheckLimitReached)));
        };
        refused(NetworkPurpose::Request);
        assert_eq!(flights.running(), 0);

        let running = Running::start(&flights, &gate);
        refused(NetworkPurpose::Wait);
        assert_eq!(flights.running(), 1);
        let waiting = waiters(&flights, &gate, 1);
        assert_eq!(running.end(|| Ok(7)).unwrap().unwrap(), 7);
        assert!(results(waiting).all(|result| result.is_ok_and(|value| value == 7)));
        assert_clean(&flights, &gate);
    }

    /// A flight leaves the map before its outcome is published: a check that
    /// arrives in between makes a request of its own instead of taking over a
    /// failure that is over.
    #[test]
    fn ended_flight_leaves_the_map_before_its_outcome_is_published() {
        let (flights, gate) = setup();
        let running = Running::start(&flights, &gate);
        let flight = Arc::clone(flights.running.lock().unwrap().get("crl").unwrap());
        // Its end cannot be published while the test holds this.
        let unpublished = flight.outcome.lock().unwrap();
        running
            .end
            .send(|| Err(RevocationError::HttpError(String::new())))
            .unwrap();
        let start = Instant::now();
        while flights.running() != 0 {
            assert!(start.elapsed() < PROMPT, "it is published first");
            std::thread::yield_now();
        }
        assert!(unpublished.is_none());
        assert_eq!(join(&flights, &gate, || Ok(9)).unwrap(), 9);

        drop(unpublished);
        assert!(join_promptly(running.leader).unwrap().is_err());
        assert_clean(&flights, &gate);
    }

    /// The configured timeout has no upper bound.
    #[test]
    fn longest_timeout_does_not_overflow() {
        let gate = Arc::<RecordingGate>::default();
        let flights = Arc::new(Flights::new(Duration::MAX));
        let running = Running::start(&flights, &gate);
        let waiting = waiters(&flights, &gate, 1);
        assert_eq!(running.end(|| Ok(7)).unwrap().unwrap(), 7);
        assert!(results(waiting).all(|result| result.is_ok_and(|value| value == 7)));
    }
}
