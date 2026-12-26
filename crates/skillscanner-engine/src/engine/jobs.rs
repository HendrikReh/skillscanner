//! Owns the lifetime of a job, from admission to eviction. Only this module
//! locks the registry and event state. Workflows borrow a job while they run.

use std::{
    collections::{BTreeMap, VecDeque},
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use skillscanner_api::{Error, Event, EventKind, JobId};

use crate::analyse::STACK;

use super::{Done, lock};

/// Each admitted job runs on its own thread. Keep at least two places free
/// for foreground work even when clients leave long-lived watches running.
const MAX_JOBS: usize = 4;
const MAX_WATCHES: usize = 2;
const MAX_WORKERS: usize = 6;
const FINISHED_JOBS: usize = 20;
const MAX_RETAINED: u64 = 512 << 20;
const MAX_EVENTS_BYTES: u64 = 32 << 20;

/// Helpers are optional. Even if another scan has all of them, a job can
/// always make progress on its own thread and respond to cancellation.
#[derive(Clone, Default)]
struct Workers {
    helpers: Arc<Mutex<usize>>,
}

impl Workers {
    fn helper(&self) -> Option<Helper> {
        let mut used = lock(&self.helpers);
        if *used >= MAX_WORKERS - MAX_JOBS {
            return None;
        }
        *used += 1;
        Some(Helper(self.helpers.clone()))
    }
}

struct Helper(Arc<Mutex<usize>>);

impl Drop for Helper {
    fn drop(&mut self) {
        *lock(&self.0) -= 1;
    }
}

struct Registry {
    last: u64,
    known: BTreeMap<JobId, Arc<Job>>,
    finished: VecDeque<(JobId, u64)>,
    retained: u64,
}

impl Registry {
    fn new(last: u64) -> Self {
        Self { last, known: BTreeMap::new(), finished: VecDeque::new(), retained: 0 }
    }

    fn add(&mut self, job: Arc<Job>) -> Result<JobId, Error> {
        let watches = || self.known.values().filter(|j| j.kind == Kind::Watch && !j.is_finished()).count();
        if self.known.len() - self.finished.len() >= MAX_JOBS || job.kind == Kind::Watch && watches() >= MAX_WATCHES {
            return Err(Error::Service(
                "Too many jobs are running. Wait for one to finish or cancel one and try again.".into(),
            ));
        }
        self.last += 1;
        let id = JobId(self.last);
        self.known.insert(id, job);
        Ok(id)
    }

    // Evict by completion order. An older job that has only just finished
    // must still be readable when its client receives the final event.
    fn keep(&mut self, id: JobId, bytes: u64) {
        self.finished.push_back((id, bytes));
        self.retained += bytes;
        while self.finished.len() > FINISHED_JOBS || self.retained > MAX_RETAINED {
            let Some((old, size)) = self.finished.pop_front() else { break };
            self.known.remove(&old);
            self.retained -= size;
        }
    }
}

/// Measure serialized payloads without allocating a second copy of a report.
/// This is a cache budget, not an estimate of total process memory.
pub(crate) fn size(value: &impl serde::Serialize) -> u64 {
    struct Count(u64);
    impl io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len() as u64);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_or(u64::MAX, |()| count.0)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Kind {
    #[default]
    Foreground,
    Watch,
}

/// The registry and helper budget are shared across clients of this engine.
pub(super) struct Jobs {
    registry: Arc<Mutex<Registry>>,
    workers: Workers,
}

impl Jobs {
    pub(super) fn new() -> Self {
        // A client may still hold a number from a service that has stopped since.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        let last = u64::try_from(now.as_millis()).unwrap_or_default();
        Self { registry: Arc::new(Mutex::new(Registry::new(last))), workers: Workers::default() }
    }

    pub(super) fn start(
        &self,
        kind: Kind,
        work: impl FnOnce(&Job) -> Result<Done, Error> + Send + 'static,
    ) -> Result<JobId, Error> {
        let job = Arc::new(Job { workers: self.workers.clone(), kind, ..Job::default() });
        let registry = self.registry.clone();
        let id = lock(&registry).add(job.clone())?;
        let running = job.clone();
        let run = move || {
            let result = catch_unwind(AssertUnwindSafe(|| work(&running)))
                .unwrap_or_else(|_| Err(Error::Internal("the scan crashed".into())));
            running.finish_job(&registry, id, result);
        };
        // Following deeply nested code needs a lot of stack.
        if let Err(error) = thread::Builder::new().stack_size(STACK).spawn(run) {
            job.finish_job(&self.registry, id, Err(Error::Internal(format!("the scan could not start: {error}"))));
        }
        Ok(id)
    }

    pub(super) fn is_busy(&self) -> bool {
        lock(&self.registry).known.values().any(|job| !job.is_finished() && job.kind != Kind::Watch)
    }

    /// Cancels all jobs and waits for them, so that no temporary folder is left behind.
    pub(super) fn stop(&self, wait: Duration) {
        let until = Instant::now() + wait;
        let jobs: Vec<_> = lock(&self.registry).known.values().cloned().collect();
        jobs.iter().for_each(|job| job.cancel.store(true, Ordering::Relaxed));
        for job in jobs {
            let left = until.saturating_duration_since(Instant::now());
            let _ = job.changed.wait_timeout_while(lock(&job.state), left, |state| state.result.is_none());
        }
    }

    fn job(&self, id: JobId) -> Result<Arc<Job>, Error> {
        lock(&self.registry).known.get(&id).cloned().ok_or(Error::UnknownJob)
    }

    pub(super) fn result(&self, id: JobId) -> Result<Done, Error> {
        lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))
    }

    pub(super) fn events(&self, id: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error> {
        let job = self.job(id)?;
        let seen = usize::try_from(after).unwrap_or(usize::MAX);
        let nothing_new = |state: &mut State| state.events.len() <= seen && state.result.is_none();
        let mut state = lock(&job.state);
        state.asked = Some(Instant::now());
        state.seen = state.seen.max(after);
        let (state, _) =
            job.changed.wait_timeout_while(state, wait, nothing_new).unwrap_or_else(PoisonError::into_inner);
        Ok(state.events.get(seen..).unwrap_or_default().to_vec())
    }

    pub(super) fn cancel(&self, id: JobId) -> Result<(), Error> {
        self.job(id)?.cancel.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Job {
    state: Mutex<State>,
    workers: Workers,
    changed: Condvar,
    pub cancel: AtomicBool,
    kind: Kind,
}

#[derive(Default)]
struct State {
    events: Vec<Event>,
    event_bytes: u64,
    result: Option<Result<Done, Error>>,
    /// The number of events that the client has, and when it last asked for more.
    seen: u64,
    asked: Option<Instant>,
}

fn payload(result: &Result<Done, Error>) -> u64 {
    match result {
        Ok(done) => done.retained_bytes(),
        Err(error) => size(error),
    }
}

impl Job {
    /// How many events the client has received, and how long ago it asked for more.
    pub fn attention(&self) -> (u64, Option<Duration>) {
        let state = lock(&self.state);
        (state.seen, state.asked.map(|asked| asked.elapsed()))
    }

    fn is_finished(&self) -> bool {
        lock(&self.state).result.is_some()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Does the work for all of them, in their order. If the job is cancelled, some are missing.
    pub(super) fn in_parallel<T: Send, R: Send>(&self, all: Vec<T>, work: impl Fn(usize, T) -> R + Sync) -> Vec<R> {
        let count = all.len();
        let waiting = Mutex::new(all.into_iter().enumerate());
        let done: Mutex<BTreeMap<usize, R>> = Mutex::default();
        let work = || {
            loop {
                let next = lock(&waiting).next();
                let Some((index, one)) = next.filter(|_| !self.is_cancelled()) else { return };
                let result = work(index, one);
                lock(&done).insert(index, result);
            }
        };
        let workers = thread::available_parallelism().map_or(1, usize::from).min(count);
        thread::scope(|scope| {
            for _ in 1..workers {
                let Some(slot) = self.workers.helper() else { break };
                let _ = thread::Builder::new().stack_size(STACK).spawn_scoped(scope, move || {
                    let _slot = slot;
                    work();
                });
            }
            work();
        });
        done.into_inner().unwrap_or_else(PoisonError::into_inner).into_values().collect()
    }

    /// Returns the number of the event. Never acknowledge a dropped watch change.
    pub fn send(&self, kind: EventKind) -> u64 {
        let mut state = lock(&self.state);
        let seq = state.events.len() as u64 + 1;
        let event = Event { seq, kind };
        state.event_bytes = state.event_bytes.saturating_add(size(&event));
        if state.event_bytes > MAX_EVENTS_BYTES {
            self.cancel.store(true, Ordering::Relaxed);
            return u64::MAX;
        }
        state.events.push(event);
        self.changed.notify_all();
        seq
    }

    fn finish_job(&self, jobs: &Mutex<Registry>, id: JobId, mut result: Result<Done, Error>) {
        // Measure the expensive part outside the shared lock. Publish result,
        // final event and released capacity together, always locking jobs first.
        let mut bytes = payload(&result);
        let mut jobs = lock(jobs);
        let mut state = lock(&self.state);
        let seq = state.events.len() as u64 + 1;
        let event = Event { seq, kind: EventKind::Finished };
        if state.event_bytes > MAX_EVENTS_BYTES {
            result = Err(Error::Service("There were too many progress events. Try a smaller scan.".into()));
            bytes = payload(&result);
        }
        let events = state.event_bytes.min(MAX_EVENTS_BYTES) + size(&event);
        if bytes.saturating_add(events) > MAX_RETAINED {
            result = Err(Error::Service("The result was too large to keep. Try a smaller scan.".into()));
            bytes = payload(&result);
        }
        state.events.push(event);
        state.result = Some(result);
        jobs.keep(id, events + bytes);
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_capacity_is_released_only_after_work_stops() {
        let jobs = Jobs::new();
        let start = || {
            jobs.start(Kind::Foreground, |job| {
                while !job.is_cancelled() {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(Done::Prepared)
            })
        };
        let running: Vec<_> = (0..MAX_JOBS).map(|_| start().unwrap()).collect();
        assert!(matches!(start(), Err(Error::Service(_))));
        assert!(matches!(jobs.result(running[0]), Err(Error::NotFinished)));
        assert!(matches!(jobs.result(JobId(0)), Err(Error::UnknownJob)));
        jobs.cancel(running[0]).unwrap();
        assert_eq!(jobs.events(running[0], 0, Duration::from_secs(10)).unwrap()[0].kind, EventKind::Finished);
        start().unwrap();
        jobs.stop(Duration::from_secs(10));
        assert!(!jobs.is_busy());
    }

    #[test]
    fn panics_release_capacity_and_publish_a_single_failure() {
        let jobs = Jobs::new();
        let id = jobs.start(Kind::Foreground, |_| panic!("worker failed")).unwrap();
        let events = jobs.events(id, 0, Duration::from_secs(10)).unwrap();
        assert_eq!(events, [Event { seq: 1, kind: EventKind::Finished }]);
        assert!(matches!(jobs.result(id), Err(Error::Internal(_))));
        assert!(jobs.events(id, 1, Duration::ZERO).unwrap().is_empty());
        assert!(!jobs.is_busy());
    }

    #[test]
    fn helpers_are_shared_and_exhaustion_does_not_block_another_job() {
        let workers = Workers::default();
        let slots: Vec<_> = (0..MAX_WORKERS - MAX_JOBS).map(|_| workers.helper().unwrap()).collect();
        assert!(workers.helper().is_none());
        let job = Job { workers: workers.clone(), ..Job::default() };
        assert_eq!(job.in_parallel(vec![1, 2, 3], |_, n| n * 2), [2, 4, 6]);
        drop(slots);
        assert!(workers.helper().is_some());
    }

    #[test]
    fn retention_evicts_by_bytes_in_completion_order_and_preserves_live_jobs() {
        let mut jobs = Registry::new(0);
        let mut add = || jobs.add(Arc::new(Job::default())).unwrap();
        let slow = add();
        let live = add();
        let fast = add();
        jobs.keep(fast, MAX_RETAINED - 1);
        jobs.keep(slow, 2);
        assert!(!jobs.known.contains_key(&fast));
        assert!(jobs.known.contains_key(&live));
        assert!(jobs.known.contains_key(&slow));
        assert_eq!(jobs.retained, 2);
        let value = "quotes \" and newlines\n";
        assert_eq!(size(&value), serde_json::to_vec(value).unwrap().len() as u64);
    }

    #[test]
    fn excess_events_cancel_the_job_and_still_deliver_a_terminal_error() {
        let jobs = Mutex::new(Registry::new(0));
        let job = Arc::new(Job::default());
        let id = lock(&jobs).add(job.clone()).unwrap();
        lock(&job.state).event_bytes = MAX_EVENTS_BYTES;
        assert_eq!(job.send(EventKind::Started { items: 1 }), u64::MAX);
        assert!(job.is_cancelled());
        job.finish_job(&jobs, id, Ok(Done::Prepared));
        let state = lock(&job.state);
        assert!(matches!(state.result, Some(Err(Error::Service(_)))));
        assert_eq!(state.events, [Event { seq: 1, kind: EventKind::Finished }]);
    }
}
