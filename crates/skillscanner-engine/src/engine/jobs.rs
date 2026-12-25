//! Admission and retention belong to the engine shared by all connections.
use std::{collections::VecDeque, io};

use super::*;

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
pub(super) struct Workers {
    helpers: Arc<Mutex<usize>>,
}

impl Workers {
    pub(super) fn helper(&self) -> Option<Helper> {
        let mut used = lock(&self.helpers);
        if *used >= MAX_WORKERS - MAX_JOBS {
            return None;
        }
        *used += 1;
        Some(Helper(self.helpers.clone()))
    }
}

pub(super) struct Helper(Arc<Mutex<usize>>);

impl Drop for Helper {
    fn drop(&mut self) {
        *lock(&self.0) -= 1;
    }
}

pub(super) struct Jobs {
    last: u64,
    pub(super) known: BTreeMap<JobId, Arc<Job>>,
    finished: VecDeque<(JobId, u64)>,
    retained: u64,
}

impl Jobs {
    pub(super) fn new(last: u64) -> Self {
        Self { last, known: BTreeMap::new(), finished: VecDeque::new(), retained: 0 }
    }

    pub(super) fn add(&mut self, job: Arc<Job>) -> Result<JobId, Error> {
        let watches = || self.known.values().filter(|j| j.is_watch && !j.is_finished()).count();
        if self.known.len() - self.finished.len() >= MAX_JOBS || job.is_watch && watches() >= MAX_WATCHES {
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

fn payload(result: &Result<Done, Error>) -> u64 {
    match result {
        Ok(Done::Scan(report)) => size(report),
        Ok(Done::Evaluate(evaluation)) => size(evaluation),
        Ok(Done::Compare(comparison)) => size(comparison),
        Ok(Done::Action(action)) => {
            size(&action.plan).saturating_add(lock(&action.prepared).as_ref().map_or(0, Prepared::retained_bytes))
        }
        Ok(Done::Trial(trial)) => size(trial),
        Ok(Done::Benefit(benefit)) => size(benefit),
        Ok(Done::Prepared | Done::Watch) => 0,
        Err(error) => size(error),
    }
}

impl Job {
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

    pub(super) fn finish_job(&self, jobs: &Mutex<Jobs>, id: JobId, mut result: Result<Done, Error>) {
        lock(&self.online).take();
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
        let home = tempfile::tempdir().unwrap();
        let engine = LocalEngine::new(Locations::under(home.path()));
        let start = || {
            engine.start_job(Job::default(), |job| {
                while !job.is_cancelled() {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(Done::Prepared)
            })
        };
        let running: Vec<_> = (0..MAX_JOBS).map(|_| start().unwrap()).collect();
        assert!(matches!(start(), Err(Error::Service(_))));
        engine.cancel(running[0]).unwrap();
        assert_eq!(engine.events(running[0], 0, Duration::from_secs(10)).unwrap()[0].kind, EventKind::Finished);
        start().unwrap();
        engine.stop(Duration::from_secs(10));
        assert!(!engine.is_busy());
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
        let mut jobs = Jobs::new(0);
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
        let jobs = Mutex::new(Jobs::new(0));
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
