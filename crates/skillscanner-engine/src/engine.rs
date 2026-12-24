//! Runs scans as background jobs inside the calling process.

use std::{
    collections::{BTreeMap, HashMap},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use skillscanner_api::{
    API_VERSION, Capabilities, Decision, Engine, Error, Event, EventKind, Inventory, InventoryQuery, Item, ItemReport,
    JobId, Problem, Report, ScanRequest, Source, Status,
};

use crate::{
    agents::{Discovery, Found, Locations, discover},
    analyse::{CHECKS, MISSING_CHECKS},
    scan::{scan, scan_local},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct LocalEngine {
    locations: Locations,
    jobs: Mutex<HashMap<JobId, Arc<Job>>>,
    last_job: AtomicU64,
}

#[derive(Default)]
struct Job {
    state: Mutex<State>,
    changed: Condvar,
    cancel: AtomicBool,
}

#[derive(Default)]
struct State {
    events: Vec<Event>,
    result: Option<Result<Report, Error>>,
}

impl LocalEngine {
    pub fn new(locations: Locations) -> Self {
        Self { locations, jobs: Mutex::default(), last_job: AtomicU64::new(0) }
    }

    fn job(&self, id: JobId) -> Result<Arc<Job>, Error> {
        lock(&self.jobs).get(&id).cloned().ok_or(Error::UnknownJob)
    }
}

impl Engine for LocalEngine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            checks: CHECKS.to_vec(),
            missing_checks: MISSING_CHECKS.to_vec(),
        }
    }

    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory, Error> {
        let (found, left_out, problems) = select(discover(&self.locations, query), query);
        let items = found.into_iter().map(|found| found.item).collect();
        Ok(Inventory { api_version: API_VERSION, items, left_out, problems })
    }

    fn start_scan(&self, request: ScanRequest) -> Result<JobId, Error> {
        if let Source::Local { path } = &request.source
            && !Path::new(path).exists()
        {
            return Err(Error::InvalidRequest(format!("{path} does not exist.")));
        }
        let id = JobId(self.last_job.fetch_add(1, Ordering::Relaxed) + 1);
        let job = Arc::new(Job::default());
        lock(&self.jobs).insert(id, job.clone());
        let locations = self.locations.clone();
        thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| job.run(&locations, request)))
                .unwrap_or_else(|_| Err(Error::Internal("the scan crashed".into())));
            lock(&job.state).result = Some(result);
            job.send(EventKind::Finished);
        });
        Ok(id)
    }

    fn events(&self, id: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error> {
        let job = self.job(id)?;
        let seen = usize::try_from(after).unwrap_or(usize::MAX);
        let nothing_new = |state: &mut State| state.events.len() <= seen && state.result.is_none();
        let state = lock(&job.state);
        let (state, _) =
            job.changed.wait_timeout_while(state, wait, nothing_new).unwrap_or_else(PoisonError::into_inner);
        Ok(state.events.get(seen..).unwrap_or_default().to_vec())
    }

    fn cancel(&self, id: JobId) -> Result<(), Error> {
        self.job(id)?.cancel.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn report(&self, id: JobId) -> Result<Report, Error> {
        lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))
    }
}

impl Job {
    fn send(&self, kind: EventKind) {
        let mut state = lock(&self.state);
        let seq = state.events.len() as u64 + 1;
        state.events.push(Event { seq, kind });
        self.changed.notify_all();
    }

    fn run(&self, locations: &Locations, request: ScanRequest) -> Result<Report, Error> {
        match request.source {
            Source::Installed(query) => {
                let (found, left_out, problems) = select(discover(locations, &query), &query);
                Ok(self.scan_all(found, left_out, problems))
            }
            Source::Local { path } => {
                self.send(EventKind::Started { items: 1 });
                self.send(EventKind::ItemStarted { index: 0, name: path.clone() });
                let item = scan_local(Path::new(&path), &self.cancel)?;
                self.send(EventKind::ItemFinished { index: 0, decision: item.decision });
                Ok(self.finish(vec![item], BTreeMap::new(), Vec::new()))
            }
        }
    }

    fn scan_all(&self, found: Vec<Found>, left_out: BTreeMap<Status, usize>, problems: Vec<Problem>) -> Report {
        self.send(EventKind::Started { items: found.len() });
        let mut reports: Vec<ItemReport> = Vec::with_capacity(found.len());
        // The same folder is often installed in several agents. Read it once.
        let mut done: HashMap<String, usize> = HashMap::new();
        for (index, found) in found.into_iter().enumerate() {
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
            self.send(EventKind::ItemStarted { index, name: found.item.name.clone() });
            let place =
                place(&found.item).filter(|_| found.settings.starts.is_empty() && found.settings.findings.is_empty());
            let report = match place.as_ref().and_then(|place| done.get(place)) {
                Some(&earlier) => ItemReport { item: found.item, ..reports[earlier].clone() },
                None => scan(found, &self.cancel),
            };
            if let Some(place) = place {
                done.entry(place).or_insert(index);
            }
            self.send(EventKind::ItemFinished { index, decision: report.decision });
            reports.push(report);
        }
        self.finish(reports, left_out, problems)
    }

    fn finish(&self, items: Vec<ItemReport>, left_out: BTreeMap<Status, usize>, problems: Vec<Problem>) -> Report {
        let mut summary: BTreeMap<Decision, usize> = BTreeMap::new();
        for item in &items {
            *summary.entry(item.decision).or_default() += 1;
        }
        Report {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            items,
            summary,
            left_out,
            problems,
            cancelled: self.cancel.load(Ordering::Relaxed),
        }
    }
}

fn place(item: &Item) -> Option<String> {
    Some(Path::new(&item.path).canonicalize().ok()?.to_string_lossy().into_owned())
}

/// Splits off the items that the client did not ask for, but counts them.
fn select(discovery: Discovery, query: &InventoryQuery) -> (Vec<Found>, BTreeMap<Status, usize>, Vec<Problem>) {
    let (found, rest): (Vec<_>, Vec<_>) =
        discovery.found.into_iter().partition(|found| query.all || found.item.status.is_default());
    let mut left_out: BTreeMap<Status, usize> = BTreeMap::new();
    for found in rest {
        *left_out.entry(found.item.status).or_default() += 1;
    }
    (found, left_out, discovery.problems)
}

/// A panic in one scan must not make every later call fail.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
