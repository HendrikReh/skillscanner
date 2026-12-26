//! In-process implementation of the Engine API. Request handling chooses the
//! workflow and its permissions. The job registry controls execution and retention.

mod actions;
mod comparison;
mod evaluation;
pub(crate) mod jobs;
mod scanning;
mod sources;
mod trials;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::AtomicBool},
    time::Duration,
};

use skillscanner_api::{
    API_VERSION, Action, ActionPlan, ActionRequest, Benefit, BenefitRequest, Capabilities, CompareRequest, Comparison,
    Contents, Engine, Error, Evaluation, EvaluationRequest, Event, History, Inventory, InventoryQuery, ItemReport,
    JobId, Machine, OnlineCheck, RemoteSource, Report, ResolvedSource, ScanRequest, Source, Trial, TrialRequest,
};

use crate::{
    agents::{Discovery, Locations, discover},
    analyse::CHECKS,
    config,
    git::Repository,
    online::{Memory, Online, Reviews},
    policy::Policy,
    rules,
    store::Store,
    trial::{self, Results},
    watch::watch,
};

use actions::Planned;
use jobs::{Job, Jobs, Kind, size};
use sources::{check_paths, contents, distinct, select};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Every review by an AI costs money, so nobody should start hundreds by mistake.
const MAX_AI_ITEMS: usize = 10;

/// Reads the config file and the policy again for every request, so that a change counts at once.
pub struct LocalEngine {
    files: Files,
    is_offline: bool,
    jobs: Jobs,
    reviews: Reviews,
    memory: Memory,
    /// Starts virtual machines.
    helper: PathBuf,
}

/// What the user can change while the engine is running.
#[derive(Clone)]
pub(crate) struct Files {
    locations: Locations,
    config: Option<PathBuf>,
    policy: Option<PathBuf>,
}

impl Files {
    pub fn locations(&self) -> Result<Locations, Error> {
        self.locations.clone().with_config(self.config.as_deref()).map_err(Error::InvalidRequest)
    }

    pub fn policy(&self, locations: &Locations) -> Result<Policy, Error> {
        Policy::read(locations, self.policy.as_deref()).map_err(Error::InvalidRequest)
    }
}

/// Request-scoped resources. Network access ends when the worker returns,
/// even if its events and result stay in the registry.
struct Workflow<'a> {
    job: &'a Job,
    policy: Policy,
    online: Option<Online>,
    memory: Memory,
    trials: Results,
}

impl<'a> Workflow<'a> {
    #[cfg(test)]
    fn for_test(job: &'a Job, locations: &Locations) -> Self {
        Self {
            job,
            trials: Results::at(&locations.data),
            memory: Default::default(),
            policy: Policy::default(),
            online: None,
        }
    }

    fn network(&self) -> Result<&Online, Error> {
        self.online.as_ref().ok_or_else(|| Error::Internal("the job may not use the network".into()))
    }

    /// Adds what is known from outside the item, and what the user thinks of it.
    fn complete(&self, report: &mut ItemReport, policy: &Policy) {
        self.memory.add_to(report, false);
        policy.apply(report);
    }
}

#[derive(Clone)]
enum Done {
    Scan(Box<Report>),
    Compare(Box<Comparison>),
    Evaluate(Box<Evaluation>),
    Action(Arc<Planned>),
    Trial(Box<Trial>),
    Benefit(Box<Benefit>),
    Prepared,
    Watch,
}

impl Done {
    fn retained_bytes(&self) -> u64 {
        match self {
            Self::Scan(report) => size(report),
            Self::Evaluate(evaluation) => size(evaluation),
            Self::Compare(comparison) => size(comparison),
            Self::Action(action) => action.retained_bytes(),
            Self::Trial(trial) => size(trial),
            Self::Benefit(benefit) => size(benefit),
            Self::Prepared | Self::Watch => 0,
        }
    }
}

impl LocalEngine {
    /// `locations`: the folders to use unless the config file moves them.
    pub fn new(locations: Locations) -> Self {
        Self {
            files: Files { locations, config: None, policy: None },
            is_offline: false,
            jobs: Jobs::new(),
            reviews: Reviews::default(),
            memory: Memory::default(),
            helper: trial::usual_helper(),
        }
    }

    /// Starts virtual machines with this program instead of the `skillscanner-vm` beside the own one.
    #[must_use]
    pub fn with_machine(self, helper: PathBuf) -> Self {
        Self { helper, ..self }
    }

    /// Reads these files instead of the usual ones. Unlike those, they must exist.
    #[must_use]
    pub fn with_files(self, config: Option<PathBuf>, policy: Option<PathBuf>) -> Self {
        Self { files: Files { config, policy, ..self.files }, ..self }
    }

    /// Refuses every request that would need the network.
    #[must_use]
    pub fn offline(self) -> Self {
        Self { is_offline: true, ..self }
    }

    pub fn is_busy(&self) -> bool {
        self.jobs.is_busy()
    }

    /// Cancels all jobs and waits for them, so that no temporary folder is left behind.
    pub fn stop(&self, wait: Duration) {
        self.jobs.stop(wait);
    }

    /// Grants network access for a source and the requested checks.
    /// `only`: how many items of it are wanted, if not all.
    fn online(&self, source: &Source, only: usize, checks: &[OnlineCheck]) -> Result<Option<Online>, Error> {
        if checks.contains(&OnlineCheck::Ai) {
            let is_much = match source {
                Source::Installed(_) if only == 0 => true,
                Source::Items { ids } if only == 0 => ids.len() > MAX_AI_ITEMS,
                _ => only > MAX_AI_ITEMS,
            };
            if is_much {
                return Err(too_many_for_ai());
            }
        }
        let is_needed = matches!(source, Source::Remote(_)) || !checks.is_empty();
        let online = is_needed.then(|| Online::new(self.is_offline, checks)).transpose()?;
        Ok(online.map(|online| online.remembering(&self.reviews, &self.memory)))
    }

    fn start(
        &self,
        online: Option<Online>,
        work: impl FnOnce(&Workflow<'_>, &Locations) -> Result<Done, Error> + Send + 'static,
    ) -> Result<JobId, Error> {
        let locations = self.files.locations()?;
        let policy = self.files.policy(&locations)?;
        self.run(Kind::Foreground, policy, online, move |workflow| work(workflow, &locations))
    }

    fn run(
        &self,
        kind: Kind,
        policy: Policy,
        online: Option<Online>,
        work: impl FnOnce(&Workflow<'_>) -> Result<Done, Error> + Send + 'static,
    ) -> Result<JobId, Error> {
        let trials = Results::at(&self.files.locations.data);
        let memory = self.memory.clone();
        self.jobs.start(kind, move |job| work(&Workflow { job, policy, online, memory, trials }))
    }
}

impl Engine for LocalEngine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            checks: CHECKS.to_vec(),
            missing_checks: Vec::new(),
            rules: rules::all(),
        }
    }

    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory, Error> {
        let mut discovery = discover(&self.files.locations()?, query, &AtomicBool::new(false));
        let left_out = select(&mut discovery, query);
        let Discovery { found, problems, moved, not_searched, .. } = discovery;
        let items = found.into_iter().map(|found| found.item).collect();
        Ok(Inventory { api_version: API_VERSION, items, left_out, problems, moved, not_searched })
    }

    fn contents(&self, paths: &[String]) -> Result<Vec<Contents>, Error> {
        check_paths(paths)?;
        Ok(distinct(paths).iter().map(|path| contents(path)).collect())
    }

    fn include_folder(&self, path: &str) -> Result<(), Error> {
        let Files { locations, config, .. } = &self.files;
        let file = config.clone().unwrap_or_else(|| locations.config_file());
        config::include(&locations.home, &file, Path::new(path)).map_err(Error::InvalidRequest)
    }

    fn start_scan(&self, request: ScanRequest) -> Result<JobId, Error> {
        scanning::start(self, request)
    }

    fn start_evaluation(&self, request: EvaluationRequest) -> Result<JobId, Error> {
        evaluation::start(self, request)
    }

    fn start_compare(&self, request: CompareRequest) -> Result<JobId, Error> {
        comparison::start(self, request)
    }

    fn resolve(&self, source: &RemoteSource) -> Result<ResolvedSource, Error> {
        Repository::resolve(&Online::new(self.is_offline, &[])?, source, &AtomicBool::new(false))
    }

    fn events(&self, id: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error> {
        self.jobs.events(id, after, wait)
    }

    fn cancel(&self, id: JobId) -> Result<(), Error> {
        self.jobs.cancel(id)
    }

    fn report(&self, id: JobId) -> Result<Report, Error> {
        match self.jobs.result(id)? {
            Done::Scan(report) => Ok(*report),
            _ => Err(Error::InvalidRequest("This job is not a scan.".into())),
        }
    }

    fn comparison(&self, id: JobId) -> Result<Comparison, Error> {
        match self.jobs.result(id)? {
            Done::Compare(comparison) => Ok(*comparison),
            _ => Err(Error::InvalidRequest("This job is not a comparison.".into())),
        }
    }

    fn evaluation(&self, id: JobId) -> Result<Evaluation, Error> {
        match self.jobs.result(id)? {
            Done::Evaluate(evaluation) => Ok(*evaluation),
            _ => Err(Error::InvalidRequest("This job is not an evaluation.".into())),
        }
    }

    fn start_action(&self, request: ActionRequest) -> Result<JobId, Error> {
        actions::start(self, request)
    }

    fn plan(&self, id: JobId) -> Result<ActionPlan, Error> {
        Ok(self.planned(id)?.plan.clone())
    }

    fn apply(&self, id: JobId) -> Result<Action, Error> {
        self.planned(id)?.apply(&self.files)
    }

    fn history(&self) -> Result<History, Error> {
        Ok(Store::at(&self.files.locations.data).history())
    }

    fn start_watch(&self) -> Result<JobId, Error> {
        // Later mistakes in the user's files are temporary, but the first one should be seen.
        self.files.policy(&self.files.locations()?)?;
        let files = self.files.clone();
        self.run(Kind::Watch, Policy::default(), None, move |workflow| {
            watch(workflow.job, &files, |found, policy| workflow.scan_all(found, policy))?;
            Ok(Done::Watch)
        })
    }

    fn machine(&self) -> Result<Machine, Error> {
        trials::machine(self)
    }

    fn start_prepare(&self) -> Result<JobId, Error> {
        trials::prepare(self)
    }

    fn remove_machine(&self) -> Result<(), Error> {
        self.image().remove().map_err(Error::InvalidRequest)
    }

    fn start_trial(&self, request: TrialRequest) -> Result<JobId, Error> {
        trials::start(self, request)
    }

    fn trial(&self, id: JobId) -> Result<Trial, Error> {
        match self.jobs.result(id)? {
            Done::Trial(trial) => Ok(*trial),
            _ => Err(Error::InvalidRequest("This job is not a trial.".into())),
        }
    }

    fn start_benefit(&self, request: BenefitRequest) -> Result<JobId, Error> {
        trials::benefit(self, request)
    }

    fn benefit(&self, id: JobId) -> Result<Benefit, Error> {
        match self.jobs.result(id)? {
            Done::Benefit(benefit) => Ok(*benefit),
            _ => Err(Error::InvalidRequest("This job is not a comparison with Claude.".into())),
        }
    }
}

fn too_many_for_ai() -> Error {
    let message = format!(
        "An AI review costs money for each item, so it takes at most {MAX_AI_ITEMS} at once. Name single items or folders."
    );
    Error::InvalidRequest(message)
}

/// A panic in one scan must not make every later call fail.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
