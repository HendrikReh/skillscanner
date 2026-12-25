//! Runs scans as background jobs inside the calling process.

use std::{
    collections::{BTreeMap, HashMap},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use skillscanner_api::{
    API_VERSION, Action, ActionPlan, ActionRequest, Agent, Capabilities, CompareRequest, CompareWith, Comparison,
    Contents, Decision, Engine, Error, Evaluation, EvaluationRequest, Event, EventKind, History, Inventory,
    InventoryQuery, Item, ItemEvaluation, ItemKind, ItemReport, JobId, OnlineCheck, Pointer, Problem, RemoteSource,
    Report, ResolvedSource, ScanRequest, Source, Status, Version,
};

use crate::{
    actions::{self, Prepared},
    agents::{Content, Discovery, Found, Locations, claude, discover, name_of},
    analyse::{CHECKS, STACK},
    compare::{Side, compare},
    components::Components,
    config, evaluate,
    git::{Repository, checked, is_commit, repository_name},
    marketplace::{MARKETPLACES, Offer, Place},
    online::{Memory, Online, Reviews},
    policy::Policy,
    rules,
    scan::{describe, read, read_local, report, scan},
    split::{Part, Split, has_manifest, part, split, tree_offers},
    store::Store,
    tree::Tree,
    watch::watch,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// A service can run for weeks, and a report can be large.
const FINISHED_JOBS: usize = 20;
/// Items that are read at the same time. Each can need a lot of memory.
const MAX_WORKERS: usize = 6;
/// Every review by an AI costs money, so nobody should start hundreds by mistake.
const MAX_AI_ITEMS: usize = 10;
/// Usual names of the license of a repository.
const LICENSES: [&str; 5] = ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"];

/// Reads the config file and the policy again for every request, so that a change counts at once.
pub struct LocalEngine {
    files: Files,
    is_offline: bool,
    jobs: Mutex<Jobs>,
    reviews: Reviews,
    memory: Memory,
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

struct Jobs {
    last: u64,
    known: BTreeMap<JobId, Arc<Job>>,
}

#[derive(Default)]
pub(crate) struct Job {
    state: Mutex<State>,
    changed: Condvar,
    pub cancel: AtomicBool,
    policy: Policy,
    /// The permission to use the network, while the job runs. Most jobs never have one.
    online: Mutex<Option<Arc<Online>>>,
    memory: Memory,
    /// It goes on until nobody is interested any more.
    is_watch: bool,
}

#[derive(Default)]
struct State {
    events: Vec<Event>,
    result: Option<Result<Done, Error>>,
    /// The number of events that the client has, and when it last asked for more.
    seen: u64,
    asked: Option<Instant>,
}

#[derive(Clone)]
enum Done {
    Scan(Box<Report>),
    Compare(Box<Comparison>),
    Evaluate(Box<Evaluation>),
    Action(Arc<Planned>),
    Watch,
}

struct Planned {
    plan: ActionPlan,
    /// `None` once it was carried out.
    prepared: Mutex<Option<Prepared>>,
}

impl LocalEngine {
    /// `locations`: the folders to use unless the config file moves them.
    pub fn new(locations: Locations) -> Self {
        // A client may still hold a number from a service that has stopped since.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        let last = u64::try_from(now.as_millis()).unwrap_or_default();
        let jobs = Mutex::new(Jobs { last, known: BTreeMap::new() });
        Self {
            files: Files { locations, config: None, policy: None },
            is_offline: false,
            jobs,
            reviews: Reviews::default(),
            memory: Memory::default(),
        }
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
        lock(&self.jobs).known.values().any(|job| !job.is_finished() && !job.is_watch)
    }

    /// Cancels all jobs and waits for them, so that no temporary folder is left behind.
    pub fn stop(&self, wait: Duration) {
        let until = Instant::now() + wait;
        let jobs: Vec<_> = lock(&self.jobs).known.values().cloned().collect();
        jobs.iter().for_each(|job| job.cancel.store(true, Ordering::Relaxed));
        for job in jobs {
            let left = until.saturating_duration_since(Instant::now());
            let _ = job.changed.wait_timeout_while(lock(&job.state), left, |state| state.result.is_none());
        }
    }

    /// The only place where a job gets the permission to use the network.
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
        work: impl FnOnce(&Job, &Locations) -> Result<Done, Error> + Send + 'static,
    ) -> Result<JobId, Error> {
        let locations = self.files.locations()?;
        let policy = self.files.policy(&locations)?;
        let online = Mutex::new(online.map(Arc::new));
        self.start_job(Job { policy, online, ..Job::default() }, move |job| work(job, &locations))
    }

    fn start_job(
        &self,
        job: Job,
        work: impl FnOnce(&Job) -> Result<Done, Error> + Send + 'static,
    ) -> Result<JobId, Error> {
        let job = Arc::new(Job { memory: self.memory.clone(), ..job });
        let id = lock(&self.jobs).add(job.clone());
        let running = job.clone();
        let run = move || {
            let job = running;
            let result = catch_unwind(AssertUnwindSafe(|| work(&job)))
                .unwrap_or_else(|_| Err(Error::Internal("the scan crashed".into())));
            // Closes the connections.
            lock(&job.online).take();
            lock(&job.state).result = Some(result);
            job.send(EventKind::Finished);
        };
        // Following deeply nested code needs a lot of stack.
        if let Err(error) = thread::Builder::new().stack_size(STACK).spawn(run) {
            lock(&job.state).result = Some(Err(Error::Internal(format!("the scan could not start: {error}"))));
            job.send(EventKind::Finished);
        }
        Ok(id)
    }

    fn job(&self, id: JobId) -> Result<Arc<Job>, Error> {
        lock(&self.jobs).known.get(&id).cloned().ok_or(Error::UnknownJob)
    }

    fn planned(&self, id: JobId) -> Result<Arc<Planned>, Error> {
        match lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))? {
            Done::Action(planned) => Ok(planned),
            _ => Err(Error::InvalidRequest("This job is not an action.".into())),
        }
    }
}

impl Jobs {
    fn add(&mut self, job: Arc<Job>) -> JobId {
        let finished: Vec<_> = self.known.iter().filter(|(_, job)| job.is_finished()).map(|(id, _)| *id).collect();
        for id in finished.iter().rev().skip(FINISHED_JOBS - 1) {
            self.known.remove(id);
        }
        self.last += 1;
        self.known.insert(JobId(self.last), job);
        JobId(self.last)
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
        match &request.source {
            Source::Local { paths } => check_paths(paths)?,
            Source::Installed(_) | Source::Items { .. } | Source::Remote(_) => {}
            Source::Skill { agent: Agent::Claude, .. } => {}
            Source::Skill { agent, .. } => {
                let message = format!("It is not known what {} loads for the name of a skill.", agent.label());
                return Err(Error::InvalidRequest(message));
            }
        }
        let ScanRequest { source, items, online } = request;
        let online = self.online(&source, items.len(), &online)?;
        self.start(online, move |job, locations| Ok(Done::Scan(Box::new(job.scan(locations, source, &items)?))))
    }

    fn start_evaluation(&self, request: EvaluationRequest) -> Result<JobId, Error> {
        match &request.source {
            Source::Local { paths } => check_paths(paths)?,
            Source::Installed(_) | Source::Items { .. } | Source::Remote(_) => {}
            Source::Skill { .. } => {
                return Err(Error::InvalidRequest("Name the items to evaluate, not what an agent calls them.".into()));
            }
        }
        let online = self.online(&request.source, 0, &[])?;
        self.start(online, |job, locations| Ok(Done::Evaluate(Box::new(job.evaluate(locations, request)?))))
    }

    fn start_compare(&self, request: CompareRequest) -> Result<JobId, Error> {
        let online = Online::new(self.is_offline, &[])?;
        self.start(Some(online), |job, locations| Ok(Done::Compare(Box::new(job.compare(locations, request)?))))
    }

    fn resolve(&self, source: &RemoteSource) -> Result<ResolvedSource, Error> {
        Repository::resolve(&Online::new(self.is_offline, &[])?, source, &AtomicBool::new(false))
    }

    fn events(&self, id: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error> {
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

    fn cancel(&self, id: JobId) -> Result<(), Error> {
        self.job(id)?.cancel.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn report(&self, id: JobId) -> Result<Report, Error> {
        match lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))? {
            Done::Scan(report) => Ok(*report),
            _ => Err(Error::InvalidRequest("This job is not a scan.".into())),
        }
    }

    fn comparison(&self, id: JobId) -> Result<Comparison, Error> {
        match lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))? {
            Done::Compare(comparison) => Ok(*comparison),
            _ => Err(Error::InvalidRequest("This job is not a comparison.".into())),
        }
    }

    fn evaluation(&self, id: JobId) -> Result<Evaluation, Error> {
        match lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))? {
            Done::Evaluate(evaluation) => Ok(*evaluation),
            _ => Err(Error::InvalidRequest("This job is not an evaluation.".into())),
        }
    }

    fn start_action(&self, request: ActionRequest) -> Result<JobId, Error> {
        let online = match &request {
            ActionRequest::Install { source, online, .. } => {
                match source {
                    Source::Remote(_) => {}
                    Source::Local { paths } if paths.len() == 1 => check_paths(paths)?,
                    _ => {
                        let message = "Name one repository, folder or file to install from.";
                        return Err(Error::InvalidRequest(message.into()));
                    }
                }
                self.online(source, 1, online)?
            }
            ActionRequest::Approve { item, online, .. } => {
                self.online(&Source::Items { ids: vec![item.clone()] }, 1, online)?
            }
            _ => None,
        };
        self.start(online, |job, locations| {
            let prepared = job.prepare(locations, request)?;
            Ok(Done::Action(Arc::new(Planned { plan: prepared.plan.clone(), prepared: Mutex::new(Some(prepared)) })))
        })
    }

    fn plan(&self, id: JobId) -> Result<ActionPlan, Error> {
        Ok(self.planned(id)?.plan.clone())
    }

    fn apply(&self, id: JobId) -> Result<Action, Error> {
        let prepared = lock(&self.planned(id)?.prepared).take();
        let prepared = prepared.ok_or(Error::InvalidRequest("This was done already, or it has failed.".into()))?;
        let record = prepared.apply(&self.files.locations()?).map_err(Error::InvalidRequest)?;
        Ok(Action::from(&record))
    }

    fn history(&self) -> Result<History, Error> {
        Ok(Store::at(&self.files.locations.data).history())
    }

    fn start_watch(&self) -> Result<JobId, Error> {
        // Later mistakes in the user's files are temporary, but the first one should be seen.
        self.files.policy(&self.files.locations()?)?;
        let files = self.files.clone();
        self.start_job(Job { is_watch: true, ..Job::default() }, move |job| watch(job, &files).map(|()| Done::Watch))
    }
}

impl Job {
    /// Returns the number of the event.
    pub fn send(&self, kind: EventKind) -> u64 {
        let mut state = lock(&self.state);
        let seq = state.events.len() as u64 + 1;
        state.events.push(Event { seq, kind });
        self.changed.notify_all();
        seq
    }

    /// How many events the client has received, and how long ago it asked for more.
    pub fn attention(&self) -> (u64, Option<Duration>) {
        let state = lock(&self.state);
        (state.seen, state.asked.map(|asked| asked.elapsed()))
    }

    /// `only`: the items that are wanted, or none for all.
    fn scan(&self, locations: &Locations, source: Source, only: &[String]) -> Result<Report, Error> {
        let is_wanted = |found: &Found| is_wanted(&found.item, only);
        match source {
            Source::Installed(query) => {
                let mut discovery = discover(locations, &query, &self.cancel);
                let left_out = select(&mut discovery, &query);
                let Discovery { mut found, problems, moved, not_searched, .. } = discovery;
                found.retain(is_wanted);
                let items = self.scan_all(found, &self.policy);
                Ok(Report { left_out, problems, moved, not_searched, ..self.finish(items) })
            }
            Source::Items { ids } => {
                let mut found = actions::installed(locations);
                found.retain(|found| ids.contains(&found.item.id) && is_wanted(found));
                Ok(self.finish(self.scan_all(found, &self.policy)))
            }
            Source::Skill { name, project, .. } => {
                let project = project.map(PathBuf::from);
                let Discovery { mut found, problems, not_searched, .. } =
                    claude::used(locations, &name, project, &self.cancel);
                found.retain(is_wanted);
                let items = self.scan_all(found, &self.policy);
                Ok(Report { problems, not_searched, ..self.finish(items) })
            }
            Source::Local { paths } => self.scan_local(&paths, only),
            Source::Remote(source) => self.scan_remote(&source, only),
        }
    }

    fn scan_local(&self, paths: &[String], only: &[String]) -> Result<Report, Error> {
        let mut items = Vec::new();
        let mut elsewhere = Vec::new();
        let mut problems = Vec::new();
        let paths = distinct(paths);
        if self.is_reviewed() && paths.len() > 1 {
            // Before the first review is paid for.
            let splits = paths.iter().filter_map(|path| {
                let tree = read_local(path, &self.cancel).ok()?;
                let root = path.to_string_lossy();
                let parts = split(&tree, &name_of(path), "").parts;
                Some(parts.iter().filter(|part| is_wanted(&describe(part, &root, None), only)).count())
            });
            if splits.sum::<usize>() > MAX_AI_ITEMS {
                return Err(too_many_for_ai());
            }
        }
        for path in paths {
            if self.is_cancelled() {
                break;
            }
            let root = path.to_string_lossy();
            match read_local(&path, &self.cancel) {
                Ok(tree) => {
                    let split = split(&tree, &name_of(&path), "");
                    self.scan_parts(split, only, &root, None, &mut items, &mut elsewhere)?;
                }
                Err(error) => {
                    problems.push(Problem { path: root.into(), message: format!("could not be opened: {error}") });
                }
            }
        }
        match problems.first() {
            Some(Problem { path, message }) if items.is_empty() => {
                Err(Error::InvalidRequest(format!("{path} {message}")))
            }
            _ => Ok(Report { elsewhere, problems, ..self.finish(items) }),
        }
    }

    fn scan_remote(&self, source: &RemoteSource, only: &[String]) -> Result<Report, Error> {
        let (split, commit) = match self.split_remote(source) {
            Err(_) if self.is_cancelled() => return Ok(self.finish(Vec::new())),
            result => result?,
        };
        let mut items = Vec::new();
        let mut elsewhere = Vec::new();
        self.scan_parts(split, only, &commit.url, Some(&commit), &mut items, &mut elsewhere)?;
        Ok(Report { elsewhere, commit: Some(commit), ..self.finish(items) })
    }

    fn split_remote(&self, source: &RemoteSource) -> Result<(Split, ResolvedSource), Error> {
        let repository = self.fetch(source)?;
        let commit = &repository.source;
        let only = commit.path.as_ref().map(|path| format!("{path}/")).unwrap_or_default();
        let folders: Vec<&str> = match &commit.path {
            // A marketplace can add hooks to a plugin, so its files count as well.
            Some(path) => MARKETPLACES.into_iter().chain(LICENSES).chain([path.as_str()]).collect(),
            None => Vec::new(),
        };
        let tree = repository.tree(&folders, &self.cancel);
        if !tree.has_folder(&only) && tree.stopped.is_none() {
            return Err(no_folder(commit));
        }
        Ok((split(&tree, &repository_name(&commit.url), &only), commit.clone()))
    }

    fn prepare(&self, locations: &Locations, request: ActionRequest) -> Result<Prepared, Error> {
        match request {
            ActionRequest::Quarantine { items } => actions::quarantine(locations, &items),
            ActionRequest::Disable { items } => actions::disable(locations, &items),
            ActionRequest::Guard { agent, program, arguments } => {
                actions::guard(locations, agent, &program, &arguments)
            }
            ActionRequest::Undo { action } => actions::undo(locations, action),
            ActionRequest::Approve { item, reason, online: _ } => {
                let mut found = actions::installed(locations);
                found.retain(|found| found.item.id == item);
                let report = self.scan_all(found, &self.policy).pop();
                let report = report.ok_or_else(|| format!("No installed item has the ID {item}."));
                report.and_then(|report| actions::approve(report, &reason))
            }
            ActionRequest::Install { source, item, agent, online: _ } => {
                return self.prepare_install(locations, source, item, agent);
            }
        }
        .map_err(Error::InvalidRequest)
    }

    fn prepare_install(
        &self,
        locations: &Locations,
        source: Source,
        wanted: Option<String>,
        agent: Agent,
    ) -> Result<Prepared, Error> {
        let invalid = |message: &str| Err(Error::InvalidRequest(message.into()));
        let (split, root, commit) = match source {
            Source::Remote(source) => {
                let (split, commit) = self.split_remote(&source)?;
                (split, commit.url.clone(), Some(commit))
            }
            Source::Local { paths } => {
                let Some(path) = distinct(&paths).pop() else { return invalid("Name a folder or file.") };
                let root = path.to_string_lossy().into_owned();
                let tree = read_local(&path, &self.cancel)
                    .map_err(|error| Error::InvalidRequest(format!("{root} could not be opened: {error}")))?;
                (split(&tree, &name_of(&path), ""), root, None)
            }
            _ => return invalid("Only new items can be installed."),
        };
        let mut parts = split.parts;
        match &wanted {
            Some(id) => parts.retain(|part| &describe(part, &root, commit.as_ref()).id == id),
            // Loose files around a single skill are no reason to ask.
            None => parts.retain(|part| part.kind != ItemKind::Folder),
        }
        let count = parts.len();
        let (Some(part), 1) = (parts.pop(), count) else {
            return invalid(match (wanted, count) {
                (Some(_), _) => "It is no longer there. Scan the source again.",
                (None, 0) => "There is no skill or plugin in it.",
                (None, _) => "There are several skills or plugins in it. Name one.",
            });
        };
        let is_added = |path: &str| MARKETPLACES.iter().any(|name| path.ends_with(name));
        let leaves_out = part.components.starts.iter().any(|start| is_added(&start.location.path));
        // Without what only counts in the marketplace, or while someone works in the folder.
        let components = Components::of_tree(&part.tree, false, &[]);
        let part = Part { components, ..part };
        let item = describe(&part, &root, commit.as_ref());
        self.send(EventKind::Started { items: 1 });
        self.send(EventKind::ItemStarted { index: 0, id: item.id.clone(), name: item.name.clone() });
        let online = self.online();
        let mut checked = report(item, &part.tree, part.components, false, online.as_deref(), &self.cancel);
        self.complete(&mut checked, &self.policy);
        self.send(EventKind::ItemFinished { index: 0, decision: checked.decision });
        if self.is_cancelled() {
            return invalid("It was stopped.");
        }
        actions::install(locations, &part.name, part.kind, part.tree, checked, agent, leaves_out)
            .map_err(Error::InvalidRequest)
    }

    fn fetch(&self, source: &RemoteSource) -> Result<Repository, Error> {
        let online = self.online().ok_or_else(|| Error::Internal("the job may not use the network".into()))?;
        self.send(EventKind::Fetching { url: source.url.clone() });
        Repository::fetch(&online, source, &self.cancel)
    }

    fn online(&self) -> Option<Arc<Online>> {
        lock(&self.online).clone()
    }

    /// Adds what is known from outside the item, and what the user thinks of it.
    fn complete(&self, report: &mut ItemReport, policy: &Policy) {
        self.memory.add_to(report, false);
        policy.apply(report);
    }

    /// Whether an AI looks at each item, which costs money.
    fn is_reviewed(&self) -> bool {
        self.online().is_some_and(|online| online.has(OnlineCheck::Ai))
    }

    fn scan_parts(
        &self,
        split: Split,
        only: &[String],
        root: &str,
        commit: Option<&ResolvedSource>,
        items: &mut Vec<ItemReport>,
        elsewhere: &mut Vec<Pointer>,
    ) -> Result<(), Error> {
        let mut parts: Vec<_> = split.parts.into_iter().map(|part| (describe(&part, root, commit), part)).collect();
        parts.retain(|(item, _)| is_wanted(item, only));
        let online = self.online();
        if self.is_reviewed() && items.len() + parts.len() > MAX_AI_ITEMS {
            return Err(too_many_for_ai());
        }
        elsewhere.extend(split.elsewhere);
        self.send(EventKind::Started { items: items.len() + parts.len() });
        for (item, part) in parts {
            // The first one shows that the tree was not read to its end.
            if self.is_cancelled() && !items.is_empty() {
                break;
            }
            let index = items.len();
            self.send(EventKind::ItemStarted { index, id: item.id.clone(), name: item.name.clone() });
            let mut item = report(item, &part.tree, part.components, false, online.as_deref(), &self.cancel);
            self.complete(&mut item, &self.policy);
            self.send(EventKind::ItemFinished { index, decision: item.decision });
            items.push(item);
        }
        Ok(())
    }

    fn evaluate(&self, locations: &Locations, request: EvaluationRequest) -> Result<Evaluation, Error> {
        let EvaluationRequest { source, items: only } = request;
        let mut out = Evaluation {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            items: Vec::new(),
            skipped: 0,
            compared_with: 0,
            problems: Vec::new(),
            commit: None,
            elsewhere: Vec::new(),
            cancelled: false,
        };
        // Things to read, each with the license around it.
        let mut parts: Vec<(Item, Tree, Option<String>)> = Vec::new();
        let mut wanted: Vec<Found> = Vec::new();
        let mut add = |split: Split, root: &str, commit: Option<&ResolvedSource>, elsewhere: &mut Vec<Pointer>| {
            let around: Vec<_> =
                split.parts.iter().map(|part| split.license_around(&part.folder).map(str::to_owned)).collect();
            elsewhere.extend(split.elsewhere);
            parts.extend(split.parts.into_iter().zip(around).map(|(part, license)| {
                let item = describe(&part, root, commit);
                (item, part.tree, license)
            }));
        };
        let query = InventoryQuery::default();
        let mut installed = discover(locations, &query, &self.cancel);
        select(&mut installed, &query);
        match source {
            Source::Installed(query) => {
                let mut discovery = discover(locations, &query, &self.cancel);
                select(&mut discovery, &query);
                (wanted, out.problems) = (discovery.found, discovery.problems);
            }
            Source::Items { ids } => {
                wanted = actions::installed(locations);
                wanted.retain(|found| ids.contains(&found.item.id));
            }
            Source::Local { paths } => {
                for path in distinct(&paths) {
                    let root = path.to_string_lossy();
                    match read_local(&path, &self.cancel) {
                        Ok(tree) => add(split(&tree, &name_of(&path), ""), &root, None, &mut out.elsewhere),
                        Err(error) => {
                            let message = format!("could not be opened: {error}");
                            out.problems.push(Problem { path: root.into(), message });
                        }
                    }
                }
            }
            Source::Remote(source) => match self.split_remote(&source) {
                Err(_) if self.is_cancelled() => {}
                result => {
                    let (split, commit) = result?;
                    add(split, &commit.url, Some(&commit), &mut out.elsewhere);
                    out.commit = Some(commit);
                }
            },
            Source::Skill { .. } => return Err(Error::InvalidRequest("Name the items to evaluate.".into())),
        }
        if parts.is_empty()
            && wanted.is_empty()
            && let Some(Problem { path, message }) = out.problems.first()
        {
            return Err(Error::InvalidRequest(format!("{path} {message}")));
        }
        parts.retain(|(item, ..)| is_wanted(item, &only));
        wanted.retain(|found| is_wanted(&found.item, &only));
        let count = parts.len() + wanted.len();
        self.send(EventKind::Started { items: count });
        // Everything that an agent has at hand, whatever the user asked about.
        let known = self.in_parallel(installed.found, |_, found| {
            evaluate::Installed::read(&found.item, &read(&found, &self.cancel))
        });
        let known = evaluate::Installed::new(known.into_iter().flatten().collect());
        out.compared_with = known.len();
        let first = parts.len();
        let judge = |index: usize, item: Item, tree: &Tree, license: Option<&str>| -> Option<ItemEvaluation> {
            self.send(EventKind::ItemStarted { index, id: item.id.clone(), name: item.name.clone() });
            let evaluation = evaluate::evaluate(item, tree, license, &known, &self.cancel);
            if self.is_cancelled() {
                return None;
            }
            self.send(EventKind::ItemEvaluated { index, grade: evaluation.as_ref().map(ItemEvaluation::grade) });
            evaluation
        };
        let new = self.in_parallel(parts, |index, (item, tree, license)| judge(index, item, &tree, license.as_deref()));
        let old = self.in_parallel(wanted, |index, found| {
            let tree = read(&found, &self.cancel);
            judge(first + index, found.item, &tree, None)
        });
        // Without those that were not read in time.
        let is_read = |event: &&Event| matches!(event.kind, EventKind::ItemEvaluated { .. });
        let read = lock(&self.state).events.iter().filter(is_read).count();
        out.items = new.into_iter().chain(old).flatten().collect();
        out.skipped = read - out.items.len();
        out.cancelled = self.is_cancelled();
        Ok(out)
    }

    fn compare(&self, locations: &Locations, request: CompareRequest) -> Result<Comparison, Error> {
        let invalid = |message: String| Err(Error::InvalidRequest(message));
        let query = InventoryQuery { all: true, ..InventoryQuery::default() };
        let found =
            discover(locations, &query, &self.cancel).found.into_iter().find(|found| found.item.id == request.item);
        let Some(mut found) = found else {
            return invalid(format!("No installed item has the ID {}.", request.item));
        };
        let item = found.item.clone();
        if !matches!(found.content, Content::Dir(_)) {
            return invalid(format!("{} is not a folder, so there is nothing to compare it with.", item.name));
        }
        let (other, commit, has_offers) = match (request.with, item.upstream.clone()) {
            (CompareWith::Remote(source), _) => self.find(&source, &item)?,
            (_, None) => {
                return invalid(format!("No record says which repository {} came from. Name one.", item.name));
            }
            (CompareWith::Newest, Some(upstream)) => self.locate(&upstream.newest, &item, false)?,
            (CompareWith::Installed, Some(upstream)) => match &upstream.installed {
                Some(version) => self.locate(version, &item, true)?,
                None => return invalid(format!("No record says which commit of {} was installed.", item.name)),
            },
        };
        // What a marketplace adds is only comparable if both sides have it.
        if !has_offers {
            found.settings = Components::default();
        }
        self.send(EventKind::Started { items: 2 });
        self.send(EventKind::ItemStarted { index: 0, id: item.id.clone(), name: item.name.clone() });
        let tree = read(&found, &self.cancel);
        let mut components = Components::of_tree(&tree, false, &[]);
        components.merge(found.settings);
        let mut installed = Side { report: report(item, &tree, components, false, None, &self.cancel), tree };
        self.complete(&mut installed.report, &self.policy);
        self.send(EventKind::ItemFinished { index: 0, decision: installed.report.decision });
        let described = describe(&other, &commit.url, Some(&commit));
        self.send(EventKind::ItemStarted { index: 1, id: described.id.clone(), name: described.name.clone() });
        let mut other = Side {
            report: report(described, &other.tree, other.components, false, None, &self.cancel),
            tree: other.tree,
        };
        self.complete(&mut other.report, &self.policy);
        self.send(EventKind::ItemFinished { index: 1, decision: other.report.decision });
        Ok(compare(installed, other, commit))
    }

    /// Follows an agent's record of where an item came from. The flag says whether the part
    /// includes what the marketplace adds.
    fn locate(&self, version: &Version, item: &Item, is_exact: bool) -> Result<(Part, ResolvedSource, bool), Error> {
        let Some(name) = &version.plugin else {
            let (part, commit) = self.folder(&version.source, item, &[])?;
            return Ok((part, commit, false));
        };
        let invalid = |message: String| Err(Error::InvalidRequest(message));
        let repository = self.fetch(&version.source)?;
        let commit = repository.source.clone();
        let is_claude = item.agent == Some(Agent::Claude);
        // Claude Code knows only its own file. Codex prefers the ones below `.agents`.
        let order: &[usize] = if is_claude { &[0] } else { &[1, 2, 0, 3] };
        let files = repository.tree(&MARKETPLACES, &self.cancel);
        let mut offers = tree_offers(&files);
        offers.retain(|offer| &offer.name == name);
        let Some(offer) = order.iter().find_map(|index| offers.iter().find(|o| o.file.0 == MARKETPLACES[*index]))
        else {
            return invalid(format!("{} does not offer a plugin named {name} any more.", commit.url));
        };
        // Codex uses the entry only for plugins without a manifest.
        let given = std::slice::from_ref(offer);
        match &offer.place {
            Place::Folder(folder) => {
                let path = folder.trim_end_matches('/');
                let folders: &[&str] = if path.is_empty() { &[] } else { &[path] };
                let tree = repository.tree(folders, &self.cancel);
                if !tree.has_folder(folder) && tree.stopped.is_none() {
                    return Err(no_folder(&ResolvedSource { path: Some(path.into()), ..commit }));
                }
                let given = if is_claude || !has_manifest(&tree, folder) { given } else { &[] };
                let whole = repository_name(&commit.url);
                Ok((part(&tree, folder, item.kind, given, &whole, false), commit, true))
            }
            Place::Elsewhere(_, Some(source)) => {
                if is_exact && !source.reference.as_deref().is_some_and(is_commit) {
                    return invalid(format!("No record says which commit of {name} was installed."));
                }
                let (part, commit) = self.folder(source, item, if is_claude { given } else { &[] })?;
                Ok((part, commit, true))
            }
            Place::Elsewhere(location, None) => {
                invalid(format!("{name} comes from {location}, which this version cannot read."))
            }
        }
    }

    /// The item in exactly this folder of a repository.
    fn folder(&self, source: &RemoteSource, item: &Item, offers: &[Offer]) -> Result<(Part, ResolvedSource), Error> {
        let repository = self.fetch(source)?;
        let commit = repository.source.clone();
        let folders: Vec<&str> = commit.path.as_deref().into_iter().collect();
        let tree = repository.tree(&folders, &self.cancel);
        let folder = commit.path.as_ref().map(|path| format!("{path}/")).unwrap_or_default();
        if !tree.has_folder(&folder) && tree.stopped.is_none() {
            return Err(no_folder(&commit));
        }
        Ok((part(&tree, &folder, item.kind, offers, &repository_name(&commit.url), false), commit))
    }

    /// The item in a repository that the user named. Without a folder, its name must be clear.
    fn find(&self, source: &RemoteSource, item: &Item) -> Result<(Part, ResolvedSource, bool), Error> {
        // The address itself can name a folder.
        let source = checked(source)?;
        if source.path.is_some() {
            let (part, commit) = self.folder(&source, item, &[])?;
            return Ok((part, commit, false));
        }
        let repository = self.fetch(&source)?;
        let commit = repository.source.clone();
        let tree = repository.tree(&[], &self.cancel);
        let mut parts = split(&tree, &repository_name(&commit.url), "").parts;
        if parts.len() > 1 {
            parts.retain(|part| part.kind == item.kind && part.name == item.name);
        }
        match &parts[..] {
            [found] => {
                let (name, folder) = (&found.name, &found.folder);
                let commit = ResolvedSource {
                    path: Some(folder.trim_end_matches('/').to_owned()).filter(|path| !path.is_empty()),
                    ..commit
                };
                Ok((part(&tree, folder, item.kind, &[], name, false), commit, false))
            }
            parts => Err(Error::InvalidRequest(format!(
                "{} holds {} items named {}. Name the folder to compare with.",
                commit.url,
                if parts.is_empty() { "no" } else { "several" },
                item.name
            ))),
        }
    }

    fn is_finished(&self) -> bool {
        lock(&self.state).result.is_some()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// In the order of `found`. If the job is cancelled, some are missing.
    pub fn scan_all(&self, found: Vec<Found>, policy: &Policy) -> Vec<ItemReport> {
        self.send(EventKind::Started { items: found.len() });
        // The same folder is often installed in several agents. Read it once.
        let mut groups: Vec<Vec<(usize, Found)>> = Vec::new();
        let mut known: HashMap<String, usize> = HashMap::new();
        for (index, found) in found.into_iter().enumerate() {
            let is_plain = found.settings.starts.is_empty() && found.settings.findings.is_empty();
            let group = match place(&found.item).filter(|_| is_plain) {
                Some(place) => *known.entry(place).or_insert(groups.len()),
                None => groups.len(),
            };
            groups.resize_with(groups.len().max(group + 1), Vec::new);
            groups[group].push((index, found));
        }
        let online = self.online();
        let reports = self.in_parallel(groups, |_, group| {
            let mut reports: Vec<(usize, ItemReport)> = Vec::new();
            for (index, found) in group {
                self.send(EventKind::ItemStarted { index, id: found.item.id.clone(), name: found.item.name.clone() });
                let mut report = match reports.first() {
                    Some((_, first)) => {
                        let report = ItemReport { item: found.item, ..first.clone() };
                        self.memory.share(first, &report);
                        report
                    }
                    None => scan(found, online.as_deref(), &self.cancel),
                };
                self.complete(&mut report, policy);
                self.send(EventKind::ItemFinished { index, decision: report.decision });
                reports.push((index, report));
            }
            reports
        });
        let reports: BTreeMap<_, _> = reports.into_iter().flatten().collect();
        reports.into_values().collect()
    }

    /// Does the work for all of them, in their order. If the job is cancelled, some are missing.
    fn in_parallel<T: Send, R: Send>(&self, all: Vec<T>, work: impl Fn(usize, T) -> R + Sync) -> Vec<R> {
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
        let workers = thread::available_parallelism().map_or(1, usize::from).min(MAX_WORKERS);
        thread::scope(|scope| {
            for _ in 1..workers {
                // Without a further thread, it only takes longer.
                let _ = thread::Builder::new().stack_size(STACK).spawn_scoped(scope, work);
            }
            work();
        });
        done.into_inner().unwrap_or_else(PoisonError::into_inner).into_values().collect()
    }

    fn finish(&self, items: Vec<ItemReport>) -> Report {
        let mut summary: BTreeMap<Decision, usize> = BTreeMap::new();
        for item in &items {
            *summary.entry(item.decision).or_default() += 1;
        }
        Report {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            items,
            summary,
            left_out: BTreeMap::new(),
            problems: Vec::new(),
            moved: Vec::new(),
            not_searched: Vec::new(),
            commit: None,
            elsewhere: Vec::new(),
            policy: self.policy.file().map(|file| file.to_string_lossy().into_owned()),
            cancelled: self.is_cancelled(),
        }
    }
}

fn is_wanted(item: &Item, only: &[String]) -> bool {
    only.is_empty() || only.contains(&item.id)
}

fn too_many_for_ai() -> Error {
    let message = format!(
        "An AI review costs money for each item, so it takes at most {MAX_AI_ITEMS} at once. Name single items or folders."
    );
    Error::InvalidRequest(message)
}

fn check_paths(paths: &[String]) -> Result<(), Error> {
    if paths.is_empty() {
        return Err(Error::InvalidRequest("Name at least one folder or file.".into()));
    }
    match paths.iter().find(|path| !Path::new(path).exists()) {
        Some(path) => Err(Error::InvalidRequest(format!("{path} does not exist."))),
        None => Ok(()),
    }
}

/// Splits a folder like a scan does.
fn contents(path: &Path) -> Contents {
    let root = path.to_string_lossy().into_owned();
    match read_local(path, &AtomicBool::new(false)) {
        Ok(tree) => {
            let split = split(&tree, &name_of(path), "");
            let items = split.parts.iter().map(|part| describe(part, &root, None)).collect();
            let problem = tree.stopped.map(|gap| gap.reason);
            Contents { path: root, items, elsewhere: split.elsewhere, problem }
        }
        Err(error) => Contents {
            path: root,
            items: Vec::new(),
            elsewhere: Vec::new(),
            problem: Some(format!("could not be opened: {error}")),
        },
    }
}

fn no_folder(source: &ResolvedSource) -> Error {
    let path = source.path.as_deref().unwrap_or(".");
    Error::InvalidRequest(format!("{} has no folder {path} at commit {}.", source.url, source.commit))
}

/// The real paths, without folders that lie inside another one of them.
fn distinct(paths: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        let path = Path::new(path).canonicalize().unwrap_or_else(|_| path.into());
        let is_covered = |other: &PathBuf| &path == other || path.is_dir() && path.starts_with(other);
        if !out.iter().any(is_covered) {
            out.retain(|other| !(other.is_dir() && other.starts_with(&path)));
            out.push(path);
        }
    }
    out
}

fn place(item: &Item) -> Option<String> {
    Some(Path::new(&item.path).canonicalize().ok()?.to_string_lossy().into_owned())
}

/// Removes the items that the client did not ask for, but counts them.
fn select(discovery: &mut Discovery, query: &InventoryQuery) -> BTreeMap<Status, usize> {
    let mut left_out: BTreeMap<Status, usize> = BTreeMap::new();
    discovery.found.retain(|Found { item, .. }| {
        let wanted = query.all || item.status.is_default();
        if !wanted {
            *left_out.entry(item.status).or_default() += 1;
        }
        wanted
    });
    left_out
}

/// A panic in one scan must not make every later call fail.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
