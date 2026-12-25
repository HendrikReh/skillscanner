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
    API_VERSION, Agent, Capabilities, CompareRequest, CompareWith, Comparison, Contents, Decision, Engine, Error,
    Event, EventKind, Inventory, InventoryQuery, Item, ItemReport, JobId, Pointer, Problem, RemoteSource, Report,
    ResolvedSource, ScanRequest, Source, Status, Version,
};

use crate::{
    agents::{Content, Discovery, Found, Locations, discover, name_of},
    analyse::{CHECKS, STACK},
    compare::{Side, compare},
    components::Components,
    config,
    git::{Repository, checked, is_commit, repository_name},
    marketplace::{MARKETPLACES, Offer, Place},
    policy::Policy,
    rules,
    scan::{describe, read, read_local, report, scan},
    split::{Part, Split, has_manifest, part, split, tree_offers},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// A service can run for weeks, and a report can be large.
const FINISHED_JOBS: usize = 20;
/// Items that are read at the same time. Each can need a lot of memory.
const MAX_WORKERS: usize = 6;

/// Reads the config file and the policy again for every request, so that a change counts at once.
pub struct LocalEngine {
    locations: Locations,
    config: Option<PathBuf>,
    policy: Option<PathBuf>,
    is_offline: bool,
    jobs: Mutex<Jobs>,
}

struct Jobs {
    last: u64,
    known: BTreeMap<JobId, Arc<Job>>,
}

#[derive(Default)]
struct Job {
    state: Mutex<State>,
    changed: Condvar,
    cancel: AtomicBool,
    policy: Policy,
}

#[derive(Default)]
struct State {
    events: Vec<Event>,
    result: Option<Result<Done, Error>>,
}

#[derive(Clone)]
enum Done {
    Scan(Box<Report>),
    Compare(Box<Comparison>),
}

impl LocalEngine {
    /// `locations`: the folders to use unless the config file moves them.
    pub fn new(locations: Locations) -> Self {
        // A client may still hold a number from a service that has stopped since.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        let last = u64::try_from(now.as_millis()).unwrap_or_default();
        let jobs = Mutex::new(Jobs { last, known: BTreeMap::new() });
        Self { locations, config: None, policy: None, is_offline: false, jobs }
    }

    /// Reads these files instead of the usual ones. Unlike those, they must exist.
    #[must_use]
    pub fn with_files(self, config: Option<PathBuf>, policy: Option<PathBuf>) -> Self {
        Self { config, policy, ..self }
    }

    /// Refuses every request that would need the network.
    #[must_use]
    pub fn offline(self) -> Self {
        Self { is_offline: true, ..self }
    }

    pub fn is_busy(&self) -> bool {
        lock(&self.jobs).known.values().any(|job| !job.is_finished())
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

    fn locations(&self) -> Result<Locations, Error> {
        self.locations.clone().with_config(self.config.as_deref()).map_err(Error::InvalidRequest)
    }

    fn check_online(&self) -> Result<(), Error> {
        if self.is_offline {
            return Err(Error::InvalidRequest("This needs the network, but offline mode is on.".into()));
        }
        Ok(())
    }

    fn start(
        &self,
        work: impl FnOnce(&Job, &Locations) -> Result<Done, Error> + Send + 'static,
    ) -> Result<JobId, Error> {
        let locations = self.locations()?;
        let policy = Policy::read(&locations, self.policy.as_deref()).map_err(Error::InvalidRequest)?;
        let job = Arc::new(Job { policy, ..Job::default() });
        let id = lock(&self.jobs).add(job.clone());
        let running = job.clone();
        let run = move || {
            let job = running;
            let result = catch_unwind(AssertUnwindSafe(|| work(&job, &locations)))
                .unwrap_or_else(|_| Err(Error::Internal("the scan crashed".into())));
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
        let mut discovery = discover(&self.locations()?, query, &AtomicBool::new(false));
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
        let file = self.config.clone().unwrap_or_else(|| self.locations.config_file());
        config::include(&self.locations.home, &file, Path::new(path)).map_err(Error::InvalidRequest)
    }

    fn start_scan(&self, request: ScanRequest) -> Result<JobId, Error> {
        match &request.source {
            Source::Local { paths } => check_paths(paths)?,
            Source::Remote(_) => self.check_online()?,
            Source::Installed(_) => {}
        }
        self.start(|job, locations| Ok(Done::Scan(Box::new(job.scan(locations, request.source)?))))
    }

    fn start_compare(&self, request: CompareRequest) -> Result<JobId, Error> {
        self.check_online()?;
        self.start(|job, locations| Ok(Done::Compare(Box::new(job.compare(locations, request)?))))
    }

    fn resolve(&self, source: &RemoteSource) -> Result<ResolvedSource, Error> {
        self.check_online()?;
        Repository::resolve(source, &AtomicBool::new(false))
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
        match lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))? {
            Done::Scan(report) => Ok(*report),
            Done::Compare(_) => Err(Error::InvalidRequest("This job is a comparison.".into())),
        }
    }

    fn comparison(&self, id: JobId) -> Result<Comparison, Error> {
        match lock(&self.job(id)?.state).result.clone().unwrap_or(Err(Error::NotFinished))? {
            Done::Compare(comparison) => Ok(*comparison),
            Done::Scan(_) => Err(Error::InvalidRequest("This job is a scan.".into())),
        }
    }
}

impl Job {
    fn send(&self, kind: EventKind) {
        let mut state = lock(&self.state);
        let seq = state.events.len() as u64 + 1;
        state.events.push(Event { seq, kind });
        self.changed.notify_all();
    }

    fn scan(&self, locations: &Locations, source: Source) -> Result<Report, Error> {
        match source {
            Source::Installed(query) => {
                let mut discovery = discover(locations, &query, &self.cancel);
                let left_out = select(&mut discovery, &query);
                let Discovery { found, problems, moved, not_searched, .. } = discovery;
                let items = self.scan_all(found);
                Ok(Report { left_out, problems, moved, not_searched, ..self.finish(items) })
            }
            Source::Local { paths } => self.scan_local(&paths),
            Source::Remote(source) => self.scan_remote(&source),
        }
    }

    fn scan_local(&self, paths: &[String]) -> Result<Report, Error> {
        let mut items = Vec::new();
        let mut elsewhere = Vec::new();
        let mut problems = Vec::new();
        for path in distinct(paths) {
            if self.is_cancelled() {
                break;
            }
            let root = path.to_string_lossy();
            match read_local(&path, &self.cancel) {
                Ok(tree) => {
                    let split = split(&tree, &name_of(&path), "");
                    self.scan_parts(split, &root, None, &mut items, &mut elsewhere);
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

    fn scan_remote(&self, source: &RemoteSource) -> Result<Report, Error> {
        let repository = match self.fetch(source) {
            Err(_) if self.is_cancelled() => return Ok(self.finish(Vec::new())),
            repository => repository?,
        };
        let commit = &repository.source;
        let only = commit.path.as_ref().map(|path| format!("{path}/")).unwrap_or_default();
        let folders: Vec<&str> = match &commit.path {
            // A marketplace can add hooks to a plugin, so its files count as well.
            Some(path) => MARKETPLACES.into_iter().chain([path.as_str()]).collect(),
            None => Vec::new(),
        };
        let tree = repository.tree(&folders, &self.cancel);
        if !tree.has_folder(&only) && tree.stopped.is_none() {
            return Err(no_folder(commit));
        }
        let mut items = Vec::new();
        let mut elsewhere = Vec::new();
        let split = split(&tree, &repository_name(&commit.url), &only);
        self.scan_parts(split, &commit.url, Some(commit), &mut items, &mut elsewhere);
        Ok(Report { elsewhere, commit: Some(commit.clone()), ..self.finish(items) })
    }

    fn fetch(&self, source: &RemoteSource) -> Result<Repository, Error> {
        self.send(EventKind::Fetching { url: source.url.clone() });
        Repository::fetch(source, &self.cancel)
    }

    fn scan_parts(
        &self,
        split: Split,
        root: &str,
        commit: Option<&ResolvedSource>,
        items: &mut Vec<ItemReport>,
        elsewhere: &mut Vec<Pointer>,
    ) {
        elsewhere.extend(split.elsewhere);
        self.send(EventKind::Started { items: items.len() + split.parts.len() });
        for part in split.parts {
            // The first one shows that the tree was not read to its end.
            if self.is_cancelled() && !items.is_empty() {
                break;
            }
            let index = items.len();
            let item = describe(&part, root, commit);
            self.send(EventKind::ItemStarted { index, id: item.id.clone(), name: item.name.clone() });
            let mut item = report(item, &part.tree, part.components, false, &self.cancel);
            self.policy.apply(&mut item);
            self.send(EventKind::ItemFinished { index, decision: item.decision });
            items.push(item);
        }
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
        let mut installed = Side { report: report(item, &tree, components, false, &self.cancel), tree };
        self.policy.apply(&mut installed.report);
        self.send(EventKind::ItemFinished { index: 0, decision: installed.report.decision });
        let described = describe(&other, &commit.url, Some(&commit));
        self.send(EventKind::ItemStarted { index: 1, id: described.id.clone(), name: described.name.clone() });
        let mut other =
            Side { report: report(described, &other.tree, other.components, false, &self.cancel), tree: other.tree };
        self.policy.apply(&mut other.report);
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

    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn scan_all(&self, found: Vec<Found>) -> Vec<ItemReport> {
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
        let waiting = Mutex::new(groups.into_iter());
        let reports: Mutex<BTreeMap<usize, ItemReport>> = Mutex::default();
        let work = || {
            loop {
                let next = lock(&waiting).next();
                let Some(group) = next.filter(|_| !self.is_cancelled()) else { return };
                let mut first: Option<ItemReport> = None;
                for (index, found) in group {
                    self.send(EventKind::ItemStarted {
                        index,
                        id: found.item.id.clone(),
                        name: found.item.name.clone(),
                    });
                    let mut report = match &first {
                        Some(first) => ItemReport { item: found.item, ..first.clone() },
                        None => scan(found, &self.cancel),
                    };
                    self.policy.apply(&mut report);
                    self.send(EventKind::ItemFinished { index, decision: report.decision });
                    lock(&reports).insert(index, report.clone());
                    first.get_or_insert(report);
                }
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
        reports.into_inner().unwrap_or_else(PoisonError::into_inner).into_values().collect()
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
