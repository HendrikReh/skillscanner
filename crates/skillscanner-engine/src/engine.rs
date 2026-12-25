//! Runs scans as background jobs inside the calling process.

use std::{
    collections::{BTreeMap, HashMap},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use skillscanner_api::{
    API_VERSION, Agent, Capabilities, CompareRequest, CompareWith, Comparison, Decision, Engine, Error, Event,
    EventKind, Inventory, InventoryQuery, Item, ItemReport, JobId, Pointer, Problem, RemoteSource, Report,
    ResolvedSource, ScanRequest, Source, Status, Version,
};

use crate::{
    agents::{Content, Discovery, Found, Locations, discover, name_of},
    analyse::{CHECKS, STACK},
    compare::{Side, compare},
    components::Components,
    git::{Repository, checked, is_commit, repository_name},
    marketplace::{MARKETPLACES, Offer, Place},
    policy::Policy,
    rules,
    scan::{describe, read, read_local, report, scan},
    split::{Part, Split, has_manifest, part, split, tree_offers},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct LocalEngine {
    locations: Locations,
    policy: Arc<Policy>,
    is_offline: bool,
    jobs: Mutex<HashMap<JobId, Arc<Job>>>,
    last_job: AtomicU64,
}

#[derive(Default)]
struct Job {
    state: Mutex<State>,
    changed: Condvar,
    cancel: AtomicBool,
    policy: Arc<Policy>,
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
    pub fn new(locations: Locations) -> Self {
        Self {
            locations,
            policy: Arc::default(),
            is_offline: false,
            jobs: Mutex::default(),
            last_job: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn with_policy(self, policy: Policy) -> Self {
        Self { policy: Arc::new(policy), ..self }
    }

    /// Refuses every request that would need the network.
    #[must_use]
    pub fn offline(self) -> Self {
        Self { is_offline: true, ..self }
    }

    fn check_online(&self) -> Result<(), Error> {
        if self.is_offline {
            return Err(Error::InvalidRequest("This needs the network, but offline mode is on.".into()));
        }
        Ok(())
    }

    fn start(&self, work: impl FnOnce(&Job, &Locations) -> Result<Done, Error> + Send + 'static) -> JobId {
        let id = JobId(self.last_job.fetch_add(1, Ordering::Relaxed) + 1);
        let job = Arc::new(Job { policy: self.policy.clone(), ..Job::default() });
        lock(&self.jobs).insert(id, job.clone());
        let locations = self.locations.clone();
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
        id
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
            missing_checks: Vec::new(),
            rules: rules::all(),
        }
    }

    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory, Error> {
        let mut discovery = discover(&self.locations, query, &AtomicBool::new(false));
        let left_out = select(&mut discovery, query);
        let Discovery { found, problems, moved, not_searched, .. } = discovery;
        let items = found.into_iter().map(|found| found.item).collect();
        Ok(Inventory { api_version: API_VERSION, items, left_out, problems, moved, not_searched })
    }

    fn start_scan(&self, request: ScanRequest) -> Result<JobId, Error> {
        if let Source::Local { paths } = &request.source {
            if paths.is_empty() {
                return Err(Error::InvalidRequest("Name at least one folder or file.".into()));
            }
            if let Some(path) = paths.iter().find(|path| !Path::new(path).exists()) {
                return Err(Error::InvalidRequest(format!("{path} does not exist.")));
            }
        }
        if let Source::Remote(_) = request.source {
            self.check_online()?;
        }
        Ok(self.start(|job, locations| Ok(Done::Scan(Box::new(job.scan(locations, request.source)?)))))
    }

    fn start_compare(&self, request: CompareRequest) -> Result<JobId, Error> {
        self.check_online()?;
        Ok(self.start(|job, locations| Ok(Done::Compare(Box::new(job.compare(locations, request)?)))))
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
            self.send(EventKind::ItemStarted { index, name: part.name.clone() });
            let mut item = report(describe(&part, root, commit), &part.tree, part.components, false, &self.cancel);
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
        self.send(EventKind::ItemStarted { index: 0, name: item.name.clone() });
        let tree = read(&found, &self.cancel);
        let mut components = Components::of_tree(&tree, false, &[]);
        components.merge(found.settings);
        let mut installed = Side { report: report(item, &tree, components, false, &self.cancel), tree };
        self.policy.apply(&mut installed.report);
        self.send(EventKind::ItemFinished { index: 0, decision: installed.report.decision });
        self.send(EventKind::ItemStarted { index: 1, name: other.name.clone() });
        let described = describe(&other, &commit.url, Some(&commit));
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

    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn scan_all(&self, found: Vec<Found>) -> Vec<ItemReport> {
        self.send(EventKind::Started { items: found.len() });
        let mut reports: Vec<ItemReport> = Vec::with_capacity(found.len());
        // The same folder is often installed in several agents. Read it once.
        let mut done: HashMap<String, usize> = HashMap::new();
        for (index, found) in found.into_iter().enumerate() {
            if self.is_cancelled() {
                break;
            }
            self.send(EventKind::ItemStarted { index, name: found.item.name.clone() });
            let place =
                place(&found.item).filter(|_| found.settings.starts.is_empty() && found.settings.findings.is_empty());
            let mut report = match place.as_ref().and_then(|place| done.get(place)) {
                Some(&earlier) => ItemReport { item: found.item, ..reports[earlier].clone() },
                None => scan(found, &self.cancel),
            };
            self.policy.apply(&mut report);
            if let Some(place) = place {
                done.entry(place).or_insert(index);
            }
            self.send(EventKind::ItemFinished { index, decision: report.decision });
            reports.push(report);
        }
        reports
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
