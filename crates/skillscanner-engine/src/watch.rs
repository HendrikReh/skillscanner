//! Notices when installed items appear, change or go away.
//!
//! The system says which files have changed. To be sure, everything is compared again from time to
//! time, by the size, time and number of each file. Only what differs is scanned.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::{
        atomic::AtomicBool,
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    time::{Duration, Instant},
};

use notify::{EventKind as Kind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use skillscanner_api::{Decision, Error, EventKind, InventoryQuery, Item, ItemChange, ItemChangeKind, ItemReport};

use crate::{
    agents::{Content, Discovery, Found, Locations, discover},
    engine::{Files, jobs::Job},
    policy::Policy,
    scan::called_scripts,
    store::Store,
    tree::{MAX_ENTRIES, hex},
};

/// An installation or update writes many files, so wait until it is over.
const QUIET_TIME: Duration = Duration::from_millis(400);
const MAX_DELAY: Duration = Duration::from_secs(3);
/// An item that was replaced is missing for a moment.
const MISSING_TIME: Duration = Duration::from_secs(2);
/// For files in folders that are not watched, because too much happens there.
const LOOSE_FILES_TIME: Duration = Duration::from_secs(5);
const EVERYTHING_TIME: Duration = Duration::from_secs(600);
/// If the system does not report changes.
const BLIND_TIME: Duration = Duration::from_secs(60);
const PAUSE: Duration = Duration::from_millis(250);
/// The client has gone if it does not ask for so long.
const LONELY_TIME: Duration = Duration::from_secs(60);
const MAX_EVENTS: u64 = 20_000;

/// Agents write here all the time, and load nothing from it.
const NOISE: [&str; 18] = [
    "archived_sessions",
    "cache",
    "conversations",
    "debug",
    "file-history",
    "history.jsonl",
    "log",
    "logs",
    "paste-cache",
    "projects",
    "session-env",
    "sessions",
    "shell-snapshots",
    "statsig",
    "tasks",
    "telemetry",
    "tmp",
    "todos",
];

const SETTINGS: [&str; 5] = ["settings.json", "config.toml", "hooks.json", "config.json", "config.yaml"];

/// Everything known about each item, by its ID.
type Baseline = BTreeMap<String, Known>;

#[derive(Serialize, Deserialize)]
struct Known {
    item: Item,
    /// The size, time and number of each file.
    files: String,
    settings: String,
    content: String,
    decision: Decision,
}

/// What to look at again.
enum Due {
    Everything,
    /// Items that hold one of these files. New items are found in any case.
    Paths(BTreeSet<PathBuf>),
}

pub(crate) fn watch(
    job: &Job,
    files: &Files,
    scan: impl Fn(Vec<Found>, &Policy) -> Vec<ItemReport>,
) -> Result<(), Error> {
    let (send, receive) = channel();
    let mut eyes = Eyes { watcher: notify::recommended_watcher(send).ok(), roots: BTreeSet::new(), is_blind: false };
    let mut state = State { known: None, missing: BTreeSet::new(), unsaved: None };
    let mut locations = files.locations()?;
    let mut policy = files.policy(&locations)?;
    let store = Store::at(&locations.data);
    state.known = store.watched();
    let mut due = Due::Everything;
    let mut last_complete = Instant::now();
    let mut is_first = true;
    loop {
        if let Due::Everything = due {
            last_complete = Instant::now();
        }
        // While the user edits these files, they can be wrong for a moment.
        if let Ok(new) = files.locations()
            && let Ok(new_policy) = files.policy(&new)
        {
            (locations, policy) = (new, new_policy);
        }
        let Discovery { mut found, editor_files, .. } = discover(&locations, &InventoryQuery::default(), &job.cancel);
        found.retain(|found| found.item.status.is_default());
        // First listen, then look. Otherwise a change in between would go unnoticed.
        eyes.watch(&locations, &found);
        let loose = eyes.loose_files(&locations, &found, editor_files);
        let items: Vec<PathBuf> = found.iter().filter_map(real).collect();
        state.look(job, found, &due, |found| scan(found, &policy));
        if job.is_cancelled() {
            return Ok(());
        }
        if is_first {
            let count = state.known.as_ref().map_or(0, Baseline::len);
            job.send(EventKind::Watching { items: count });
            is_first = false;
        }
        let complete = last_complete + if eyes.is_blind { BLIND_TIME } else { EVERYTHING_TIME };
        let again = if state.missing.is_empty() { complete } else { complete.min(Instant::now() + MISSING_TIME) };
        let wait = Wait { job, receive: &receive, roots: &eyes.roots, items: &items, loose: &loose, complete, again };
        match wait.wait(|| state.save(job, &store)) {
            Some(next) => due = next,
            None => return Ok(()),
        }
    }
}

struct Eyes {
    watcher: Option<RecommendedWatcher>,
    roots: BTreeSet<PathBuf>,
    is_blind: bool,
}

impl Eyes {
    fn watch(&mut self, locations: &Locations, found: &[Found]) {
        let mut wanted: BTreeSet<PathBuf> =
            locations.roots().iter().filter_map(|root| root.canonicalize().ok()).filter(|root| root.is_dir()).collect();
        // Links can lead anywhere.
        wanted.extend(found.iter().filter(|found| matches!(found.content, Content::Dir(_))).filter_map(real));
        let all = wanted.clone();
        wanted.retain(|path| !path.ancestors().skip(1).any(|above| all.contains(above)));
        let Some(watcher) = &mut self.watcher else {
            self.is_blind = true;
            return;
        };
        for old in self.roots.difference(&wanted) {
            let _ = watcher.unwatch(old);
        }
        for new in wanted.difference(&self.roots) {
            self.is_blind |= watcher.watch(new, RecursiveMode::Recursive).is_err();
        }
        self.roots = wanted;
    }

    /// Settings files that are not in a watched folder, with their present state.
    fn loose_files(
        &self,
        locations: &Locations,
        found: &[Found],
        editor_files: Vec<PathBuf>,
    ) -> BTreeMap<PathBuf, String> {
        let settings = found.iter().filter(|found| matches!(found.content, Content::None));
        let files = settings.map(|found| PathBuf::from(&found.item.path));
        let files = files.chain([locations.claude_state.clone(), locations.config_file()]);
        // Dotfile managers replace such files with links.
        let roots = locations.roots().into_iter();
        let files = files.chain(roots.flat_map(|root| SETTINGS.map(|name| root.join(name))));
        let real = files.map(|path| path.canonicalize().unwrap_or(path));
        let is_watched = |path: &PathBuf| self.roots.iter().any(|root| path.starts_with(root));
        real.chain(editor_files).filter(|path| !is_watched(path)).map(|path| (path.clone(), mark(&path))).collect()
    }
}

struct State {
    /// `None` until everything was seen once.
    known: Option<Baseline>,
    /// Items that were not there the last time.
    missing: BTreeSet<String>,
    /// The number of the last event about something that is not saved yet.
    unsaved: Option<u64>,
}

impl State {
    fn look(&mut self, job: &Job, found: Vec<Found>, due: &Due, scan: impl Fn(Vec<Found>) -> Vec<ItemReport>) {
        let is_new = self.known.is_none();
        let known = self.known.get_or_insert_default();
        let present: BTreeSet<String> = found.iter().map(|found| found.item.id.clone()).collect();
        let mut marks = Vec::new();
        let mut suspects = Vec::new();
        for found in found {
            let settings = settings(&found);
            let old = known.get(&found.item.id);
            // The files are looked at before the scan, so that a change during the scan counts later.
            let files = match old {
                Some(old) if !due.covers(&found) => old.files.clone(),
                _ => fingerprint(&found, &job.cancel),
            };
            if old.is_none_or(|old| old.files != files || old.settings != settings) {
                marks.push((files, settings));
                suspects.push(found);
            }
        }
        if !suspects.is_empty() {
            self.unsaved.get_or_insert_default();
        }
        let gone: BTreeSet<String> = known.keys().filter(|id| !present.contains(*id)).cloned().collect();
        for (report, (files, settings)) in scan(suspects).into_iter().zip(marks) {
            // Then it was not read to its end.
            if job.is_cancelled() {
                break;
            }
            let ItemReport { item, decision, content_hash: content, .. } = report;
            // After an update, the folder of a plugin often has another name.
            let is_same = |id: &&String| {
                let old = &known[*id].item;
                (old.agent, old.kind, &old.name) == (item.agent, item.kind, &item.name)
            };
            let old = known.contains_key(&item.id).then(|| item.id.clone());
            let old = old.or_else(|| gone.iter().filter(|id| known.contains_key(*id)).find(is_same).cloned());
            let old = old.and_then(|id| known.remove(&id));
            let change = match &old {
                Some(old) if old.content == content => None,
                Some(old) => Some((ItemChangeKind::Changed, Some(old.decision))),
                None => Some((ItemChangeKind::New, None)),
            };
            if let Some((kind, before)) = change.filter(|_| !is_new) {
                let change = ItemChange {
                    kind,
                    item: item.clone(),
                    decision: Some(decision),
                    before,
                    content_hash: Some(content.clone()),
                };
                self.unsaved = Some(job.send(EventKind::Changed(Box::new(change))));
            }
            known.insert(item.id.clone(), Known { item, files, settings, content, decision });
        }
        if is_new && job.is_cancelled() {
            self.known = None;
            return;
        }
        let missing: BTreeSet<String> = gone.into_iter().filter(|id| known.contains_key(id)).collect();
        for id in missing.intersection(&self.missing) {
            if let Some(old) = known.remove(id) {
                let change = ItemChange {
                    kind: ItemChangeKind::Gone,
                    item: old.item,
                    decision: None,
                    before: Some(old.decision),
                    content_hash: None,
                };
                self.unsaved = Some(job.send(EventKind::Changed(Box::new(change))));
            }
        }
        self.missing = missing.into_iter().filter(|id| known.contains_key(id)).collect();
    }

    /// A change that no client has received is reported again next time.
    fn save(&mut self, job: &Job, store: &Store) {
        if self.unsaved.is_some_and(|last| last <= job.attention().0) {
            // Without it, the next watch reports the same changes again.
            let _ = store.save_watched(&self.known);
            self.unsaved = None;
        }
    }
}

struct Wait<'a> {
    job: &'a Job,
    receive: &'a Receiver<notify::Result<notify::Event>>,
    roots: &'a BTreeSet<PathBuf>,
    items: &'a [PathBuf],
    loose: &'a BTreeMap<PathBuf, String>,
    complete: Instant,
    again: Instant,
}

impl Wait<'_> {
    /// `None` when the watch is over.
    fn wait(&self, mut often: impl FnMut()) -> Option<Due> {
        let start = Instant::now();
        let mut paths = BTreeSet::new();
        let mut first = None;
        let mut last = start;
        let mut is_unsure = false;
        let mut next_loose = start + LOOSE_FILES_TIME;
        loop {
            often();
            let (seen, asked) = self.job.attention();
            let is_lonely = asked.unwrap_or_else(|| start.elapsed()) > LONELY_TIME;
            if self.job.is_cancelled() || is_lonely || seen > MAX_EVENTS {
                return None;
            }
            let until = Instant::now() + PAUSE;
            loop {
                match self.receive.recv_timeout(until.saturating_duration_since(Instant::now())) {
                    Ok(Ok(event)) if matches!(event.kind, Kind::Access(_)) => {}
                    Ok(Ok(event)) => {
                        is_unsure |= event.need_rescan();
                        let before = paths.len();
                        paths.extend(event.paths.into_iter().filter(|path| self.matters(path)));
                        if paths.len() > before || is_unsure {
                            last = Instant::now();
                            first.get_or_insert(last);
                        }
                    }
                    Ok(Err(_)) => is_unsure = true,
                    Err(RecvTimeoutError::Timeout) => break,
                    // There is no watcher.
                    Err(RecvTimeoutError::Disconnected) => {
                        std::thread::sleep(until.saturating_duration_since(Instant::now()));
                        break;
                    }
                }
            }
            let now = Instant::now();
            if is_unsure || now >= self.complete {
                return Some(Due::Everything);
            }
            if first.is_some_and(|first| now >= last + QUIET_TIME || now >= first + MAX_DELAY) || now >= self.again {
                return Some(Due::Paths(paths));
            }
            if now >= next_loose {
                if self.loose.iter().any(|(path, old)| &mark(path) != old) {
                    return Some(Due::Paths(paths));
                }
                next_loose = now + LOOSE_FILES_TIME;
            }
        }
    }

    fn matters(&self, path: &Path) -> bool {
        let is_noise = |root: &PathBuf| {
            let first = path.strip_prefix(root).ok().and_then(|rest| rest.components().next());
            first.is_none_or(|first| NOISE.iter().any(|noise| first.as_os_str() == *noise))
        };
        self.items.iter().any(|item| path.starts_with(item)) || !self.roots.iter().all(is_noise)
    }
}

impl Due {
    fn covers(&self, found: &Found) -> bool {
        match (self, real(found)) {
            (Self::Paths(paths), Some(item)) => {
                paths.iter().any(|path| path.starts_with(&item) || item.starts_with(path))
            }
            // Entries in settings are cheap to look at.
            _ => true,
        }
    }
}

/// `None` for an entry in the settings.
fn real(found: &Found) -> Option<PathBuf> {
    match &found.content {
        Content::Dir(path) | Content::File(path) | Content::Parts(path, ..) => path.canonicalize().ok(),
        Content::None => None,
    }
}

/// What the settings add to the files of an item.
fn settings(found: &Found) -> String {
    let mut hash = Sha256::new();
    found.settings.hash(&mut hash);
    hex(&hash.finalize())
}

/// Changes whenever a file of the item changes, without reading any of them.
fn fingerprint(found: &Found, cancel: &AtomicBool) -> String {
    let mut hash = Sha256::new();
    let mut waiting: Vec<PathBuf> = match &found.content {
        Content::Dir(path) | Content::File(path) | Content::Parts(path, ..) => {
            path.canonicalize().into_iter().collect()
        }
        Content::None => {
            let starts = &found.settings.starts;
            starts
                .iter()
                .flat_map(|start| called_scripts(&start.command))
                .map(|(path, _)| path)
                .filter(|path| path.is_file())
                .collect()
        }
    };
    let mut count = 0;
    while let Some(path) = waiting.pop() {
        count += 1;
        if count > MAX_ENTRIES || cancel.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        hash.update(format!("{}\0{}\0", path.display(), mark(&path)));
        if fs::symlink_metadata(&path).is_ok_and(|found| found.is_dir()) {
            let mut inside: Vec<_> = fs::read_dir(&path).into_iter().flatten().flatten().map(|e| e.path()).collect();
            inside.sort();
            waiting.extend(inside);
        }
    }
    hex(&hash.finalize())
}

fn mark(path: &Path) -> String {
    fs::symlink_metadata(path).map_or_else(
        |error| error.kind().to_string(),
        |found| {
            let (changed, renamed) = ((found.mtime(), found.mtime_nsec()), (found.ctime(), found.ctime_nsec()));
            format!("{} {} {changed:?} {renamed:?} {}", found.ino(), found.size(), found.mode())
        },
    )
}
