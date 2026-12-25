//! Finds what each agent has installed. The rules come from `docs/agent-behaviour.md`.
//!
//! Only settings files and folder names are read here. Login files are never opened.

pub(crate) mod claude;
mod codex;
mod editors;
mod gemini;
mod hermes;
mod projects;

use std::{
    collections::{HashMap, HashSet},
    env,
    ffi::OsStr,
    fmt, fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use skillscanner_api::{
    ActionKind, Agent, Gap, InventoryQuery, Item, ItemKind, MovedFolder, Problem, Status, Upstream, data_folder,
};

use crate::{
    components::{Components, MANIFEST_FOLDERS, Start, StartKind},
    edit::{Change, Key, without},
    marketplace::{MARKETPLACES, Place, offers},
    mask::mask,
    parse,
    tree::{hex, read_file},
};

const MAX_SETTINGS_BYTES: u64 = 64 << 20;
/// Limits for the folders that the user adds, which may be as large as a whole disk.
const MAX_EXTRA_DEPTH: usize = 16;
const MAX_EXTRA_FOLDERS: usize = 100_000;
/// Folders that never hold installed items but can be very large.
const NOISE: [&str; 5] = [".git", "node_modules", "site-packages", "venv", ".venv"];

/// Somebody waits for the answer whether a skill can be used.
const MAX_SEARCHED_FOR_USE: usize = 200_000;
/// A search of the home folder gives up here.
const MAX_SEARCHED_FOLDERS: usize = 2_000_000;
/// Private data of other programs, which the system protects as well. Of `~/Library`, only
/// `Application Support` is searched.
const PRIVATE: [&str; 9] = [
    ".Trash",
    "Library/Application Support/AddressBook",
    "Library/Application Support/CallHistoryDB",
    "Library/Application Support/CallHistoryTransactions",
    "Library/Application Support/CloudDocs",
    "Library/Application Support/FileProvider",
    "Library/Application Support/Knowledge",
    "Library/Application Support/MobileSync",
    "Library/Application Support/com.apple.TCC",
];
/// Folders that are one document or program to the user.
const PACKAGES: [&str; 7] =
    ["app", "photoslibrary", "musiclibrary", "tvlibrary", "imovielibrary", "fcpbundle", "sparsebundle"];

/// Where the agents keep their files, and where else to look.
#[derive(Clone, Debug)]
pub struct Locations {
    pub home: PathBuf,
    pub claude: PathBuf,
    pub claude_state: PathBuf,
    pub claude_desktop: PathBuf,
    pub codex: PathBuf,
    pub shared: PathBuf,
    pub gemini: PathBuf,
    pub hermes: PathBuf,
    /// Holds the folders `.vscode`, `.cursor` and so on.
    pub editors: PathBuf,
    /// Where Skillscanner keeps its own files.
    pub data: PathBuf,
    /// Also searched for skills and plugins, whatever agent they are for.
    pub extra_folders: Vec<PathBuf>,
    moves: Vec<Move>,
}

/// A request to look for an agent's files in another folder.
#[derive(Clone, Debug)]
struct Move {
    agent: Agent,
    folder: PathBuf,
    set_by: SetBy,
    /// Something more important has already moved the folder.
    ignored: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum SetBy {
    /// The agent's own environment variable.
    Variable(&'static str),
    Config(PathBuf),
}

impl fmt::Display for SetBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Variable(name) => f.write_str(name),
            Self::Config(path) => write!(f, "{}", path.display()),
        }
    }
}

impl Locations {
    /// The default folders below a home folder.
    pub fn under(home: &Path) -> Self {
        Self {
            home: home.to_owned(),
            claude: home.join(".claude"),
            claude_state: home.join(".claude.json"),
            claude_desktop: home.join("Library/Application Support/Claude"),
            codex: home.join(".codex"),
            shared: home.join(".agents"),
            gemini: home.join(".gemini"),
            hermes: home.join(".hermes"),
            editors: home.to_owned(),
            data: data_folder(home),
            extra_folders: Vec::new(),
            moves: Vec::new(),
        }
    }

    /// The current user's folders, including those moved with the agents' own variables.
    pub fn from_env() -> Option<Self> {
        let mut locations = Self::under(&env::home_dir().filter(|home| home.is_absolute())?);
        for (agent, name) in
            [(Agent::Claude, "CLAUDE_CONFIG_DIR"), (Agent::Codex, "CODEX_HOME"), (Agent::Hermes, "HERMES_HOME")]
        {
            if let Some(path) = env::var_os(name).filter(|value| !value.is_empty()) {
                locations.move_folder(agent, path.into(), SetBy::Variable(name));
            }
        }
        Some(locations)
    }

    /// Every folder in which something can be installed.
    pub(crate) fn roots(&self) -> Vec<PathBuf> {
        let agents = [&self.claude, &self.claude_desktop, &self.codex, &self.shared, &self.gemini, &self.hermes];
        let editors = editors::roots(self).map(|(root, _)| root);
        agents.into_iter().chain(&self.extra_folders).cloned().chain(editors).collect()
    }

    fn folder(&mut self, agent: Agent) -> &mut PathBuf {
        match agent {
            Agent::Claude => &mut self.claude,
            Agent::ClaudeDesktop => &mut self.claude_desktop,
            Agent::Codex => &mut self.codex,
            Agent::Shared => &mut self.shared,
            Agent::Gemini | Agent::Antigravity => &mut self.gemini,
            Agent::Hermes => &mut self.hermes,
            Agent::Editor => &mut self.editors,
        }
    }

    /// The agent's own variable wins over the config file, because the agent obeys it too.
    pub(crate) fn move_folder(&mut self, agent: Agent, folder: PathBuf, set_by: SetBy) {
        let is_config = matches!(set_by, SetBy::Config(_));
        if is_config && is_same(self.folder(agent), &folder) {
            return;
        }
        let ignored = self.moves.iter().any(|earlier| earlier.agent == agent);
        if !ignored {
            folder.clone_into(self.folder(agent));
            if agent == Agent::Claude {
                self.claude_state = folder.join(".claude.json");
            }
        }
        self.moves.push(Move { agent, folder, set_by, ignored });
    }

    /// Reports every agent folder that is not in its usual place, and everything that a config
    /// file may hide by moving it.
    fn report_moves(&self, wanted: impl Fn(&[Agent]) -> bool, out: &mut Discovery) {
        let mut usual = Self::under(&self.home);
        for Move { agent, folder, set_by, ignored } in &self.moves {
            let agents = if *agent == Agent::Gemini { &[Agent::Gemini, Agent::Antigravity][..] } else { &[*agent] };
            if !wanted(agents) {
                continue;
            }
            let usual_path = usual.folder(*agent).clone();
            let label = agent.label();
            if *ignored {
                let winner = self.moves.iter().find(|other| other.agent == *agent && !other.ignored);
                let winner = winner.map(|winner| winner.set_by.to_string()).unwrap_or_default();
                out.problem(folder, format!("not checked: {set_by} names it for {label}, but {winner} is set as well"));
                continue;
            }
            if folder != &usual_path {
                out.moved.push(MovedFolder {
                    agent: *agent,
                    path: folder.to_string_lossy().into_owned(),
                    usual_path: usual_path.to_string_lossy().into_owned(),
                    set_by: set_by.to_string(),
                });
            }
            if matches!(set_by, SetBy::Config(_)) {
                if !folder.is_dir() {
                    out.problem(folder, format!("{set_by} names it for {label}, but there is no such folder"));
                }
                let state = (*agent == Agent::Claude).then_some((&usual.claude_state, &self.claude_state));
                for (usual, used) in [(&usual_path, folder)].into_iter().chain(state) {
                    if usual.exists() && !is_same(usual, used) {
                        out.problem(usual, format!("not checked, because {set_by} moves {label} to another folder"));
                    }
                }
            }
        }
    }
}

fn is_same(a: &Path, b: &Path) -> bool {
    a == b || a.canonicalize().is_ok_and(|a| b.canonicalize().is_ok_and(|b| a == b))
}

pub(crate) struct Found {
    pub item: Item,
    pub content: Content,
    /// What the agent's settings say about the item, in addition to its own files.
    pub settings: Components,
    pub removal: Removal,
    /// How to switch it off, if the agent's settings can do that.
    pub switch: Option<Switch>,
    /// The agent fetches the files again if they are gone, unless the item is switched off.
    pub comes_back: bool,
    /// A checkout is untrusted. Do not edit it or follow its commands to other files.
    pub project_setting: bool,
}

/// How to take an item away from its agent.
#[derive(Clone, Debug)]
pub(crate) enum Removal {
    /// Move the file, folder or link.
    Move,
    /// Take the entries out of the settings.
    Cut(Switch),
    /// Not possible, with advice for the user.
    No(String),
}

/// Changes to a settings file.
#[derive(Clone, Debug)]
pub(crate) struct Switch {
    pub file: PathBuf,
    pub changes: Vec<Change>,
}

impl Switch {
    pub fn set(file: PathBuf, path: &[&str], value: impl Into<Value>) -> Option<Self> {
        let path = path.iter().map(|key| Key::from(*key)).collect();
        Some(Self { file, changes: vec![Change::Set { path, value: value.into() }] })
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Content {
    Dir(PathBuf),
    File(PathBuf),
    /// Only these files and folders below it. The gap says what else there is.
    Parts(PathBuf, Vec<String>, Option<Gap>),
    /// Only an entry in a settings file.
    None,
}

/// Everything found for a query, including items the client did not ask for.
#[derive(Default)]
pub(crate) struct Discovery {
    pub found: Vec<Found>,
    pub problems: Vec<Problem>,
    pub moved: Vec<MovedFolder>,
    pub not_searched: Vec<String>,
    /// Include missing settings and profile directories so the watch sees their creation.
    pub editor_files: Vec<PathBuf>,
    claimed: HashSet<PathBuf>,
}

pub(crate) fn discover(locations: &Locations, query: &InventoryQuery, cancel: &AtomicBool) -> Discovery {
    let mut out = Discovery::default();
    let wanted = |agents: &[Agent]| query.agents.is_empty() || agents.iter().any(|a| query.agents.contains(a));
    if wanted(&[Agent::Claude]) {
        claude::code(locations, &mut out);
    }
    if wanted(&[Agent::ClaudeDesktop]) {
        claude::desktop(locations, &mut out);
    }
    if wanted(&[Agent::Codex]) {
        codex::codex(locations, &mut out);
    }
    if wanted(&[Agent::Shared]) {
        codex::shared(locations, &mut out);
    }
    if wanted(&[Agent::Gemini, Agent::Antigravity]) {
        gemini::gemini(locations, &mut out);
    }
    if wanted(&[Agent::Hermes]) {
        hermes::hermes(locations, &mut out);
    }
    if wanted(&[Agent::Editor]) {
        editors::editors(locations, &mut out);
    }
    out.found.retain(|found| found.item.agent.is_some_and(|agent| wanted(&[agent])));
    // They belong to no agent, so a query for one agent leaves them out.
    if query.agents.is_empty() {
        out.extra_folders(&locations.extra_folders);
        if query.everywhere {
            out.everywhere(locations, cancel);
        }
    }
    locations.report_moves(wanted, &mut out);
    for Found { item, removal, switch, project_setting, .. } in &mut out.found {
        if *project_setting {
            continue;
        }
        if !matches!(removal, Removal::No(_)) {
            item.actions.push(ActionKind::Quarantine);
        }
        if switch.is_some() && item.status.is_default() {
            item.actions.push(ActionKind::Disable);
        }
        if item.kind != ItemKind::Setting {
            item.actions.push(ActionKind::Approve);
        }
    }
    out.found.sort_by(|a, b| {
        let key =
            |f: &Found| (f.item.agent.is_none(), f.item.agent, f.item.status, f.item.kind, f.item.name.to_lowercase());
        key(a).cmp(&key(b)).then_with(|| a.item.path.cmp(&b.item.path))
    });
    out
}

/// A parsed settings file.
pub(crate) struct Settings {
    pub path: PathBuf,
    pub text: String,
    pub value: Value,
    /// Where `value` is in the file, if it is only a part of it.
    pub place: Vec<Key>,
}

impl Settings {
    /// Takes one entry out, together with a group that holds nothing else.
    fn cut(&self, place: &[Key]) -> Option<Change> {
        let get = |place: &[Key]| {
            place.iter().try_fold(&self.value, |at, key| match key {
                Key::Name(name) => at.get(name),
                Key::Index(index) => at.get(index),
            })
        };
        let place = match place {
            [group @ .., Key::Name(name), Key::Index(0)]
                if name == "hooks"
                    && matches!(group.last(), Some(Key::Index(_)))
                    && get(&place[..place.len() - 1])?.as_array()?.len() == 1 =>
            {
                group
            }
            [] => return None,
            place => place,
        };
        let path = self.place.iter().chain(place).cloned().collect();
        Some(Change::Cut { path, value: get(place)?.clone() })
    }

    /// The whole entry, with what a group of hooks says about it, such as the matcher.
    fn entry(&self, place: &[Key]) -> String {
        let mut out = String::new();
        let mut at = &self.value;
        for (index, key) in place.iter().enumerate() {
            let inner = match key {
                Key::Name(name) => at.get(name),
                Key::Index(index) => at.get(index),
            };
            at = inner.unwrap_or(&Value::Null);
            if let (Key::Index(_), Some(next)) = (key, place.get(index + 1)) {
                out.push_str(&without(at, next).to_string());
            }
        }
        // Without a place, it is not known which entry it is.
        if place.is_empty() { out } else { out + &at.to_string() }
    }

    pub fn get(&self, pointer: &str) -> &Value {
        self.value.pointer(pointer).unwrap_or(&Value::Null)
    }

    pub fn flag(&self, pointer: &str) -> Option<bool> {
        self.get(pointer).as_bool()
    }

    pub fn components(&self) -> Components {
        Components::of_settings(&self.path.to_string_lossy(), &self.text, &self.value)
    }
}

/// Where an item came from, according to the agent's records.
pub(crate) struct Origin {
    pub text: String,
    pub upstream: Option<Upstream>,
}

/// `source @ 0123456`
fn at_commit(source: &str, commit: Option<&str>) -> String {
    let commit = commit.map(|commit| format!(" @ {}", commit.get(..7).unwrap_or(commit)));
    format!("{source}{}", commit.unwrap_or_default())
}

pub(crate) struct Entry<'a> {
    /// `None` for an item in one of the extra folders.
    pub agent: Option<Agent>,
    pub kind: ItemKind,
    pub name: &'a str,
    pub path: &'a Path,
    pub status: Status,
    pub reason: &'a str,
    pub origin: Option<Origin>,
}

impl Discovery {
    /// Adds a folder or file.
    pub fn add(&mut self, entry: Entry) -> &mut Found {
        let content = if entry.path.is_dir() {
            Content::Dir(entry.path.to_owned())
        } else {
            Content::File(entry.path.to_owned())
        };
        self.push(entry, content, Components::default(), "")
    }

    pub fn push(&mut self, entry: Entry, content: Content, settings: Components, key: &str) -> &mut Found {
        let path = entry.path.to_string_lossy().into_owned();
        self.claim(entry.path);
        let mut id = Sha256::new();
        for part in [entry.agent.map_or("", Agent::label), entry.kind.label(), &path, entry.name, key] {
            id.update(part);
            id.update([0]);
        }
        let is_link = fs::symlink_metadata(entry.path).is_ok_and(|m| m.file_type().is_symlink());
        let real = || Some(entry.path.canonicalize().ok()?.to_string_lossy().into_owned());
        let removal = match (&content, entry.status, entry.agent) {
            (_, Status::Bundled, _) => Removal::No("It came with the agent, which would put it back.".into()),
            (_, Status::Catalogue, _) => Removal::No("It is only offered by a marketplace.".into()),
            (Content::None, ..) => Removal::No(format!("Remove it from {} yourself.", entry.path.display())),
            (_, _, Some(Agent::Editor)) => Removal::No("Remove it in the editor.".into()),
            (_, _, Some(Agent::ClaudeDesktop)) => Removal::No("Remove it in the app.".into()),
            (Content::Parts(..), ..) => Removal::No("Only a part of the folder belongs to it.".into()),
            _ => Removal::Move,
        };
        let (origin, upstream) = entry.origin.map(|origin| (mask(&origin.text), origin.upstream)).unzip();
        self.found.push(Found {
            item: Item {
                id: hex(&id.finalize()[..6]),
                name: entry.name.to_owned(),
                kind: entry.kind,
                agent: entry.agent,
                status: entry.status,
                reason: entry.reason.to_owned(),
                path,
                linked_to: if is_link { real() } else { None },
                origin,
                upstream: upstream.flatten(),
                actions: Vec::new(),
                install_for: Vec::new(),
            },
            content,
            settings,
            removal,
            switch: None,
            comes_back: false,
            project_setting: false,
        });
        let last = self.found.len() - 1;
        &mut self.found[last]
    }

    /// Marks a folder as known, so that [`Self::leftovers`] does not list it again.
    pub fn claim(&mut self, path: &Path) {
        self.claimed.insert(path.to_owned());
    }

    pub fn problem(&mut self, path: &Path, message: impl Into<String>) {
        self.problems.push(Problem { path: path.to_string_lossy().into_owned(), message: message.into() });
    }

    /// `None` if the file does not exist. Anything else that goes wrong is reported.
    pub fn settings(&mut self, path: &Path) -> Option<Settings> {
        // Dotfile managers often link settings files, and the agents follow those links.
        let real = self.optional(path, path.canonicalize())?;
        self.read_settings(path, &real, MAX_SETTINGS_BYTES)
    }

    fn read_settings(&mut self, path: &Path, real: &Path, limit: u64) -> Option<Settings> {
        let parsed = read_file(real, limit)
            .map_err(|error| format!("could not be read: {error}"))
            .and_then(|(data, _)| String::from_utf8(data).map_err(|_| "is not valid UTF-8".into()))
            .and_then(|text| {
                let value = parse::by_name(&path.to_string_lossy(), &text)?;
                Ok(Settings { path: path.to_owned(), text, value, place: Vec::new() })
            });
        parsed.map_err(|message| self.problem(path, message)).ok()
    }

    /// Lists the hooks and servers in an agent's own settings, and the settings that weaken it.
    pub fn settings_items(
        &mut self,
        agent: Option<Agent>,
        settings: &Settings,
        status: impl Fn(&Start) -> (Status, String),
    ) {
        self.list_settings(agent, settings, settings.components(), status);
    }

    fn list_settings(
        &mut self,
        agent: Option<Agent>,
        settings: &Settings,
        components: Components,
        status: impl Fn(&Start) -> (Status, String),
    ) {
        // One command is often set for many events. Show it once.
        let mut groups: Vec<(ItemKind, String, Status, String, Vec<Start>)> = Vec::new();
        for start in components.starts {
            let (kind, name) = match start.kind {
                StartKind::Server | StartKind::RemoteServer => (ItemKind::McpServer, start.name.clone()),
                _ => (ItemKind::Hook, short_command(&start.command)),
            };
            let (status, reason) =
                if start.enabled { status(&start) } else { (Status::Disabled, "switched off in the settings".into()) };
            // The item's status already says whether it is on.
            let start = Start { enabled: true, ..start };
            let same = |group: &&mut (ItemKind, String, Status, String, Vec<Start>)| {
                (group.0, group.2, &group.3) == (kind, status, &reason) && group.4[0].command == start.command
            };
            match groups.iter_mut().find(same) {
                Some(group) if kind == ItemKind::Hook => group.4.push(start),
                _ => groups.push((kind, name, status, reason, vec![start])),
            }
        }
        for (kind, name, status, reason, starts) in groups {
            let key = format!("{} {:?}", starts[0].command, starts[0].index);
            let entry = Entry { agent, kind, name: &name, path: &settings.path, status, reason: &reason, origin: None };
            let is_json = settings.path.extension().is_some_and(|extension| extension == "json");
            let file = settings.path.clone();
            let cuts = || starts.iter().map(|start| settings.cut(&start.place)).collect::<Option<Vec<_>>>();
            let removal = (is_json && agent != Some(Agent::Editor))
                .then(cuts)
                .flatten()
                .map(|changes| Removal::Cut(Switch { file: file.clone(), changes }));
            // Codex has a switch for each server and hook.
            let switch = match kind {
                _ if is_json && kind == ItemKind::McpServer || agent != Some(Agent::Codex) => None,
                ItemKind::McpServer => {
                    let set = |start: &Start| {
                        let path = [&settings.place[..], &start.place, &["enabled".into()]].concat();
                        Change::Set { path, value: false.into() }
                    };
                    let is_known = starts.iter().all(|start| !start.place.is_empty());
                    is_known.then(|| Switch { file, changes: starts.iter().map(set).collect() })
                }
                _ => Some(codex::hook_switch(settings, &starts)),
            };
            let entries = starts.iter().map(|start| settings.entry(&start.place)).collect();
            let components = Components { starts, entries, ..Components::default() };
            let found = self.push(entry, Content::None, components, &key);
            found.switch = switch;
            if let Some(removal) = removal {
                found.removal = removal;
            }
        }
        if !components.findings.is_empty() {
            let entry = Entry {
                agent,
                kind: ItemKind::Setting,
                name: "Safety settings",
                path: &settings.path,
                status: Status::Active,
                reason: "settings that remove a prompt or a sandbox",
                origin: None,
            };
            let settings =
                Components { findings: components.findings, entries: components.entries, ..Components::default() };
            self.push(entry, Content::None, settings, "");
        }
    }

    /// Lists skill and plugin folders below `root` that no rule of the agent covers.
    pub fn leftovers(&mut self, agent: Option<Agent>, root: &Path, classify: impl Fn(&Path) -> (Status, &'static str)) {
        let mut open = vec![(root.to_owned(), 0)];
        while let Some((dir, depth)) = open.pop() {
            if self.claimed.contains(&dir) {
                continue;
            }
            if let Some(kind) = kind_of(&dir) {
                let (status, reason) = classify(&dir);
                self.add(Entry { agent, kind, name: &name_of(&dir), path: &dir, status, reason, origin: None });
            } else if depth < 16 {
                open.extend(
                    self.folders(&dir, false).into_iter().filter(|dir| !is_noise(dir)).map(|dir| (dir, depth + 1)),
                );
            }
        }
    }

    /// Lists the skills and plugins in the folders that the user added, following links.
    fn extra_folders(&mut self, roots: &[PathBuf]) {
        let shown = self.found.iter().filter(|found| found.item.status.is_default());
        let mut seen: HashSet<_> = shown.filter_map(|found| Path::new(&found.item.path).canonicalize().ok()).collect();
        let known = seen.len();
        // What marketplaces add to the plugins they offer, by real path.
        let mut offered: HashMap<PathBuf, Components> = HashMap::new();
        for root in roots {
            let mut open = vec![(root.clone(), 0)];
            while let Some((dir, depth)) = open.pop() {
                // Links can form a circle, and one folder can be reached in several ways.
                let real_dir = match dir.canonicalize() {
                    Ok(real) => real,
                    Err(error) => {
                        self.problem(&dir, format!("could not be opened: {error}"));
                        continue;
                    }
                };
                if !seen.insert(real_dir.clone()) {
                    continue;
                }
                for name in MARKETPLACES {
                    let Some(settings) = self.settings(&dir.join(name)) else { continue };
                    for offer in offers("", &settings.path.to_string_lossy(), &settings.text, &settings.value) {
                        let Place::Folder(folder) = &offer.place else { continue };
                        let folder = dir.join(folder);
                        let Ok(real) = folder.canonicalize() else { continue };
                        if real != real_dir {
                            open.push((folder, depth + 1));
                        }
                        let added = Components::of_offer(&offer.file.0, &offer.file.1, &offer.value);
                        offered.entry(real).or_default().merge(added);
                    }
                }
                let offer = offered.remove(&real_dir);
                let kind = if offer.is_some() { Some(ItemKind::Plugin) } else { kind_of(&dir) };
                if let Some(kind) = kind {
                    let (status, reason) = (Status::Unknown, "in an extra folder from your config file");
                    let name = name_of(&dir);
                    let entry = Entry { agent: None, kind, name: &name, path: &dir, status, reason, origin: None };
                    self.push(entry, Content::Dir(dir.clone()), offer.unwrap_or_default(), "");
                } else if let Err(error) = fs::read_dir(&dir) {
                    self.problem(&dir, format!("could not be opened: {error}"));
                } else if depth == MAX_EXTRA_DEPTH || seen.len() - known > MAX_EXTRA_FOLDERS {
                    self.problem(&dir, "not searched: there are too many folders");
                    if depth < MAX_EXTRA_DEPTH {
                        return;
                    }
                } else {
                    let below = self.folders(&dir, true).into_iter().rev();
                    open.extend(below.filter(|dir| !is_noise(dir)).map(|dir| (dir, depth + 1)));
                }
            }
        }
    }
}

impl Discovery {
    /// Searches for project settings and skills and plugins that nothing else has found.
    fn everywhere(&mut self, locations: &Locations, cancel: &AtomicBool) {
        let mut projects = projects::Projects::new(locations);
        let Locations { home, data, .. } = locations;
        let known: HashSet<_> =
            self.found.iter().filter_map(|found| Path::new(&found.item.path).canonicalize().ok()).collect();
        let Ok(home) = home.canonicalize() else { return };
        let device = fs::metadata(&home).map(|data| data.dev()).ok();
        let library = home.join("Library");
        let mut private = PRIVATE.map(|path| home.join(path)).to_vec();
        // It holds what was taken away.
        private.extend(data.canonicalize());
        if library.exists() {
            self.not_searched.push(format!("{} except Application Support", library.display()));
        }
        self.not_searched.extend(private.iter().filter(|path| path.exists()).map(|path| path.display().to_string()));
        self.not_searched.push(format!(
            "folders named {}, links to other folders and linked project settings files",
            NOISE.join(", ")
        ));

        let mut open = vec![home.clone()];
        let mut searched = 0;
        while let Some(dir) = open.pop() {
            searched += 1;
            if searched > MAX_SEARCHED_FOLDERS || cancel.load(Ordering::Relaxed) {
                return self.problem(&dir, "the search of your home folder ended here; the rest was not searched");
            }
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) => {
                    self.problem(&dir, format!("could not be opened: {error}"));
                    continue;
                }
            };
            let (mut below, mut names) = (Vec::new(), HashSet::new());
            for entry in entries.flatten() {
                match entry.file_type() {
                    Ok(kind) if kind.is_dir() => below.push(entry.path()),
                    Ok(kind) if kind.is_file() => {
                        names.insert(entry.file_name());
                    }
                    _ => {}
                }
            }
            let has = |name: &str| names.contains(OsStr::new(name));
            // Many programs have a `plugin.json`. Only the marks of agents count here.
            let is_plugin = below.iter().any(|dir| {
                let is_mark = MANIFEST_FOLDERS.iter().any(|mark| dir.ends_with(mark.trim_end_matches('/')));
                is_mark && dir.join("plugin.json").is_file()
            }) || has("gemini-extension.json")
                || (has("plugin.yaml") && has("__init__.py"));
            if is_plugin || has("SKILL.md") {
                let kind = if is_plugin { ItemKind::Plugin } else { ItemKind::Skill };
                let (status, reason) = (Status::Unknown, "found by the search of your home folder");
                let name = name_of(&dir);
                self.add(Entry { agent: None, kind, name: &name, path: &dir, status, reason, origin: None });
                continue;
            }
            if dir != home {
                projects.check(&dir, has, self);
            }
            let is_library = dir == library;
            open.extend(below.into_iter().filter(|dir| {
                let is_package =
                    dir.extension().and_then(OsStr::to_str).is_some_and(|extension| PACKAGES.contains(&extension));
                let is_other_disk = || fs::symlink_metadata(dir).map(|data| data.dev()).ok() != device;
                !(is_noise(dir)
                    || is_package
                    || is_library && !dir.ends_with("Application Support")
                    || private.contains(dir)
                    || known.contains(dir)
                    || self.claimed.contains(dir)
                    || is_other_disk())
            }));
        }
    }
}

fn is_noise(dir: &Path) -> bool {
    dir.file_name().and_then(OsStr::to_str).is_some_and(|name| NOISE.contains(&name))
}

fn kind_of(dir: &Path) -> Option<ItemKind> {
    if is_plugin(dir) {
        Some(ItemKind::Plugin)
    } else if dir.join("SKILL.md").is_file() {
        Some(ItemKind::Skill)
    } else {
        None
    }
}

pub(crate) fn name_of(path: &Path) -> String {
    path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

/// The command without the folder of its program, cut to a length that fits a list.
fn short_command(command: &str) -> String {
    let command = mask(command.trim());
    let (program, rest) = match command.strip_prefix('"').and_then(|rest| rest.split_once('"')) {
        Some(parts) => parts,
        None => command.split_at(command.find(char::is_whitespace).unwrap_or(command.len())),
    };
    let short = format!("{}{rest}", program.rsplit('/').next().unwrap_or(program));
    match short.char_indices().nth(60) {
        Some((end, _)) => format!("{}…", &short[..end]),
        None => short,
    }
}

pub(crate) fn is_plugin(dir: &Path) -> bool {
    [".claude-plugin", ".codex-plugin", ".antigravity-plugin", ".gemini-plugin"]
        .iter()
        .any(|folder| dir.join(folder).join("plugin.json").is_file())
        || ["plugin.yaml", "plugin.yml", "plugin.json", "gemini-extension.json"]
            .iter()
            .any(|name| dir.join(name).is_file())
}

impl Discovery {
    /// An agent need not be installed. Other failures leave a gap in the inventory.
    fn optional<T>(&mut self, path: &Path, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                let message = format!("could not be opened: {error}");
                if !self.problems.iter().any(|p| p.path == path.to_string_lossy() && p.message == message) {
                    self.problem(path, message);
                }
                None
            }
        }
    }

    fn entries(&mut self, dir: &Path) -> Vec<(PathBuf, fs::FileType)> {
        let Some(entries) = self.optional(dir, fs::read_dir(dir)) else { return Vec::new() };
        let mut out = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => match entry.file_type() {
                    Ok(kind) => out.push((entry.path(), kind)),
                    Err(error) => self.problem(&entry.path(), error.to_string()),
                },
                Err(error) => self.problem(dir, error.to_string()),
            }
        }
        out
    }

    /// Folders directly below the directory, sorted. Only follow links when the agent does.
    fn folders(&mut self, dir: &Path, links: bool) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for (path, kind) in self.entries(dir) {
            if kind.is_dir()
                || links && kind.is_symlink() && self.optional(&path, path.metadata()).is_some_and(|m| m.is_dir())
            {
                out.push(path);
            }
        }
        out.sort();
        out
    }

    /// Files with one of the given extensions, without following links to folders.
    fn files(&mut self, dir: &Path, extensions: &[&str]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut open = vec![(dir.to_owned(), 0)];
        while let Some((dir, depth)) = open.pop() {
            for (path, kind) in self.entries(&dir) {
                if kind.is_dir() {
                    if depth < 6 {
                        open.push((path, depth + 1));
                    }
                } else if path.extension().and_then(OsStr::to_str).is_some_and(|ext| extensions.contains(&ext)) {
                    out.push(path);
                }
            }
        }
        out.sort();
        out
    }
}

/// Shows every folder below `root` to `visit`, following links, also hidden ones and those that other
/// searches leave out. Returns false if it gave up. `searched` counts the folders.
fn below(root: &Path, cancel: &AtomicBool, searched: &mut usize, mut visit: impl FnMut(&Path)) -> bool {
    let Ok(root) = root.canonicalize() else { return true };
    let mut seen = HashSet::new();
    let mut open = vec![root];
    while let Some(dir) = open.pop() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        *searched += 1;
        if *searched > MAX_SEARCHED_FOR_USE || cancel.load(Ordering::Relaxed) {
            return false;
        }
        visit(&dir);
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => open.push(entry.path()),
                Ok(kind) if kind.is_symlink() => {
                    open.extend(entry.path().canonicalize().ok().filter(|path| path.is_dir()));
                }
                _ => {}
            }
        }
    }
    true
}

impl Discovery {
    /// Skill folders at any level below `root`, following links to folders like the agents do.
    fn nested_skills(&mut self, root: &Path, skip: &[&str]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut open = vec![(root.to_owned(), 0)];
        while let Some((dir, depth)) = open.pop() {
            // Links can form a circle.
            if !self.optional(&dir, dir.canonicalize()).is_some_and(|real| seen.insert(real)) {
                continue;
            }
            if depth > 0 && dir.join("SKILL.md").is_file() {
                out.push(dir);
            } else if depth < 6 {
                let folders = self.folders(&dir, true).into_iter();
                let skipped = |dir: &PathBuf| skip.contains(&name_of(dir).as_str()) || is_noise(dir);
                open.extend(folders.filter(|dir| !skipped(dir)).map(|dir| (dir, depth + 1)));
            }
        }
        out.sort();
        out
    }
}

/// Reads one JSON manifest field without reporting problems. The scan itself does that.
pub(crate) fn manifest_flag(dir: &Path, manifest: &str, key: &str) -> Option<bool> {
    let (data, _) = read_file(&dir.join(manifest), 1 << 20).ok()?;
    parse::json(std::str::from_utf8(&data).ok()?).ok()?.get(key)?.as_bool()
}
