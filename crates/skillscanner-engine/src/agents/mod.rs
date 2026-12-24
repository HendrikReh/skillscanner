//! Finds what each agent has installed. The rules come from `docs/agent-behaviour.md`.
//!
//! Only settings files and folder names are read here. Login files are never opened.

mod claude;
mod codex;
mod gemini;
mod hermes;

use std::{
    collections::HashSet,
    env,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use skillscanner_api::{Agent, InventoryQuery, Item, ItemKind, Problem, Status};

use crate::{
    components::{Components, Start, StartKind},
    mask::mask,
    parse,
    tree::{hex, read_file},
};

const MAX_SETTINGS_BYTES: u64 = 64 << 20;
/// Folders that never hold installed items but can be very large.
const NOISE: [&str; 5] = [".git", "node_modules", "site-packages", "venv", ".venv"];

/// Where the agents keep their files.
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
        }
    }

    /// The current user's folders, including those moved with the agents' own variables.
    pub fn from_env() -> Option<Self> {
        let mut locations = Self::under(&env::home_dir().filter(|home| home.is_absolute())?);
        let moved = |name| env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
        if let Some(path) = moved("CLAUDE_CONFIG_DIR") {
            locations.claude_state = path.join(".claude.json");
            locations.claude = path;
        }
        if let Some(path) = moved("CODEX_HOME") {
            locations.codex = path;
        }
        if let Some(path) = moved("HERMES_HOME") {
            locations.hermes = path;
        }
        Some(locations)
    }
}

pub(crate) struct Found {
    pub item: Item,
    pub content: Content,
    /// What the agent's settings say about the item, in addition to its own files.
    pub settings: Components,
}

#[derive(Clone, Debug)]
pub(crate) enum Content {
    Dir(PathBuf),
    File(PathBuf),
    /// Only an entry in a settings file.
    None,
}

/// Everything found for a query, including items the client did not ask for.
#[derive(Default)]
pub(crate) struct Discovery {
    pub found: Vec<Found>,
    pub problems: Vec<Problem>,
    claimed: HashSet<PathBuf>,
}

pub(crate) fn discover(locations: &Locations, query: &InventoryQuery) -> Discovery {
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
    out.found.retain(|found| found.item.agent.is_some_and(|agent| wanted(&[agent])));
    out.found.sort_by(|a, b| {
        let key = |f: &Found| (f.item.agent, f.item.status, f.item.kind, f.item.name.to_lowercase());
        key(a).cmp(&key(b)).then_with(|| a.item.path.cmp(&b.item.path))
    });
    out
}

/// A parsed settings file.
pub(crate) struct Settings {
    pub path: PathBuf,
    pub text: String,
    pub value: Value,
}

impl Settings {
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

pub(crate) struct Entry<'a> {
    pub agent: Agent,
    pub kind: ItemKind,
    pub name: &'a str,
    pub path: &'a Path,
    pub status: Status,
    pub reason: &'a str,
    pub origin: Option<String>,
}

impl Discovery {
    /// Adds a folder or file.
    pub fn add(&mut self, entry: Entry) {
        let content = if entry.path.is_dir() {
            Content::Dir(entry.path.to_owned())
        } else {
            Content::File(entry.path.to_owned())
        };
        self.push(entry, content, Components::default(), "");
    }

    pub fn push(&mut self, entry: Entry, content: Content, settings: Components, key: &str) {
        let path = entry.path.to_string_lossy().into_owned();
        self.claim(entry.path);
        let mut id = Sha256::new();
        for part in [entry.agent.label(), entry.kind.label(), &path, entry.name, key] {
            id.update(part);
            id.update([0]);
        }
        let is_link = fs::symlink_metadata(entry.path).is_ok_and(|m| m.file_type().is_symlink());
        let real = || Some(entry.path.canonicalize().ok()?.to_string_lossy().into_owned());
        self.found.push(Found {
            item: Item {
                id: hex(&id.finalize()[..6]),
                name: entry.name.to_owned(),
                kind: entry.kind,
                agent: Some(entry.agent),
                status: entry.status,
                reason: entry.reason.to_owned(),
                path,
                linked_to: if is_link { real() } else { None },
                origin: entry.origin.map(|origin| mask(&origin)),
            },
            content,
            settings,
        });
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
        let real = path.canonicalize().ok()?;
        let parsed = read_file(&real, MAX_SETTINGS_BYTES)
            .map_err(|error| format!("could not be read: {error}"))
            .and_then(|(data, _)| String::from_utf8(data).map_err(|_| "is not valid UTF-8".into()))
            .and_then(|text| {
                let value = parse::by_name(&path.to_string_lossy(), &text)?;
                Ok(Settings { path: path.to_owned(), text, value })
            });
        parsed.map_err(|message| self.problem(path, message)).ok()
    }

    /// Lists the hooks and servers in an agent's own settings, and the settings that weaken it.
    pub fn settings_items(&mut self, agent: Agent, settings: &Settings, status: impl Fn(&Start) -> (Status, String)) {
        let components = settings.components();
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
            self.push(entry, Content::None, Components { starts, ..Components::default() }, &key);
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
            let settings = Components { findings: components.findings, ..Components::default() };
            self.push(entry, Content::None, settings, "");
        }
    }

    /// Lists skill and plugin folders below `root` that no rule of the agent covers.
    pub fn leftovers(&mut self, agent: Agent, root: &Path, classify: impl Fn(&Path) -> (Status, &'static str)) {
        let mut open = vec![(root.to_owned(), 0)];
        while let Some((dir, depth)) = open.pop() {
            if self.claimed.contains(&dir) {
                continue;
            }
            let kind = if is_plugin(&dir) {
                Some(ItemKind::Plugin)
            } else if dir.join("SKILL.md").is_file() {
                Some(ItemKind::Skill)
            } else {
                None
            };
            if let Some(kind) = kind {
                let (status, reason) = classify(&dir);
                self.add(Entry { agent, kind, name: &name_of(&dir), path: &dir, status, reason, origin: None });
            } else if depth < 16 {
                let noise = |dir: &PathBuf| dir.file_name().and_then(OsStr::to_str).is_some_and(|n| NOISE.contains(&n));
                open.extend(folders(&dir, false).into_iter().filter(|dir| !noise(dir)).map(|dir| (dir, depth + 1)));
            }
        }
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

/// Folders directly below `dir`, sorted. Links count only if `links` is set.
pub(crate) fn folders(dir: &Path, links: bool) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let mut out: Vec<_> = entries
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_dir() || links && kind.is_symlink() && entry.path().is_dir())
        })
        .map(|entry| entry.path())
        .collect();
    out.sort();
    out
}

/// Files below `dir` with one of the given extensions, without following links to folders.
pub(crate) fn files(dir: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut open = vec![(dir.to_owned(), 0)];
    while let Some((dir, depth)) = open.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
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

/// Skill folders at any level below `root`, following links to folders like the agents do.
pub(crate) fn nested_skills(root: &Path, skip: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut open = vec![(root.to_owned(), 0)];
    while let Some((dir, depth)) = open.pop() {
        // Links can form a circle.
        if !dir.canonicalize().is_ok_and(|real| seen.insert(real)) {
            continue;
        }
        if depth > 0 && dir.join("SKILL.md").is_file() {
            out.push(dir);
        } else if depth < 6 {
            let folders = folders(&dir, true).into_iter();
            let skipped =
                |dir: &PathBuf| skip.contains(&name_of(dir).as_str()) || NOISE.contains(&name_of(dir).as_str());
            open.extend(folders.filter(|dir| !skipped(dir)).map(|dir| (dir, depth + 1)));
        }
    }
    out.sort();
    out
}

/// Reads one JSON manifest field without reporting problems. The scan itself does that.
pub(crate) fn manifest_flag(dir: &Path, manifest: &str, key: &str) -> Option<bool> {
    let (data, _) = read_file(&dir.join(manifest), 1 << 20).ok()?;
    parse::json(std::str::from_utf8(&data).ok()?).ok()?.get(key)?.as_bool()
}
