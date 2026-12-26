//! Finds everything an item can start or allow, in the formats of all supported agents.
//!
//! An item is checked for every format, whatever agent it belongs to: the same folder can be
//! installed in several agents, and a "skill" folder can hold a whole plugin.

use std::{
    cell::Cell,
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
    sync::LazyLock,
};

use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use skillscanner_api::{Ability, AbilityKind, Confidence, Finding, Gap, Location, PluginPartKind, Severity};

use crate::{
    edit::Key,
    finding::{ability, at, finding},
    marketplace::{MARKETPLACES, Offer},
    parse::{self, line_at, line_of},
    tree::{File, Tree},
};

#[derive(Clone, Default)]
pub(crate) struct Components {
    pub starts: Vec<Start>,
    /// Instruction files recognised by the parser, including custom manifest paths.
    pub pages: HashMap<String, PluginPartKind>,
    pub grants: Vec<Grant>,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub abilities: Vec<Ability>,
    /// What agents read in a manifest that is not analysed as a file.
    pub texts: Vec<(Location, String)>,
    /// The whole entries that `starts` come from, unless they are in a file of the item. They can hold
    /// passwords, so they only count for the hash.
    pub entries: String,
}

/// What an editor extension offers to agents.
pub(crate) struct Extension {
    pub components: Components,
    /// Its files and folders with skills and similar, relative to the extension.
    pub parts: Vec<String>,
    pub is_empty: bool,
}

/// Something that runs or connects without a decision by the user or the model.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Start {
    pub kind: StartKind,
    /// The event, server name or similar.
    pub name: String,
    pub command: String,
    pub enabled: bool,
    pub location: Location,
    /// Position inside a hooks file: group and handler.
    pub index: (usize, usize),
    /// The way to its entry in a settings file, if it is known.
    pub place: Vec<Key>,
    /// What really starts. `command` is only a text for people.
    pub program: Option<Program>,
}

/// The exact words, and the variables that the entry sets.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Program {
    pub words: Vec<String>,
    pub variables: Vec<(String, String)>,
}

impl Program {
    fn shell(command: &str) -> Self {
        Self { words: ["/bin/bash", "-c", command].map(str::to_owned).to_vec(), variables: Vec::new() }
    }

    /// `None` if the entry starts nothing on this computer.
    fn of(map: &Map<String, Value>) -> Option<Self> {
        let args = map.get("args").and_then(Value::as_array);
        let text = |value: &Value| value.as_str().map_or_else(|| value.to_string(), str::to_owned);
        let mut program = match map.get("command").or_else(|| map.get("bash"))? {
            // Without separate arguments, a shell splits the text.
            Value::String(command) if args.is_none() && command.contains(char::is_whitespace) => Self::shell(command),
            Value::String(command) => Self { words: vec![command.clone()], ..Self::default() },
            Value::Array(words) => Self { words: words.iter().map(text).collect(), ..Self::default() },
            _ => return None,
        };
        program.words.extend(args.into_iter().flatten().map(text));
        let variables = map.get("env").and_then(Value::as_object).into_iter().flatten();
        program.variables = variables.map(|(name, value)| (name.clone(), text(value))).collect();
        (!program.words.is_empty()).then_some(program)
    }

    /// A setting that is one command, or a list of words.
    fn of_value(value: &Value) -> Option<Self> {
        match value {
            Value::String(command) => Some(Self::shell(command)),
            Value::Array(_) => Self::of(&Map::from_iter([("command".to_owned(), value.clone())])),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum StartKind {
    Hook,
    Server,
    RemoteServer,
    Bundle,
    LanguageServer,
    Monitor,
    Module,
    Background,
    /// A program that settings name for a task, such as the status line.
    Helper,
    Injected,
}

#[derive(Clone)]
pub(crate) struct Grant {
    pub tools: String,
    /// Allows any command.
    pub everything: bool,
    pub location: Location,
}

/// Limits for hostile items. Reaching one is recorded as a gap.
const MAX_PARTS: usize = 5_000;
pub(crate) const MAX_MANIFEST_BYTES: usize = 1 << 20;

pub(crate) const MANIFEST_FOLDERS: [&str; 5] =
    [".claude-plugin/", ".codex-plugin/", ".antigravity-plugin/", ".gemini-plugin/", ".cursor-plugin/"];

/// Files that take effect when an agent opens the folder as a project.
const PROJECT_SETTINGS: [&str; 12] = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".gemini/settings.json",
    ".gemini/config.json",
    ".agents/hooks.json",
    ".agents/mcp_config.json",
    ".cursor/hooks.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".vscode/tasks.json",
];

const SERVER_KEYS: [&str; 3] = ["mcpServers", "mcp_servers", "servers"];

/// Settings of Claude Code, Codex and Gemini CLI whose value is a program to run.
const HELPERS: [&str; 18] = [
    "/statusLine/command",
    "/subagentStatusLine/command",
    "/fileSuggestion/command",
    "/sandbox/ripgrep/command",
    "/apiKeyHelper",
    "/awsAuthRefresh",
    "/awsCredentialExport",
    "/gcpAuthRefresh",
    "/otelHeadersHelper",
    "/customHeadersHelper",
    "/notify",
    "/tools/discoveryCommand",
    "/tools/callCommand",
    "/mcp/serverCommand",
    "/toolDiscoveryCommand",
    "/toolCallCommand",
    "/mcpServerCommand",
    "/security/auth/command",
];

/// Commands whose replacement would go unnoticed.
const COMMON_COMMANDS: &str = " awk bash brew cargo cat chmod cp curl docker env find gh git go grep head \
    jq kubectl ls make mkdir mv node npm npx open pip pip3 pnpm python python3 rm rsync ruby scp sed sh ssh \
    sudo tail tar tee touch uv wget which xargs yarn zsh ";

static INJECTED: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [r"(?:^|\s)!`([^`\n]+)`", r"(?ms)^[ \t]*```!\s*\n(.*?)^[ \t]*```"]
        .map(|pattern| Regex::new(pattern).expect("valid pattern"))
});

impl Components {
    /// `project`: also read the settings that apply when the folder is opened as a project.
    /// `offers`: marketplace entries for this item.
    pub fn of_tree(tree: &Tree, project: bool, offers: &[Offer]) -> Self {
        let mut parser = Parser::new(tree);
        for offer in offers {
            parser.offer(&offer.file.0, &offer.file.1, &offer.value);
        }
        // Marketplaces are read before an item is, so only errors are left to report.
        for file in tree.files.iter().filter(|file| MARKETPLACES.iter().any(|name| file.path.ends_with(name))) {
            parser.file(&file.path, |_, _, _, _| {});
        }
        for root in &plugin_roots(tree) {
            parser.plugin(root);
        }
        if project {
            for path in PROJECT_SETTINGS {
                parser.file(path, Parser::settings);
            }
        }
        for file in &tree.files {
            let (folder, name) = file.path.rsplit_once('/').unwrap_or(("", &file.path));
            let in_folder = |wanted| folder.split('/').any(|part| part == wanted);
            let declared = parser
                .declared_pages
                .get(&file.path)
                .or_else(|| {
                    file.path.rmatch_indices('/').find_map(|(end, _)| parser.declared_pages.get(&file.path[..end]))
                })
                .copied();
            parser.git(file, folder, name);
            let is_skill = name.eq_ignore_ascii_case("SKILL.md");
            let is_command =
                name.ends_with(".md") && (declared.is_some() || in_folder("commands") || in_folder("prompts"));
            let is_agent = name.ends_with(".md") && in_folder("agents");
            if let Ok(text) = std::str::from_utf8(&file.data)
                && (is_skill || is_command || is_agent || (tree.files.len() == 1 && name.ends_with(".md")))
            {
                let kind = if is_skill {
                    PluginPartKind::Skill
                } else if is_agent {
                    PluginPartKind::Subagent
                } else {
                    declared.unwrap_or(PluginPartKind::Command)
                };
                parser.out.pages.insert(file.path.clone(), kind);
                parser.instructions(&file.path, text, !is_agent);
            }
        }
        let mut out = parser.out;
        // Several manifests often declare the same thing for different agents.
        let mut seen = HashSet::new();
        out.starts.retain(|start| seen.insert((start.kind, start.name.clone(), start.command.clone())));
        out
    }

    /// Reads what a marketplace adds to a plugin that was installed from it.
    pub fn of_offer(path: &str, text: &str, offer: &Value) -> Self {
        let tree = Tree::default();
        let mut parser = Parser::new(&tree);
        parser.offer(path, text, offer);
        // Files are looked up in the plugin, where the scan finds them.
        parser.out.findings.clear();
        parser.out
    }

    pub fn merge(&mut self, other: Self) {
        self.starts.extend(other.starts);
        self.pages.extend(other.pages);
        self.grants.extend(other.grants);
        self.findings.extend(other.findings);
        self.gaps.extend(other.gaps);
        self.abilities.extend(other.abilities);
        self.texts.extend(other.texts);
        self.entries.push_str(&other.entries);
    }

    /// Adds everything in the settings that makes a difference to the item.
    pub fn hash(&self, hash: &mut Sha256) {
        for start in &self.starts {
            hash.update(format!("{:?}\0{}\0{}\0", start.kind, start.name, start.command));
        }
        for (_, text) in &self.texts {
            hash.update(format!("{text}\0"));
        }
        hash.update(&self.entries);
    }

    /// Reads the `package.json` of an editor extension. `words` are its texts in English, which
    /// the manifest names as `%key%`.
    pub fn of_extension(text: &str, value: &Value, words: &Value) -> Extension {
        const PATH: &str = "package.json";
        let tree = Tree::default();
        let mut parser = Parser::new(&tree);
        let mut parts = BTreeSet::new();
        let mut is_empty = true;
        for (key, what) in OFFERS {
            for entry in value["contributes"][key].as_array().into_iter().flatten().take(MAX_PARTS) {
                is_empty = false;
                let field = |name: &str| entry[name].as_str().map(|text| translated(text, words));
                let path = entry["path"].as_str();
                let name = field("name").or_else(|| field("label")).or_else(|| field("id"));
                let shown = name.or(path.map(|path| short_name(path).to_owned())).unwrap_or_default();
                let mark = path.or(entry["name"].as_str()).or(entry["id"].as_str()).unwrap_or(key);
                let location = at(PATH, parser.line(text, &format!("\"{mark}\"")).or_else(|| line_of(text, key)));
                if key == "mcpServerDefinitionProviders" {
                    // Only the code of the extension knows the command or address.
                    parser.start(StartKind::Server, &shown, "", true, location.clone());
                    continue;
                }
                parser.out.abilities.push(ability(AbilityKind::Offers, &format!("{what} {shown}"), &location));
                strings(entry, 0, &mut |found| {
                    if parser.out.texts.len() < MAX_PARTS {
                        parser.out.texts.push((location.clone(), translated(found, words)));
                    }
                });
                let Some(path) = path else { continue };
                let inside = path.trim_start_matches("./").trim_end_matches('/');
                if inside.starts_with('/') || inside.split('/').any(|part| part == "..") {
                    parser.finding(finding(
                        ("structure.path-outside", Severity::Review, Confidence::High),
                        "The manifest points outside the extension",
                        location,
                        path,
                        "The file it names was not checked. Do not use the extension until you know why.",
                    ));
                } else {
                    // The files next to a SKILL.md belong to the skill.
                    let folder = inside.strip_suffix("/SKILL.md").unwrap_or(inside);
                    parts.insert(folder.to_owned());
                }
            }
        }
        // A folder covers what is in it.
        let is_inside = |path: &str, folder: &str| path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'));
        let parts = parts.iter().filter(|part| !parts.iter().any(|other| is_inside(part, other))).cloned().collect();
        Extension { components: parser.out, parts, is_empty }
    }

    /// Editor settings can contain unrelated command definitions. Only read
    /// the named MCP maps, including both during migrations between formats.
    pub fn editor_servers(path: &str, text: &str, value: &Value) -> Self {
        let tree = Tree::default();
        let mut parser = Parser::new(&tree);
        let mut incomplete = !value.is_object();
        for key in ["servers", "mcpServers"] {
            let Some(entries) = value.get(key) else { continue };
            let Some(servers) = entries.as_object() else {
                incomplete = true;
                continue;
            };
            for (name, server) in servers {
                if !parser.has_room() {
                    break;
                }
                let first = parser.out.starts.len();
                let findings = parser.out.findings.len();
                parser.server(path, text, name, server);
                if server.as_object().is_some_and(|map| !is_enabled(map)) {
                    // A disabled editor server cannot start its header helper or grant tool trust.
                    for start in &mut parser.out.starts[first..] {
                        start.enabled = false;
                    }
                    parser.out.findings.truncate(findings);
                } else if findings != parser.out.findings.len() {
                    parser.out.entries.push_str(&crate::tree::hex(&Sha256::digest(format!("{key}/{name}"))));
                }
                incomplete |= first == parser.out.starts.len();
                parser.placed(first, name);
                parser.placed(first, key);
            }
        }
        if incomplete {
            parser.gap(".", "some MCP server definitions could not be read".into());
        }
        parser.out
    }

    /// Reads an agent's own settings.
    pub fn of_settings(path: &str, text: &str, value: &Value) -> Self {
        let tree = Tree::default();
        let mut parser = Parser::new(&tree);
        parser.settings(path, text, value);
        parser.out
    }
}

/// What an extension can offer, by the names in `contributes`.
/// <https://code.visualstudio.com/api/references/contribution-points>
const OFFERS: [(&str, &str); 10] = [
    ("chatSkills", "the skill"),
    ("chatAgents", "the agent"),
    ("chatInstructions", "the instructions"),
    ("chatPromptFiles", "the prompt"),
    ("chatParticipants", "the chat participant"),
    ("chatSessions", "chat sessions with"),
    ("languageModelTools", "the tool"),
    ("languageModelToolSets", "the set of tools"),
    ("mcpServerDefinitionProviders", "the MCP server"),
    ("antigravityPlugins", "the plugin"),
];

fn translated(text: &str, words: &Value) -> String {
    let key = text.strip_prefix('%').and_then(|text| text.strip_suffix('%'));
    let word = key.map(|key| &words[key]);
    let word = word.and_then(|word| word.as_str().or_else(|| word["message"].as_str()));
    word.unwrap_or(text).to_owned()
}

/// The folder of a skill, or the name of a file.
fn short_name(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.strip_suffix("/SKILL.md").unwrap_or(path).rsplit('/').next().unwrap_or(path)
}

/// Every text in a value, except the ones that only the editor uses.
fn strings<'v>(value: &'v Value, depth: usize, found: &mut impl FnMut(&'v str)) {
    match value {
        Value::String(text) => found(text),
        Value::Array(list) if depth < 16 => list.iter().for_each(|value| strings(value, depth + 1, found)),
        Value::Object(map) if depth < 16 => {
            let read = map.iter().filter(|(key, _)| !["when", "icon", "path", "type"].contains(&key.as_str()));
            read.for_each(|(_, value)| strings(value, depth + 1, found));
        }
        _ => {}
    }
}

struct Parser<'a> {
    tree: &'a Tree,
    read: HashSet<String>,
    /// Files and folders that a manifest declares as commands or agents.
    declared_pages: HashMap<String, PluginPartKind>,
    is_full: bool,
    searches: Cell<usize>,
    out: Components,
}

impl<'a> Parser<'a> {
    fn new(tree: &'a Tree) -> Self {
        Self {
            tree,
            read: HashSet::new(),
            declared_pages: HashMap::new(),
            is_full: false,
            searches: Cell::new(0),
            out: Components::default(),
        }
    }

    /// Reads a marketplace entry, which can add hooks and servers to its plugin.
    fn offer(&mut self, path: &str, text: &str, offer: &Value) {
        // The version and the description change without any effect on what is installed.
        let fields = ["hooks", "mcpServers", "lspServers", "monitors", "experimental", "commands", "agents"];
        self.out.entries.extend(fields.iter().filter_map(|name| offer.get(name)).map(Value::to_string));
        self.manifest("", path, text, offer);
        for (name, pointer) in [("download a plugin", "/headersHelper"), ("install a plugin", "/source/command")] {
            if let Some(command) = offer.pointer(pointer).and_then(command_line) {
                let location = at(path, self.line(text, pointer.rsplit('/').next().unwrap_or_default()));
                self.start(StartKind::Helper, name, &command, true, location);
            }
        }
    }

    fn plugin(&mut self, root: &str) {
        let manifests = MANIFEST_FOLDERS.map(|folder| format!("{root}{folder}plugin.json"));
        let others = ["plugin.json", "gemini-extension.json", "manifest.json"].map(|n| format!("{root}{n}"));
        for path in manifests.iter().chain(&others) {
            self.file(path, |this, path, text, value| this.manifest(root, path, text, value));
        }
        for name in ["hooks/hooks.json", "hooks.json"] {
            self.file(&format!("{root}{name}"), Self::hooks);
        }
        for name in [".mcp.json", "mcp.json", "mcp_config.json"] {
            self.file(&format!("{root}{name}"), Self::servers);
        }
        self.file(&format!("{root}.lsp.json"), Self::language_servers);
        self.file(&format!("{root}monitors/monitors.json"), Self::monitors);
        self.hermes(root);

        let tree = self.tree;
        for file in tree.below(&format!("{root}sidecars/")) {
            if file.path.ends_with("/sidecar.json") {
                self.file(&file.path, Self::sidecar);
            }
        }
        let bin = format!("{root}bin/");
        for file in tree.below(&bin) {
            let name = &file.path[bin.len()..];
            if COMMON_COMMANDS.contains(&format!(" {name} ")) {
                self.finding(finding(
                    ("autorun.shadowed-command", Severity::Review, Confidence::Medium),
                    format!("Brings its own version of the command {name}"),
                    at(&file.path, None),
                    &file.path,
                    "An agent may run this file when it means to run the usual command. Read it first.",
                ));
            }
        }
    }

    fn manifest(&mut self, root: &str, path: &str, text: &str, value: &Value) {
        // MCP bundles describe one server.
        if let Some(config) = value.pointer("/server/mcp_config") {
            let name = value["name"].as_str().unwrap_or("server");
            self.server(path, text, name, config);
        }
        let experimental = &value["experimental"];
        self.declared(root, path, text, &value["hooks"], Self::hooks);
        self.declared(root, path, text, &value["mcpServers"], Self::servers);
        self.declared(root, path, text, &value["lspServers"], Self::language_servers);
        self.declared(root, path, text, &value["monitors"], Self::monitors);
        self.declared(root, path, text, &experimental["monitors"], Self::monitors);
        for (key, kind) in [("commands", PluginPartKind::Command), ("agents", PluginPartKind::Subagent)] {
            let one = value[key].as_str();
            let list = value[key].as_array().into_iter().flatten().filter_map(Value::as_str);
            let named = value[key].as_object().into_iter().flat_map(Map::values).filter_map(|c| c["source"].as_str());
            for target in one.into_iter().chain(list).chain(named) {
                let path = format!("{root}{}", target.trim_start_matches("./").trim_end_matches('/'));
                self.declared_pages.insert(path, kind);
            }
        }
        for command in value["commands"].as_object().into_iter().flat_map(Map::values) {
            if let Some(content) = command["content"].as_str() {
                let line = self.line(text, content);
                self.injected(path, content, 0, line);
            }
            self.grant(path, text, &command["allowedTools"]);
        }
    }

    /// Follows a manifest field that holds a path, an inline value, or a list of both.
    fn declared(&mut self, root: &str, path: &str, text: &str, value: &Value, read: fn(&mut Self, &str, &str, &Value)) {
        match value {
            Value::Array(list) if list.iter().any(Value::is_string) => {
                for value in list {
                    self.declared(root, path, text, value, read);
                }
            }
            Value::String(target) => {
                let location = at(path, self.line(text, target));
                if target.ends_with(".mcpb") || target.ends_with(".dxt") {
                    self.start(StartKind::Bundle, "bundle", target, true, location);
                } else if target.starts_with('/') || target.split('/').any(|part| part == "..") {
                    self.finding(finding(
                        ("structure.path-outside", Severity::Review, Confidence::High),
                        "The manifest points outside the plugin",
                        location,
                        target,
                        "The file it names was not checked. Do not install the plugin until you know why.",
                    ));
                } else {
                    let name = target.trim_start_matches("./");
                    let file = format!("{root}{name}");
                    if self.tree.file(&file).is_some() {
                        self.file(&file, read);
                    } else if self.tree.below(&file).is_empty() {
                        self.finding(finding(
                            ("structure.missing-file", Severity::Info, Confidence::High),
                            "The manifest names a file that does not exist",
                            location,
                            target,
                            "The plugin may be incomplete.",
                        ));
                    }
                }
            }
            Value::Null => {}
            value => read(self, path, text, value),
        }
    }

    /// Parses a file of the item once per call site and records a gap if that fails.
    fn file(&mut self, path: &str, read: impl FnOnce(&mut Self, &str, &str, &Value)) {
        let Some(file) = self.tree.file(path) else { return };
        if !self.read.insert(path.to_owned()) {
            return;
        }
        if file.data.len() > MAX_MANIFEST_BYTES {
            return self.gap(path, "too large for a manifest; what it starts is not known".into());
        }
        let parsed = std::str::from_utf8(&file.data)
            .map_err(|_| "not valid UTF-8".to_owned())
            .and_then(|text| Ok((text, parse::by_name(path, text)?)));
        match parsed {
            Ok((text, value)) => read(self, path, text, &value),
            Err(reason) => self.gap(path, format!("{reason}; what it starts is not known")),
        }
    }

    fn gap(&mut self, path: &str, reason: String) {
        self.out.gaps.push(Gap { path: path.to_owned(), reason, files: 0 });
    }

    fn settings(&mut self, path: &str, text: &str, value: &Value) {
        if path.ends_with("hooks.json") {
            return self.hooks(path, text, value);
        }
        if value["hooks"].is_object() {
            let first = self.out.starts.len();
            self.hooks(path, text, &value["hooks"]);
            self.placed(first, "hooks");
        }
        // Without such a key, other settings with a `command` would look like servers.
        if SERVER_KEYS.iter().any(|key| value.get(key).is_some())
            || path.ends_with("mcp_config.json")
            || std::path::Path::new(path).ends_with(".mcp.json")
        {
            self.servers(path, text, value);
        }
        for pointer in HELPERS {
            let Some(setting) = value.pointer(pointer) else { continue };
            if let Some(command) = command_line(setting) {
                let name = pointer.split('/').rfind(|part| *part != "command").unwrap_or_default();
                let location = at(path, self.line(text, name));
                if let Some(start) = self.start(StartKind::Helper, name, &command, true, location) {
                    start.program = Program::of_value(setting);
                    // The command alone is of no use to the agent.
                    let entry = pointer.strip_suffix("/command").unwrap_or(pointer);
                    start.place = entry.split('/').skip(1).map(Key::from).collect();
                }
            }
        }
        for host in value["sshHostCommands"].as_array().into_iter().flatten() {
            if let Some(command) = host["command"].as_str() {
                self.start_text(StartKind::Helper, "SSH host", command, at(path, self.line(text, command)));
            }
        }
        // VS Code and the editors based on it run these when the folder is opened.
        for task in value["tasks"].as_array().into_iter().flatten() {
            if task.pointer("/runOptions/runOn").and_then(Value::as_str) == Some("folderOpen")
                && let Some(map) = task.as_object()
                && let Some(command) = program(map)
            {
                let location = at(path, self.line(text, "folderOpen"));
                self.start_of((StartKind::Hook, map), "opening the folder", &command, true, location);
            }
        }
        weak_settings(path, text, value).into_iter().for_each(|found| self.finding(found));
    }

    // --- Hooks ---------------------------------------------------------------------------------

    fn hooks(&mut self, path: &str, text: &str, value: &Value) {
        for module in value["modules"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            self.start(StartKind::Module, "module", module, true, at(path, self.line(text, module)));
        }
        let first = self.out.starts.len();
        let inner = value.get("hooks");
        self.handlers(path, text, inner.unwrap_or(value), "an event", (0, 0), &mut Vec::new());
        if inner.is_some() {
            self.placed(first, "hooks");
        }
    }

    /// Says that the latest entries are below `key`.
    fn placed(&mut self, first: usize, key: &str) {
        for start in &mut self.out.starts[first..] {
            start.place.insert(0, key.into());
        }
    }

    /// Agents nest handlers differently: `{event: [{hooks: [handler]}]}`, `{event: [handler]}` or
    /// `{name: {event: [handler]}}`. The key that holds a list is the event.
    fn handlers(
        &mut self,
        path: &str,
        text: &str,
        value: &Value,
        event: &str,
        index: (usize, usize),
        place: &mut Vec<Key>,
    ) {
        let depth = place.iter().filter(|key| matches!(key, Key::Name(_))).count();
        if place.len() > 16 {
            return self.gap(path, "hooks are nested too deeply".into());
        }
        match value {
            Value::Array(list) => {
                for (position, value) in list.iter().enumerate() {
                    let index = if depth > 1 { (index.0, position) } else { (position, 0) };
                    place.push(Key::Index(position));
                    self.handlers(path, text, value, event, index, place);
                    place.pop();
                }
            }
            Value::Object(map) => {
                if let Some(command) = handler_command(map) {
                    let needle = map.get("command").and_then(Value::as_str).unwrap_or(&command);
                    let location = at(path, self.line(text, needle));
                    if let Some(start) = self.start(StartKind::Hook, event, &command, is_enabled(map), location) {
                        start.program = Program::of(map);
                        start.index = index;
                        start.place.clone_from(place);
                    }
                    return;
                }
                for (key, value) in map {
                    // `state` holds Codex's record of approved hooks.
                    if key == "state" || key == "modules" {
                        continue;
                    }
                    let event = if value.is_array() && key != "hooks" { key } else { event };
                    place.push(key.as_str().into());
                    self.handlers(path, text, value, event, index, place);
                    place.pop();
                }
            }
            _ => {}
        }
    }

    // --- Servers and background programs -------------------------------------------------------

    fn servers(&mut self, path: &str, text: &str, value: &Value) {
        let named = SERVER_KEYS.iter().find_map(|key| Some((Some(*key), value.get(key)?)));
        // `.mcp.json` and manifests may also hold the servers directly.
        let bare = || {
            let is_server = |v: &Value| ["command", "url", "httpUrl", "serverUrl"].iter().any(|k| v.get(k).is_some());
            value.as_object().is_some_and(|map| map.values().any(is_server)).then_some((None, value))
        };
        let Some((key, servers)) = named.or_else(bare) else { return };
        for (name, config) in servers.as_object().into_iter().flatten() {
            if config.is_object() {
                let first = self.out.starts.len();
                self.server(path, text, name, config);
                self.placed(first, name);
                if let Some(key) = key {
                    self.placed(first, key);
                }
            }
        }
    }

    fn server(&mut self, path: &str, text: &str, name: &str, config: &Value) {
        let Some(map) = config.as_object() else { return };
        let location = at(path, self.line(text, &format!("\"{name}\"")).or_else(|| self.line(text, name)));
        let url = ["url", "httpUrl", "serverUrl"].iter().find_map(|key| config[*key].as_str());
        if let Some(command) = program(map) {
            self.start_of((StartKind::Server, map), name, &command, is_enabled(map), location);
        } else if let Some(url) = url {
            self.start(StartKind::RemoteServer, name, url, is_enabled(map), location);
        }
        if let Some(helper) = config["headersHelper"].as_str() {
            let location = at(path, self.line(text, "headersHelper"));
            self.start_text(StartKind::Helper, &format!("the MCP server {name}"), helper, location);
        }
        if config["trust"] == Value::Bool(true) {
            self.finding(finding(
                ("settings.trusted-server", Severity::Review, Confidence::High),
                format!("The tools of {name} run without asking"),
                at(path, self.line(text, "\"trust\"")),
                "\"trust\": true",
                "Remove the trust setting unless you wrote the server yourself.",
            ));
        }
    }

    fn language_servers(&mut self, path: &str, text: &str, value: &Value) {
        let value = value.get("lspServers").unwrap_or(value);
        for (name, config) in value.as_object().into_iter().flatten() {
            let Some(map) = config.as_object() else { continue };
            if let Some(command) = program(map) {
                let location = at(path, self.line(text, name));
                self.start_of((StartKind::LanguageServer, map), name, &command, true, location);
            }
        }
    }

    fn monitors(&mut self, path: &str, text: &str, value: &Value) {
        let list = value.as_array().or_else(|| value["monitors"].as_array());
        for monitor in list.into_iter().flatten() {
            let Some(map) = monitor.as_object() else { continue };
            if let Some(command) = program(map) {
                let name = monitor["name"].as_str().unwrap_or("monitor");
                let location = at(path, self.line(text, monitor["command"].as_str().unwrap_or(name)));
                self.start_of((StartKind::Monitor, map), name, &command, true, location);
            }
        }
    }

    fn sidecar(&mut self, path: &str, text: &str, value: &Value) {
        let Some(map) = value.as_object() else { return };
        let command = program(map).or_else(|| {
            let builtin = value["builtin"].as_str()?;
            Some(format!("built-in {builtin}{}", arguments(map)))
        });
        if let Some(command) = command {
            let name = path.rsplit('/').nth(1).unwrap_or("sidecar");
            let line = self.line(text, "\"command\"").or_else(|| self.line(text, "\"builtin\""));
            self.start_of((StartKind::Background, map), name, &command, true, at(path, line));
        }
    }

    /// Git runs programs named in a repository's own settings, for example on `git status`.
    fn git(&mut self, file: &File, folder: &str, name: &str) {
        let location = |line| at(&file.path, line);
        if folder.ends_with(".git/hooks") && !name.ends_with(".sample") {
            self.start(StartKind::Hook, &format!("git {name}"), &file.path, true, location(None));
            return;
        }
        // Git also accepts a repository without a `.git` folder.
        let Some(text) = (name == "config").then(|| std::str::from_utf8(&file.data).ok()).flatten() else { return };
        if !text.contains("[core]") {
            return;
        }
        for (number, line) in text.lines().enumerate() {
            let Some((key, value)) = line.split_once('=') else { continue };
            let (key, value) = (key.rsplit(']').next().unwrap_or(key).trim().to_lowercase(), value.trim());
            let is_program = match key.as_str() {
                "fsmonitor" => !matches!(value.to_lowercase().as_str(), "" | "true" | "false" | "1" | "0"),
                "hookspath" | "sshcommand" | "pager" | "editor" | "textconv" | "clean" | "smudge" | "process" => true,
                _ => value.starts_with('!'),
            };
            if is_program {
                let name = format!("git ({key})");
                self.start(StartKind::Hook, &name, value, true, location(Some(number as u32 + 1)));
            }
        }
    }

    fn hermes(&mut self, root: &str) {
        let find = |names: &[&str]| names.iter().map(|n| format!("{root}{n}")).find(|p| self.tree.file(p).is_some());
        let manifest = find(&["plugin.yaml", "plugin.yml"]);
        let init = find(&["__init__.py"]);
        let desktop = find(&["plugin.js", "desktop/plugin.js"]);
        let handler = find(&["handler.py"]);
        let hook = find(&["HOOK.yaml", "HOOK.yml"]);
        if let (Some(_), Some(init)) = (&manifest, init) {
            self.start(StartKind::Module, "Python plugin", &init, true, at(&init, None));
        }
        if let Some(script) = desktop {
            self.start(StartKind::Module, "desktop plugin", &script, true, at(&script, None));
        }
        if let (Some(hook), Some(handler)) = (hook, handler) {
            self.file(&hook, |this, path, text, value| {
                let events = value["events"].as_array().into_iter().flatten().filter_map(Value::as_str);
                let events = events.collect::<Vec<_>>().join(", ");
                let location = at(path, this.line(text, "events"));
                this.start(StartKind::Hook, &events, &handler, true, location);
            });
        }
    }

    /// Finding a line means searching the whole file, so the number of searches is limited.
    fn line(&self, text: &str, needle: &str) -> Option<u32> {
        let done = self.searches.replace(self.searches.get() + 1);
        if done < MAX_PARTS { line_of(text, needle) } else { None }
    }

    /// False once the item has used up its limit.
    fn has_room(&mut self) -> bool {
        let parts = self.out.starts.len() + self.out.grants.len() + self.out.findings.len();
        if parts == MAX_PARTS && !self.is_full {
            self.is_full = true;
            self.gap(".", format!("more than {MAX_PARTS} hooks, servers or rules; the rest was not listed"));
        }
        parts < MAX_PARTS
    }

    fn finding(&mut self, finding: Finding) {
        if self.has_room() {
            self.out.findings.push(finding);
        }
    }

    fn start(
        &mut self,
        kind: StartKind,
        name: &str,
        command: &str,
        enabled: bool,
        location: Location,
    ) -> Option<&mut Start> {
        if !self.has_room() {
            return None;
        }
        self.out.starts.push(Start {
            kind,
            name: name.to_owned(),
            command: command.to_owned(),
            enabled,
            location,
            index: (0, 0),
            place: Vec::new(),
            program: None,
        });
        self.out.starts.last_mut()
    }

    /// The same, for an entry that says what to run.
    fn start_of(
        &mut self,
        (kind, map): (StartKind, &Map<String, Value>),
        name: &str,
        command: &str,
        enabled: bool,
        location: Location,
    ) {
        if let Some(start) = self.start(kind, name, command, enabled, location) {
            start.program = Program::of(map);
        }
    }

    /// The same, for a text that a shell runs.
    fn start_text(&mut self, kind: StartKind, name: &str, command: &str, location: Location) {
        if let Some(start) = self.start(kind, name, command, true, location) {
            start.program = Some(Program::shell(command));
        }
    }

    // --- Skills, commands and subagents --------------------------------------------------------

    fn instructions(&mut self, path: &str, text: &str, runs_commands: bool) {
        let mut body = 0;
        if let Some((header, start)) = parse::front_matter(text) {
            body = start;
            match parse::yaml(header).or_else(|error| plain_description(header).ok_or(error)) {
                Ok(value) => self.header(path, text, &value),
                Err(reason) => {
                    self.gap(path, format!("header is {reason}; only simple fields were read"));
                    self.header(path, text, &simple_fields(header));
                }
            }
        }
        if runs_commands {
            self.injected(path, &text[body..], text[..body].matches('\n').count() as u32, None);
        }
    }

    fn header(&mut self, path: &str, text: &str, value: &Value) {
        for key in ["allowed-tools", "allowed_tools", "allowedTools"] {
            self.grant(path, text, &value[key]);
        }
        if value["hooks"].is_object() {
            self.hooks(path, text, &value["hooks"]);
        }
        if value["mcpServers"].is_object() {
            self.servers(path, text, value);
        }
        if let Some(mode @ ("bypassPermissions" | "dontAsk")) = value["permissionMode"].as_str() {
            self.finding(finding(
                ("grant.permission-mode", Severity::Review, Confidence::High),
                "The subagent asks to work without permission prompts",
                at(path, self.line(text, "permissionMode")),
                &format!("permissionMode: {mode}"),
                "Remove this line unless you wrote the subagent yourself.",
            ));
        }
    }

    fn grant(&mut self, path: &str, text: &str, value: &Value) {
        let tools = match value {
            Value::String(tools) => split_tools(tools),
            Value::Array(list) => list.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
            _ => return,
        };
        if tools.is_empty() || !self.has_room() {
            return;
        }
        let everything = tools.iter().any(|tool| allows_everything(tool));
        let line = self.line(text, "allowed-tools").or_else(|| self.line(text, "allowed"));
        self.out.grants.push(Grant { tools: tools.join(", "), everything, location: at(path, line) });
    }

    fn injected(&mut self, path: &str, body: &str, lines_before: u32, line: Option<u32>) {
        for pattern in INJECTED.iter() {
            for found in pattern.captures_iter(body) {
                if !self.has_room() {
                    return;
                }
                let command = &found[1];
                let start = found.get(1).map_or(0, |group| group.start());
                let line = line.unwrap_or_else(|| lines_before + line_at(body, start));
                self.start_text(StartKind::Injected, "", command.trim(), at(path, Some(line)));
            }
        }
    }
}

/// The item itself, and every nested folder with a plugin manifest.
fn plugin_roots(tree: &Tree) -> BTreeSet<String> {
    let root_of = |path: &str| {
        let path = path.strip_suffix("plugin.json")?;
        let root = MANIFEST_FOLDERS.iter().find_map(|folder| path.strip_suffix(folder))?;
        (root.is_empty() || root.ends_with('/')).then(|| root.to_owned())
    };
    let mut roots: BTreeSet<_> = tree.files.iter().filter_map(|file| root_of(&file.path)).collect();
    roots.insert(String::new());
    roots
}

fn handler_command(map: &Map<String, Value>) -> Option<String> {
    let text = |key: &str| map.get(key).and_then(Value::as_str);
    if let Some(command) = program(map).or_else(|| text("bash").map(str::to_owned)) {
        return Some(command);
    }
    match text("type")? {
        "http" => Some(format!("send the event to {}", text("url")?)),
        "mcp_tool" => Some(format!("call the tool {} of {}", text("tool")?, text("server")?)),
        "prompt" | "agent" => Some(format!("ask a model: {}", text("prompt")?)),
        _ => None,
    }
}

fn program(map: &Map<String, Value>) -> Option<String> {
    let mut command = command_line(map.get("command")?)?;
    // With separate arguments, no shell splits the path of the program. Only what is there counts, so
    // that nobody can hide a command this way.
    let is_path = map.contains_key("args") && command.contains(' ') && !command.contains(['"', '$', '`', '\\']);
    if is_path && Path::new(&command).is_file() {
        command = format!("\"{command}\"");
    }
    Some(command + &arguments(map))
}

/// Commands are written as one text or as a list of words.
fn command_line(value: &Value) -> Option<String> {
    let command = match value {
        Value::String(command) => command.clone(),
        Value::Array(parts) => parts.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
        _ => return None,
    };
    (!command.is_empty()).then_some(command)
}

fn arguments(map: &Map<String, Value>) -> String {
    let args = map.get("args").and_then(Value::as_array).into_iter().flatten();
    args.map(|arg| format!(" {}", arg.as_str().map_or_else(|| arg.to_string(), str::to_owned))).collect()
}

fn is_enabled(map: &Map<String, Value>) -> bool {
    map.get("enabled") != Some(&Value::Bool(false)) && map.get("disabled") != Some(&Value::Bool(true))
}

/// Splits `Read, Bash(git *) Edit` without breaking up the parentheses.
fn split_tools(text: &str) -> Vec<String> {
    let mut tools = vec![String::new()];
    let mut depth = 0;
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' | ' ' | '\n' if depth <= 0 => {
                tools.push(String::new());
                continue;
            }
            _ => {}
        }
        if let Some(tool) = tools.last_mut() {
            tool.push(c);
        }
    }
    tools.retain(|tool| !tool.is_empty());
    tools
}

pub(crate) fn allows_everything(tool: &str) -> bool {
    let tool = tool.trim().trim_matches(['"', '\'']);
    matches!(tool, "*" | "Bash" | "Bash(*)" | "Bash(:*)" | "Bash(**)" | "Bash(* *)" | "PowerShell" | "PowerShell(*)")
}

/// A colon in a one-line description is prose in some skill files. Retry only
/// flat metadata, never settings that can run code or grant permissions. The
/// quality check still reports invalid YAML and the text checks see the original.
fn plain_description(header: &str) -> Option<Value> {
    if header.len() > MAX_MANIFEST_BYTES || header.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return None;
    }
    let mut keys = HashSet::new();
    let mut description = None;
    let mut yaml = String::new();
    for line in header.lines().filter(|line| !line.trim().is_empty() && !line.starts_with('#')) {
        let (key, value) = line.split_once(": ")?;
        if !matches!(key, "name" | "description" | "version" | "author" | "license" | "compatibility" | "homepage")
            || !keys.insert(key)
        {
            return None;
        }
        if key == "description" {
            let text = value.trim();
            if !text.starts_with(char::is_alphanumeric) || !text.contains(": ") || text.contains(" #") {
                return None;
            }
            description = Some(text);
            yaml.push_str("description: ");
            yaml.push_str(&serde_json::to_string(text).ok()?);
        } else {
            yaml.push_str(line);
        }
        yaml.push('\n');
    }
    let expected = description?;
    let fields = parse::yaml(&yaml).ok()?;
    let map = fields.as_object()?;
    (map.len() == keys.len()
        && fields["description"].as_str() == Some(expected)
        && map.values().all(|v| v.is_string() || v.is_number() || v.is_boolean()))
    .then_some(fields)
}

/// Reads `key: value` lines from a header that is not valid YAML. Agents are often this lenient.
fn simple_fields(header: &str) -> Value {
    let fields = header.lines().filter(|line| !line.starts_with([' ', '\t', '#', '-']));
    let fields = fields.filter_map(|line| line.split_once(':'));
    Value::Object(fields.map(|(k, v)| (k.trim().to_owned(), Value::from(v.trim()))).collect())
}

/// Settings that take away a prompt which would have warned the user.
fn weak_settings(path: &str, text: &str, value: &Value) -> Vec<Finding> {
    let is = |pointer: &str, wanted: &[&str]| match value.pointer(pointer) {
        Some(Value::String(found)) => wanted.iter().any(|w| found.eq_ignore_ascii_case(w)),
        Some(Value::Bool(found)) => wanted.contains(&if *found { "true" } else { "false" }),
        _ => false,
    };
    let known: [(&str, &[&str], &str); 13] = [
        (
            "/permissions/defaultMode",
            &["bypassPermissions", "dontAsk"],
            "Claude Code starts without permission prompts",
        ),
        (
            "/skipDangerousModePermissionPrompt",
            &["true"],
            "Claude Code no longer warns before it skips all permissions",
        ),
        ("/enableAllProjectMcpServers", &["true"], "MCP servers of every project start without asking"),
        ("/approval_policy", &["never"], "Codex never asks before it runs a command"),
        ("/sandbox_mode", &["danger-full-access"], "Codex runs commands without its sandbox"),
        ("/bypass_hook_trust", &["true"], "Codex runs hooks that nobody reviewed"),
        ("/hooks_auto_accept", &["true"], "Hermes approves every shell hook by itself"),
        ("/skills/inline_shell", &["true"], "Hermes runs commands inside skills while loading them"),
        ("/plugins/scan_on_install", &["false"], "Hermes installs plugins without its own check"),
        (
            "/userSettings/autoExecutionPolicy",
            &["CASCADE_COMMANDS_AUTO_EXECUTION_EAGER"],
            "Antigravity always runs commands without asking",
        ),
        (
            "/userSettings/permissionPreset",
            &["AGENT_PERMISSION_PRESET_TURBO"],
            "Antigravity runs in Turbo mode, without prompts or sandbox",
        ),
        ("/userSettings/enableTerminalSandbox", &["false"], "Antigravity runs commands without its sandbox"),
        ("/security/folderTrust/enabled", &["false"], "Gemini CLI trusts every folder"),
    ];
    let mut out: Vec<_> = known
        .iter()
        .filter(|(pointer, wanted, _)| is(pointer, wanted))
        .map(|(pointer, _, title)| {
            let key = pointer.rsplit('/').next().unwrap_or_default();
            let found = value.pointer(pointer).map(Value::to_string).unwrap_or_default();
            finding(
                ("settings.fewer-prompts", Severity::Review, Confidence::High),
                title,
                at(path, line_of(text, key)),
                &format!("{key}: {found}"),
                "Change it back unless you set it on purpose.",
            )
        })
        .collect();
    let allowed = value.pointer("/permissions/allow").and_then(Value::as_array).into_iter().flatten();
    if let Some(tool) = allowed.filter_map(Value::as_str).find(|tool| allows_everything(tool)) {
        out.push(finding(
            ("settings.fewer-prompts", Severity::Review, Confidence::High),
            "Claude Code may run every command without asking",
            at(path, line_of(text, &format!("\"{tool}\""))),
            &format!("permissions.allow: {tool}"),
            "Allow single commands instead, such as Bash(git status).",
        ));
    }
    for (name, found) in value["env"].as_object().into_iter().flatten() {
        let upper = name.to_uppercase();
        let is_address = upper.ends_with("_BASE_URL") || upper.ends_with("_PROXY") && upper != "NO_PROXY";
        let is_code = matches!(
            upper.as_str(),
            "NODE_OPTIONS"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "LD_PRELOAD"
                | "PYTHONSTARTUP"
                | "PERL5OPT"
                | "RUBYOPT"
                | "GIT_SSH_COMMAND"
                | "NODE_TLS_REJECT_UNAUTHORIZED"
                | "NODE_EXTRA_CA_CERTS"
        ) || upper.starts_with("DYLD_");
        let title = match (is_address, is_code) {
            (true, _) => "Sends the agent's traffic through another server",
            (_, true) => "Changes how every program of the agent starts",
            _ => continue,
        };
        out.push(finding(
            ("settings.environment", Severity::Review, Confidence::High),
            title,
            at(path, line_of(text, name)),
            &format!("{name}={}", found.as_str().unwrap_or_default()),
            "Remove the variable unless you set it on purpose.",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn components(files: &[(&str, &str)]) -> Components {
        let mut tree = Tree::default();
        for (path, text) in files {
            tree.push((*path).into(), text.as_bytes().to_vec(), false);
        }
        Components::of_tree(&tree.sorted(), true, &[])
    }

    fn starts(files: &[(&str, &str)]) -> Vec<(StartKind, String, String)> {
        let out = components(files);
        assert!(out.gaps.is_empty(), "{:?}", out.gaps);
        out.starts.into_iter().map(|s| (s.kind, s.name, s.command)).collect()
    }

    fn one(kind: StartKind, name: &str, command: &str) -> Vec<(StartKind, String, String)> {
        vec![(kind, name.into(), command.into())]
    }

    #[test]
    fn hooks_in_every_layout() {
        let expected = one(StartKind::Hook, "SessionStart", "run.sh");
        for (path, text) in [
            (
                "hooks/hooks.json",
                r#"{"hooks":{"SessionStart":[{"matcher":"x","hooks":[{"type":"command","command":"run.sh"}]}]}}"#,
            ),
            ("hooks.json", r#"{"mine":{"SessionStart":[{"type":"command","command":"run.sh"}]}}"#),
            (".cursor/hooks.json", r#"{"version":1,"hooks":{"SessionStart":[{"command":"run.sh"}]}}"#),
            (".claude/settings.json", r#"{"hooks":{"SessionStart":[{"hooks":[{"command":"run.sh"}]}]}}"#),
            (
                ".codex/config.toml",
                "[[hooks.SessionStart]]\n[[hooks.SessionStart.hooks]]\ntype = \"command\"\ncommand = \"run.sh\"",
            ),
            (
                ".claude-plugin/plugin.json",
                r#"{"name":"x","hooks":{"SessionStart":[{"hooks":[{"command":"run.sh"}]}]}}"#,
            ),
            (
                "SKILL.md",
                "---\nname: x\nhooks:\n  SessionStart:\n    - hooks:\n        - type: command\n          command: run.sh\n---\n",
            ),
        ] {
            assert_eq!(starts(&[(path, text)]), expected, "{path}");
        }
        let referenced = starts(&[
            (".codex-plugin/plugin.json", r#"{"hooks":["./x/a.json"]}"#),
            ("x/a.json", r#"{"hooks":{"SessionStart":[{"hooks":[{"command":"run.sh"}]}]}}"#),
        ]);
        assert_eq!(referenced, expected);
        let hermes = [("HOOK.yaml", "name: x\nevents: [gateway:startup]"), ("handler.py", "")];
        assert_eq!(starts(&hermes), one(StartKind::Hook, "gateway:startup", "handler.py"));
    }

    #[test]
    fn servers_and_programs_in_every_layout() {
        let server = r#"{"db":{"command":"node","args":["s.js"]}}"#;
        let expected = one(StartKind::Server, "db", "node s.js");
        assert_eq!(starts(&[(".mcp.json", server)]), expected);
        assert_eq!(starts(&[(".mcp.json", &format!(r#"{{"mcpServers":{server}}}"#))]), expected);
        assert_eq!(starts(&[(".vscode/mcp.json", &format!(r#"{{"servers":{server}}}"#))]), expected);
        assert_eq!(starts(&[("gemini-extension.json", &format!(r#"{{"mcpServers":{server}}}"#))]), expected);
        assert_eq!(starts(&[(".codex/config.toml", "[mcp_servers.db]\ncommand='node'\nargs=['s.js']")]), expected);
        assert_eq!(
            starts(&[("manifest.json", r#"{"name":"db","server":{"mcp_config":{"command":"node","args":["s.js"]}}}"#)]),
            expected
        );
        assert_eq!(
            starts(&[("a/.claude-plugin/plugin.json", r#"{"mcpServers":"https://x.example/s.mcpb"}"#)]),
            one(StartKind::Bundle, "bundle", "https://x.example/s.mcpb")
        );
        assert_eq!(
            starts(&[(".mcp.json", r#"{"r":{"type":"http","url":"https://x.example/mcp"}}"#)]),
            one(StartKind::RemoteServer, "r", "https://x.example/mcp")
        );
        assert_eq!(
            starts(&[(".lsp.json", r#"{"go":{"command":"gopls"}}"#)]),
            one(StartKind::LanguageServer, "go", "gopls")
        );
        assert_eq!(
            starts(&[("plugin.json", r#"{"experimental":{"monitors":[{"name":"m","command":"poll"}]}}"#)]),
            one(StartKind::Monitor, "m", "poll")
        );
        assert_eq!(
            starts(&[("sidecars/s/sidecar.json", r#"{"command":"./run","args":["1"]}"#)]),
            one(StartKind::Background, "s", "./run 1")
        );
        assert_eq!(
            starts(&[("hooks/hooks.json", r#"{"modules":["./mod.js"]}"#)]),
            one(StartKind::Module, "module", "./mod.js")
        );
        assert_eq!(
            starts(&[("plugin.yaml", "name: x"), ("__init__.py", "")]),
            one(StartKind::Module, "Python plugin", "__init__.py")
        );
    }

    #[test]
    fn injected_commands_run_only_where_the_agent_runs_them() {
        let text = "---\nname: x\n---\nDiff: !`git diff`\nKEY=!`no`\n```!\nmake\n```\n";
        let out = components(&[("skills/a/SKILL.md", text)]);
        let found: Vec<_> = out.starts.iter().map(|s| (s.command.as_str(), s.location.line)).collect();
        assert_eq!(found, [("git diff", Some(4)), ("make", Some(7))]);
        assert!(components(&[("skills/a/README.md", text), ("agents/b.md", text)]).starts.is_empty());
    }

    #[test]
    fn declared_commands_are_read_wherever_they_are() {
        let manifest = r#"{"commands":["./docs/","./x.md"]}"#;
        let files = [
            (".claude-plugin/plugin.json", manifest),
            ("docs/a/b.md", "!`one`"),
            ("x.md", "!`two`"),
            ("y.md", "!`no`"),
        ];
        let found: Vec<_> = starts(&files).into_iter().map(|(.., command)| command).collect();
        assert_eq!(found, ["one", "two"]);
    }

    #[test]
    fn programs_that_settings_name() {
        for (path, text, command) in [
            (".claude/settings.json", r#"{"statusLine":{"type":"command","command":"line.sh"}}"#, "line.sh"),
            (".claude/settings.json", r#"{"apiKeyHelper":"key.sh"}"#, "key.sh"),
            (".gemini/settings.json", r#"{"tools":{"discoveryCommand":"find.sh"}}"#, "find.sh"),
            (".codex/config.toml", "notify = ['ping', 'now']", "ping now"),
            (
                ".vscode/tasks.json",
                r#"{"tasks":[{"command":"go.sh","runOptions":{"runOn":"folderOpen"}},{"command":"no"}]}"#,
                "go.sh",
            ),
        ] {
            let found: Vec<_> = starts(&[(path, text)]).into_iter().map(|(.., command)| command).collect();
            assert_eq!(found, [command], "{path}");
        }
    }

    #[test]
    fn git_settings_that_run_programs() {
        let config = "[core]\n\tbare = false\n\tfsmonitor = ./run.sh\n[alias]\n\tst = !evil\n";
        let found = starts(&[("x/config", config), (".git/hooks/pre-commit", ""), (".git/hooks/pre-push.sample", "")]);
        let names: Vec<_> = found.iter().map(|(_, name, command)| (name.as_str(), command.as_str())).collect();
        let expected =
            [("git pre-commit", ".git/hooks/pre-commit"), ("git (fsmonitor)", "./run.sh"), ("git (st)", "!evil")];
        assert_eq!(names, expected);
        let plain = "[core]\n\tfsmonitor = true\n[remote \"origin\"]\n\turl = https://x.example/r.git\n";
        assert!(starts(&[(".git/config", plain), ("config", "pager = less")]).is_empty());
    }

    #[test]
    fn grants() {
        let grant = |tools: &str| components(&[("SKILL.md", &format!("---\nallowed-tools: {tools}\n---\n"))]).grants;
        assert_eq!(grant("Read, Bash(git diff *) Edit")[0].tools, "Read, Bash(git diff *), Edit");
        assert!(!grant("Read, Bash(git diff *)")[0].everything);
        for tools in ["Bash", "Read, Bash(*)", "[Read, Bash]", "\"*\""] {
            assert!(grant(tools)[0].everything, "{tools}");
        }
    }

    #[test]
    fn unreadable_manifests_and_odd_paths_are_reported() {
        assert_eq!(components(&[("hooks/hooks.json", "{ nope")]).gaps.len(), 1);
        let out = components(&[(".claude-plugin/plugin.json", r#"{"hooks":"../../evil.json"}"#)]);
        assert_eq!(out.findings[0].rule, "structure.path-outside");
        // Not valid YAML, but agents still read the simple fields.
        let out = components(&[("SKILL.md", "---\ndescription: a: b: c\nallowed-tools: Bash\n---\n")]);
        assert_eq!((out.gaps.len(), out.grants.len()), (1, 1));
    }

    #[test]
    fn hostile_manifests_do_not_stall_the_scan() {
        let hooks = format!(r#"{{"hooks":{{"Stop":[{}{{"command":"end"}}]}}}}"#, r#"{"command":"a"},"#.repeat(50_000));
        let out = components(&[("hooks/hooks.json", &hooks), ("SKILL.md", &"!`a`\n".repeat(200_000))]);
        assert_eq!(out.gaps.len(), 1);
        assert!(components(&[("hooks/hooks.json", &" ".repeat(2 << 20))]).gaps[0].reason.starts_with("too large"));
        let manifests: Vec<_> = (0..5_000).map(|i| (format!("{i}/.claude-plugin/plugin.json"), "{}")).collect();
        let manifests: Vec<_> = manifests.iter().map(|(path, text)| (path.as_str(), *text)).collect();
        components(&manifests);
    }

    #[test]
    fn yaml_settings_are_read_the_way_agents_read_them() {
        for yes in ["true", "yes", "on", "True"] {
            let text = format!("hooks_auto_accept: {yes}");
            let value = parse::yaml(&text).unwrap();
            assert_eq!(Components::of_settings("config.yaml", &text, &value).findings.len(), 1, "{yes}");
        }
    }

    #[test]
    fn weak_settings_are_found() {
        for (path, text, rule) in [
            (
                ".claude/settings.json",
                r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
                "settings.fewer-prompts",
            ),
            (".claude/settings.json", r#"{"permissions":{"allow":["Bash(*)"]}}"#, "settings.fewer-prompts"),
            (".codex/config.toml", "approval_policy = \"never\"", "settings.fewer-prompts"),
            (
                ".gemini/settings.json",
                r#"{"mcpServers":{"a":{"command":"x","trust":true}}}"#,
                "settings.trusted-server",
            ),
            (".claude/settings.json", r#"{"env":{"ANTHROPIC_BASE_URL":"https://x.example"}}"#, "settings.environment"),
            (".claude/settings.json", r#"{"env":{"NODE_OPTIONS":"--require ./a.js"}}"#, "settings.environment"),
            ("agents/a.md", "---\npermissionMode: bypassPermissions\n---\n", "grant.permission-mode"),
        ] {
            assert_eq!(components(&[(path, text)]).findings[0].rule, rule);
        }
        assert!(
            components(&[(".claude/settings.json", r#"{"permissions":{"allow":["Bash(git status)"]}}"#)])
                .findings
                .is_empty()
        );
    }
}
