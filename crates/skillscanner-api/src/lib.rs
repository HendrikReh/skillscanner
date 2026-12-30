//! The contract between the Skillscanner engine and its clients.
//!
//! This crate holds types and the [`Engine`] trait. It reads no files and makes no decisions.

mod action;
mod evaluation;
mod models;
mod privacy;
mod text;
mod trial;
mod wire;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use action::{
    Action, ActionId, ActionKind, ActionPlan, ActionRequest, ActionState, History, ItemChange, ItemChangeKind, Step,
    StepKind,
};
pub use evaluation::{
    Aspect, Evaluation, EvaluationRequest, Grade, ItemEvaluation, Neighbour, Note, Overlap, OverlapKind, Quality,
    Weight,
};
pub use models::{ComparisonModels, ModelCall, TaskModels};
pub use privacy::{DeviceAttribute, DevicePrivacy, DeviceUse};
pub use text::{ago, is_invisible, visible};
pub use trial::{
    Act, Benefit, BenefitRequest, BenefitVersion, Better, ComparisonEvents, Machine, NotTried, Run, TaskResult, Trial,
    TrialRequest, TrialStep, TrialStepKind,
};
pub use wire::{Answer, Request};

/// Raised whenever a change could break an existing client.
pub const API_VERSION: u32 = 7;

/// Where Skillscanner keeps its own files. Only the user can open it.
pub fn data_folder(home: &Path) -> PathBuf {
    let folder = if cfg!(target_os = "macos") {
        "Library/Application Support/Skillscanner"
    } else {
        ".local/state/skillscanner"
    };
    home.join(folder)
}

/// Everything a client can ask for. All calls block; run them off the UI thread.
pub trait Engine: Send + Sync {
    fn capabilities(&self) -> Capabilities;

    /// Lists installed items without reading their contents.
    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory, Error>;

    /// Lists what a scan of these folders or files would check. A folder inside another one of them
    /// is left out.
    fn contents(&self, paths: &[String]) -> Result<Vec<Contents>, Error>;

    /// Makes a folder part of every scan of installed items, by adding it to the config file.
    fn include_folder(&self, path: &str) -> Result<(), Error>;

    /// Finds the commit that a branch or tag stands for right now. Uses the network.
    fn resolve(&self, source: &RemoteSource) -> Result<ResolvedSource, Error>;

    /// Starts a scan in the background. Only the results of the latest jobs are kept. Uses the network
    /// only for a git repository and for the online checks that the request names.
    fn start_scan(&self, request: ScanRequest) -> Result<JobId, Error>;

    /// Starts comparing an installed item with its repository. Uses the network.
    fn start_compare(&self, request: CompareRequest) -> Result<JobId, Error>;

    /// Starts looking at the quality of items, and at how they get along with the installed ones. Uses
    /// the network only for a git repository.
    fn start_evaluation(&self, request: EvaluationRequest) -> Result<JobId, Error>;

    /// Returns events numbered above `after`, waiting up to `wait` for the first one.
    /// Pass the last number received to resume. An empty list means nothing new happened.
    fn events(&self, job: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error>;

    /// Asks a job to stop. Its report then covers the items finished so far.
    fn cancel(&self, job: JobId) -> Result<(), Error>;

    /// Returns the report of a finished scan.
    fn report(&self, job: JobId) -> Result<Report, Error>;

    /// Returns the result of a finished comparison.
    fn comparison(&self, job: JobId) -> Result<Comparison, Error>;

    /// Returns the result of a finished evaluation.
    fn evaluation(&self, job: JobId) -> Result<Evaluation, Error>;

    /// Plans an action without applying it. Installation can fetch a remote source. Installation and
    /// approval can run the requested online checks before the user confirms the plan.
    fn start_action(&self, request: ActionRequest) -> Result<JobId, Error>;

    /// Returns what the action would do, for the user to agree to.
    fn plan(&self, job: JobId) -> Result<ActionPlan, Error>;

    /// Carries out the agreed plan once. A purge is irreversible. If interrupted,
    /// plan the same purge again to finish removing the remaining files.
    fn apply(&self, job: JobId) -> Result<Action, Error>;

    /// Lists what was done so far.
    fn history(&self) -> Result<History, Error>;

    /// Starts watching the installed items. The events say what is new or has changed, also since
    /// the last time. The job ends when it is cancelled, or when nobody asks for its events.
    fn start_watch(&self) -> Result<JobId, Error>;

    /// Whether trials are possible on this computer.
    fn machine(&self) -> Result<Machine, Error>;

    /// Starts downloading the Linux system for trials from the servers that [`Self::machine`] names.
    /// Ask the user first. Afterwards, [`Self::machine`] says whether it has worked. If not,
    /// [`Self::report`] returns the reason.
    fn start_prepare(&self) -> Result<JobId, Error>;

    /// Deletes the Linux system for trials.
    fn remove_machine(&self) -> Result<(), Error>;

    /// Starts running an item in a virtual machine with Linux, without network and without files of
    /// this computer. Uses the network only to fetch a git repository. Ask the user first.
    fn start_trial(&self, request: TrialRequest) -> Result<JobId, Error>;

    /// Returns the result of a finished trial.
    fn trial(&self, job: JobId) -> Result<Trial, Error>;

    /// Starts to find out whether a skill is worth having, or only proposes a task for that. Uses the
    /// network and costs money. Ask the user first, see [`BenefitRequest::SENDS`].
    fn start_benefit(&self, request: BenefitRequest) -> Result<JobId, Error>;

    /// Returns what [`Self::start_benefit`] has found out.
    fn benefit(&self, job: JobId) -> Result<Benefit, Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct JobId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Capabilities {
    pub api_version: u32,
    pub engine_version: String,
    /// Checks this engine performs.
    pub checks: Vec<Check>,
    /// Checks this engine does not perform yet. Items they apply to cannot pass.
    pub missing_checks: Vec<Check>,
    /// Everything that a finding can be about, sorted by ID.
    pub rules: Vec<Rule>,
}

/// Explains one kind of finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Rule {
    /// The [`Finding::rule`].
    pub id: String,
    /// How serious it usually is. The facts can make one case more or less serious.
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    /// Manifests, links, file types.
    Structure,
    /// Text a person would not see.
    HiddenText,
    /// Everything that starts without a decision.
    AutoRun,
    /// What the instructions ask the agent to do.
    Instructions,
    /// What scripts and programs do.
    Code,
    /// Packages and other content fetched from elsewhere.
    SupplyChain,
}

impl Check {
    pub fn label(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::HiddenText => "hidden text",
            Self::AutoRun => "auto-run",
            Self::Instructions => "instructions",
            Self::Code => "code",
            Self::SupplyChain => "supply chain",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Agent {
    Claude,
    ClaudeDesktop,
    Codex,
    /// `~/.agents`, read by several agents.
    Shared,
    Gemini,
    Antigravity,
    Hermes,
    /// Extensions of VS Code and of the editors built from it.
    Editor,
}

impl Agent {
    pub const ALL: [Self; 8] = [
        Self::Claude,
        Self::ClaudeDesktop,
        Self::Codex,
        Self::Shared,
        Self::Gemini,
        Self::Antigravity,
        Self::Hermes,
        Self::Editor,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Codex => "Codex",
            Self::Shared => ".agents",
            Self::Gemini => "Gemini CLI",
            Self::Antigravity => "Antigravity",
            Self::Hermes => "Hermes",
            Self::Editor => "Code editors",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Plugin,
    Skill,
    Command,
    Subagent,
    /// An MCP bundle installed in a desktop app, or an extension of an editor.
    Extension,
    /// A hook in an agent's own settings.
    Hook,
    /// An MCP server in an agent's own settings.
    McpServer,
    /// A scheduled job or background program.
    Background,
    /// Agent settings that weaken its safety prompts.
    Setting,
    /// Files that belong to none of the above.
    Folder,
}

impl ItemKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Plugin => "plugin",
            Self::Skill => "skill",
            Self::Command => "command",
            Self::Subagent => "subagent",
            Self::Extension => "extension",
            Self::Hook => "hook",
            Self::McpServer => "MCP server",
            Self::Background => "background job",
            Self::Setting => "setting",
            Self::Folder => "folder",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// An agent can load it.
    Active,
    /// It came with the agent, which can load it.
    Bundled,
    /// The agent's rules for it are not known.
    Unknown,
    /// Installed, but switched off.
    Disabled,
    /// Offered by a marketplace, not installed.
    Catalogue,
    /// A backup, cache or leftover that no agent loads.
    Copy,
}

impl Status {
    /// Shown and scanned unless the client asks for everything.
    pub fn is_default(self) -> bool {
        matches!(self, Self::Active | Self::Bundled | Self::Unknown)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Bundled => "bundled",
            Self::Unknown => "unknown",
            Self::Disabled => "disabled",
            Self::Catalogue => "catalogue",
            Self::Copy => "copy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Item {
    /// Stays the same while the item keeps its place and name.
    pub id: String,
    /// Written by whoever made the item. Pass it through [`visible`] before display.
    pub name: String,
    pub kind: ItemKind,
    /// `None` if no agent has it installed.
    pub agent: Option<Agent>,
    pub status: Status,
    /// Why the item has this status.
    pub reason: String,
    /// For an item in a git repository, its folder there.
    pub path: String,
    /// The real location, if `path` is a link.
    pub linked_to: Option<String>,
    /// Where it came from, if a record says so.
    pub origin: Option<String>,
    /// Set if the record is good enough for [`Engine::start_compare`].
    pub upstream: Option<Upstream>,
    /// What can be done with an installed item.
    pub actions: Vec<ActionKind>,
    /// Agents that it can be installed for, if it is not installed.
    pub install_for: Vec<Agent>,
}

/// Where an installed item comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Upstream {
    /// Where updates come from.
    pub newest: Version,
    /// What was installed, if the agent recorded the commit.
    pub installed: Option<Version>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Version {
    pub source: RemoteSource,
    /// If set, the repository is a marketplace that offers the item under this name, possibly from
    /// yet another repository.
    pub plugin: Option<String>,
}

/// An agent folder that is not where the agent usually keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MovedFolder {
    pub agent: Agent,
    /// Where the scanner looked.
    pub path: String,
    /// The usual place, where it did not look.
    pub usual_path: String,
    /// The environment variable or config file that says so.
    pub set_by: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InventoryQuery {
    /// Empty means every agent.
    #[serde(default)]
    pub agents: Vec<Agent>,
    /// Also return disabled items, catalogues and copies.
    #[serde(default)]
    pub all: bool,
    /// Also search the home folder for project settings and additional skills and plugins.
    /// Needs a query for all agents. The system may ask the user for access to some folders.
    #[serde(default)]
    pub everywhere: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Inventory {
    pub api_version: u32,
    pub items: Vec<Item>,
    /// How many items were left out, by status.
    pub left_out: BTreeMap<Status, usize>,
    /// Places that could not be read. The list may be missing items from them.
    pub problems: Vec<Problem>,
    /// Agent folders that are not in their usual place.
    pub moved: Vec<MovedFolder>,
    /// Folders that a search of the home folder left alone on purpose.
    pub not_searched: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Problem {
    pub path: String,
    pub message: String,
}

/// What is in a folder or file that the user named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Contents {
    /// The real path, without links.
    pub path: String,
    pub items: Vec<Item>,
    /// Plugins that a marketplace in it offers from somewhere else. A scan does not check them.
    pub elsewhere: Vec<Pointer>,
    /// Why it could not be opened, or why not all of it was read.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanRequest {
    pub source: Source,
    /// Only these items of it, by their [`Item::id`]. An empty list stands for all.
    #[serde(default)]
    pub items: Vec<String>,
    /// Checks that send something to a server.
    #[serde(default)]
    pub online: Vec<OnlineCheck>,
}

impl Source {
    /// Explicit scan targets. A nonempty filter narrows the source, never expands it.
    /// Without a filter, only an installed ID list has explicit targets.
    pub fn requested_ids<'a>(&'a self, filter: &'a [String]) -> &'a [String] {
        match self {
            Self::Items { ids } if filter.is_empty() => ids,
            _ => filter,
        }
    }
}

impl From<Source> for ScanRequest {
    /// Without online checks.
    fn from(source: Source) -> Self {
        Self { source, items: Vec::new(), online: Vec::new() }
    }
}

/// A check that sends something to a server. None of them runs unless a request names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnlineCheck {
    /// Looks its packages up in OSV, a public list of weaknesses and malware.
    Packages,
    /// Lets Claude, an AI model, read it. This can raise a concern, but never clears one.
    Ai,
}

impl OnlineCheck {
    pub const ALL: [Self; 2] = [Self::Packages, Self::Ai];

    pub fn label(self) -> &'static str {
        match self {
            Self::Packages => "packages in OSV",
            Self::Ai => "AI review",
        }
    }

    /// What the user gives away, and to whom.
    pub fn sends(self) -> &'static str {
        match self {
            Self::Packages => "Sends the names and versions of its packages to api.osv.dev, which belongs to Google.",
            Self::Ai => {
                "Sends Anthropic its text files and the list of what it can do, without the passwords and keys that \
                 Skillscanner recognises. Needs an account for the Claude API, which costs money."
            }
        }
    }
}

/// What an online check did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Lookup {
    pub check: OnlineCheck,
    /// The address that was asked.
    pub server: String,
    /// What was sent there, in words.
    pub sent: String,
    /// Requests behind this review, including when a previous answer was reused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_calls: Vec<ModelCall>,
    /// An earlier check supplied the answer without a new request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reused: bool,
    /// Why there is no answer, or not about everything. The item cannot pass then.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Source {
    Installed(InventoryQuery),
    /// Installed items, by their [`Item::id`]. Scans list unresolved IDs in the report problems.
    Items {
        ids: Vec<String>,
    },
    /// Everything that an agent may load when someone uses this skill or command. No items means
    /// that nothing is known under this name.
    Skill {
        agent: Agent,
        name: String,
        /// The folder that the agent works in, because a project can bring skills of its own.
        project: Option<String>,
    },
    /// Folders, Markdown files or zip archives. Each can hold several items.
    Local {
        paths: Vec<String>,
    },
    Remote(RemoteSource),
}

/// A place in a git repository. Nothing is checked out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemoteSource {
    /// An HTTPS address. Addresses that hold a password are refused.
    pub url: String,
    /// A branch, a tag or a full commit ID. `None` means the default branch.
    #[serde(default)]
    pub reference: Option<String>,
    /// Only this folder.
    #[serde(default)]
    pub path: Option<String>,
    /// Explicit consent to use a saved Git login for this HTTPS host, including any port.
    /// Only set on a direct request. Never inferred from the URL or copied from repository data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_auth_host: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedSource {
    pub url: String,
    pub reference: Option<String>,
    /// The full ID of the commit that is read.
    pub commit: String,
    pub path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    /// Starts at 1 and rises by 1.
    pub seq: u64,
    pub kind: EventKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum EventKind {
    /// Waiting for a git server.
    Fetching {
        url: String,
    },
    /// Sent again if more items are found later.
    Started {
        items: usize,
    },
    /// Several items can be read at the same time, in any order.
    ItemStarted {
        index: usize,
        /// The [`Item::id`].
        id: String,
        name: String,
    },
    ItemFinished {
        index: usize,
        decision: Decision,
    },
    /// Instead of [`Self::ItemFinished`] in an evaluation. Without a grade, there was nothing to
    /// evaluate.
    ItemEvaluated {
        index: usize,
        grade: Option<Grade>,
    },
    /// From a download, after each file.
    Downloaded {
        bytes: u64,
        of: u64,
    },
    /// From a trial: the virtual machine starts, or a step of it begins.
    Trying {
        /// Starts at 1. 0 while the machine starts.
        step: usize,
        of: usize,
        what: String,
    },
    /// The watch knows the current state of this many items. Later changes are noticed.
    Watching {
        items: usize,
    },
    /// Only from a watch.
    Changed(Box<ItemChange>),
    /// Always the last event. The result is ready.
    Finished,
}

/// The order is from least to most serious.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The scan was complete and nothing was found that policy objects to.
    Pass,
    /// Something was not analysed.
    Incomplete,
    /// A person should look.
    Review,
    /// Strong evidence of harm.
    Block,
}

impl Decision {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Incomplete => "incomplete",
            Self::Review => "review",
            Self::Block => "block",
        }
    }

    /// What a person should make of it.
    pub fn meaning(self) -> &'static str {
        match self {
            Self::Pass => "nothing found, and everything was checked",
            Self::Incomplete => "nothing found, but not everything could be checked",
            Self::Review => "read the findings before you use it",
            Self::Block => "do not use it",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Report {
    pub api_version: u32,
    pub engine_version: String,
    pub items: Vec<ItemReport>,
    /// Number of items per decision.
    pub summary: BTreeMap<Decision, usize>,
    /// Installed items that were not scanned, by status.
    pub left_out: BTreeMap<Status, usize>,
    pub problems: Vec<Problem>,
    /// Agent folders that are not in their usual place.
    pub moved: Vec<MovedFolder>,
    /// Folders that a search of the home folder left alone on purpose.
    pub not_searched: Vec<String>,
    /// The commit that was read, for a git repository.
    pub commit: Option<ResolvedSource>,
    /// Plugins that a marketplace offers from somewhere else. They were not checked.
    pub elsewhere: Vec<Pointer>,
    /// The user's policy file, if there is one. Findings that it changed say so.
    pub policy: Option<String>,
    /// The scan was stopped before every item was read.
    pub cancelled: bool,
}

/// A marketplace entry whose files are in another repository or package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Pointer {
    /// Written by whoever made the marketplace. Pass it through [`visible`] before display.
    pub name: String,
    /// Where the files are, in words. Also untrusted.
    pub location: String,
    /// Can be passed to a scan, if the files are in a git repository.
    pub source: Option<RemoteSource>,
}

impl Report {
    /// Record each unreported target once, in ID order, even after cancellation.
    /// The problem path holds the exact ID. Discovery with no explicit targets is unchanged.
    pub fn account_for(&mut self, requested: &[String]) {
        if requested.is_empty() {
            return;
        }
        let mut missing: BTreeSet<_> = requested.iter().collect();
        for row in &self.items {
            missing.remove(&row.item.id);
        }
        let message = if self.cancelled {
            "Scan cancelled before this requested item could be reported."
        } else {
            "Requested item was not found in the selected source."
        };
        for problem in &self.problems {
            missing.remove(&problem.path);
        }
        self.problems.extend(missing.into_iter().map(|id| Problem { path: id.clone(), message: message.into() }));
    }

    /// The most serious decision, taking gaps in the scan itself into account.
    pub fn decision(&self) -> Decision {
        let is_partial = self.cancelled || !self.problems.is_empty() || !self.elsewhere.is_empty();
        let gaps = if is_partial { Decision::Incomplete } else { Decision::Pass };
        let items = self.items.iter().map(|item| item.decision);
        items.max().unwrap_or(Decision::Pass).max(gaps)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ItemReport {
    pub item: Item,
    pub decision: Decision,
    /// What the item can do, whether or not that is a concern.
    pub abilities: Vec<Ability>,
    /// Recognised plugin parts. Older reports and other kinds of items omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_map: Option<PluginMap>,
    /// Statically observed reads, grouped by category. Older reports omit this field.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub privacy: DevicePrivacy,
    pub findings: Vec<Finding>,
    pub coverage: Coverage,
    /// The online checks that were asked for. The other checks never leave the computer.
    pub lookups: Vec<Lookup>,
    /// Covers every path, file and link that was read. Equal hashes mean equal content.
    pub content_hash: String,
    /// The user accepted findings of this item, but its content has changed since.
    pub acceptance_expired: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PluginMap {
    pub parts: Vec<PluginPart>,
    /// The display limit omitted some parts or references. Scan coverage is separate.
    pub limited: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PluginPart {
    pub kind: PluginPartKind,
    pub location: Location,
    /// Event or service name, never the command or its environment.
    pub name: Option<String>,
    /// Whether a start is enabled. Files have no switch.
    pub enabled: Option<bool>,
    /// Local files directly referenced by this part, as resolved during analysis.
    pub references: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PluginPartKind {
    Hook,
    McpServer,
    RemoteMcpServer,
    McpBundle,
    LanguageServer,
    Monitor,
    Background,
    Helper,
    Module,
    InlineCommand,
    Skill,
    Command,
    Subagent,
    Script,
    Binary,
    DependencyFile,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Ability {
    pub kind: AbilityKind,
    pub detail: String,
    pub location: Location,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AbilityKind {
    StartsByItself,
    /// Declared, but switched off by default.
    CanStart,
    RunsWhenLoaded,
    AllowedWithoutAsking,
    /// A login, key or other private data.
    Reads,
    /// Files outside the item.
    Changes,
    Contacts,
    /// Other programs.
    Runs,
    /// Packages that it installs.
    Installs,
    /// Tools, skills and similar that an extension gives to agents.
    Offers,
}

impl AbilityKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::StartsByItself => "Starts by itself",
            Self::CanStart => "Off by default",
            Self::RunsWhenLoaded => "Runs when loaded",
            Self::AllowedWithoutAsking => "May run without asking",
            Self::Reads => "Reads",
            Self::Changes => "Changes",
            Self::Contacts => "Contacts",
            Self::Runs => "Runs",
            Self::Installs => "Installs",
            Self::Offers => "Offers to agents",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Location {
    pub path: String,
    /// Starts at 1.
    pub line: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth knowing. Does not change the decision.
    Info,
    Review,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// Stable, for example `hidden.tag-characters`.
    pub rule: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    /// Where it was found. A second location means the first one leads to it.
    pub locations: Vec<Location>,
    /// How often it occurs, including places not listed.
    pub count: usize,
    /// An excerpt with secrets masked and invisible characters written out.
    pub evidence: String,
    pub advice: String,
    /// The entries of a public list that it is about, for example `MAL-2024-1234`. Such a list can
    /// grow while the item stays the same, so accepting the finding covers only these.
    pub entries: Vec<String>,
    /// Set if the user's policy changed the severity.
    pub policy: Option<PolicyChange>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyChange {
    /// The severity without the policy.
    pub severity: Severity,
    /// Set if the user accepted the finding for exactly this content.
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Coverage {
    /// Every file in the item. Equals `analysed` plus `identified` plus the files in `gaps`.
    pub files: usize,
    /// Text files whose contents were checked.
    pub analysed: usize,
    /// Images, fonts and media. Only their type was checked.
    pub identified: usize,
    pub gaps: Vec<Gap>,
    /// Checks that apply to this item but that the engine cannot do yet.
    pub missing_checks: Vec<Check>,
}

impl Coverage {
    pub fn is_complete(&self) -> bool {
        self.gaps.is_empty() && self.missing_checks.is_empty()
    }
}

/// Something that was not analysed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Gap {
    pub path: String,
    pub reason: String,
    /// How many files were not read, at least. 0 if the file was read but not fully understood.
    pub files: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompareRequest {
    /// The [`Item::id`] of an installed item.
    pub item: String,
    pub with: CompareWith,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum CompareWith {
    /// The newest version: what would an update change?
    Newest,
    /// The version that was installed: was the copy changed since?
    Installed,
    /// Any other version.
    Remote(RemoteSource),
}

/// How an installed item differs from a version in a git repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Comparison {
    pub api_version: u32,
    pub engine_version: String,
    pub installed: ItemReport,
    pub other: ItemReport,
    pub commit: ResolvedSource,
    /// Abilities that only the other version has.
    pub new_abilities: Vec<Ability>,
    /// Abilities that only the installed copy has.
    pub lost_abilities: Vec<Ability>,
    /// Findings that only the other version has.
    pub new_findings: Vec<Finding>,
    /// Findings that only the installed copy has.
    pub lost_findings: Vec<Finding>,
    /// Sorted by path.
    pub files: Vec<FileChange>,
    /// Parts that could not be read on one side or the other, so they were not compared.
    pub not_compared: Vec<Gap>,
}

impl Comparison {
    pub fn outcome(&self) -> Outcome {
        let abilities = self.new_abilities.len() + self.lost_abilities.len();
        if !self.files.is_empty() || abilities > 0 {
            Outcome::Different
        } else if !self.not_compared.is_empty() {
            Outcome::Incomplete
        } else {
            Outcome::Same
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Same,
    Different,
    /// No difference was found, but not everything could be compared.
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileChange {
    pub path: String,
    pub kind: ChangeKind,
    /// Lines that only the other version has. 0 for files that are not text.
    pub added: usize,
    /// Lines that only the installed copy has.
    pub removed: usize,
    /// The changed lines with some context, with secrets masked. Long changes are cut.
    pub patch: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Only the other version has it.
    Added,
    /// Only the installed copy has it.
    Removed,
    Changed,
    /// Equal contents, but one side may be run as a program and the other not.
    Mode,
}

impl ChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Added => "not in your copy",
            Self::Removed => "only in your copy",
            Self::Changed => "changed",
            Self::Mode => "permission changed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "code", content = "message")]
pub enum Error {
    /// The request makes no sense, or the source does not exist.
    InvalidRequest(String),
    UnknownJob,
    /// The job is still running.
    NotFinished,
    /// The git server could not be reached, or refused the request.
    Network(String),
    /// The background service stopped, could not be started, or is another version.
    Service(String),
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) | Self::Network(message) | Self::Service(message) => f.write_str(message),
            Self::UnknownJob => f.write_str("There is no such job."),
            Self::NotFinished => f.write_str("The job is still running."),
            Self::Internal(message) => write!(f, "Internal error: {message}"),
        }
    }
}

impl std::error::Error for Error {}
