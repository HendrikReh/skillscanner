//! The contract between the Skillscanner engine and its clients.
//!
//! This crate holds types and the [`Engine`] trait. It reads no files and makes no decisions.

mod text;

use std::{collections::BTreeMap, fmt, time::Duration};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use text::{is_invisible, visible};

/// Raised whenever a change could break an existing client.
pub const API_VERSION: u32 = 1;

/// Everything a client can ask for. All calls block; run them off the UI thread.
pub trait Engine: Send + Sync {
    fn capabilities(&self) -> Capabilities;

    /// Lists installed items without reading their contents.
    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory, Error>;

    /// Starts a scan in the background.
    fn start_scan(&self, request: ScanRequest) -> Result<JobId, Error>;

    /// Returns events numbered above `after`, waiting up to `wait` for the first one.
    /// Pass the last number received to resume. An empty list means nothing new happened.
    fn events(&self, job: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error>;

    /// Asks a job to stop. Its report then covers the items finished so far.
    fn cancel(&self, job: JobId) -> Result<(), Error>;

    /// Returns the report of a finished job.
    fn report(&self, job: JobId) -> Result<Report, Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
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
}

impl Agent {
    pub const ALL: [Self; 7] =
        [Self::Claude, Self::ClaudeDesktop, Self::Codex, Self::Shared, Self::Gemini, Self::Antigravity, Self::Hermes];

    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Codex => "Codex",
            Self::Shared => ".agents",
            Self::Gemini => "Gemini CLI",
            Self::Antigravity => "Antigravity",
            Self::Hermes => "Hermes",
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
    /// An MCP bundle installed in a desktop app.
    Extension,
    /// A hook in an agent's own settings.
    Hook,
    /// An MCP server in an agent's own settings.
    McpServer,
    /// A scheduled job or background program.
    Background,
    /// Agent settings that weaken its safety prompts.
    Setting,
    /// A local folder or archive that is none of the above.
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
    /// `None` for a local folder.
    pub agent: Option<Agent>,
    pub status: Status,
    /// Why the item has this status.
    pub reason: String,
    pub path: String,
    /// The real location, if `path` is a link.
    pub linked_to: Option<String>,
    /// Where it came from, if a record says so.
    pub origin: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InventoryQuery {
    /// Empty means every agent.
    #[serde(default)]
    pub agents: Vec<Agent>,
    /// Also return disabled items, catalogues and copies.
    #[serde(default)]
    pub all: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Inventory {
    pub api_version: u32,
    pub items: Vec<Item>,
    /// How many items were left out, by status.
    pub left_out: BTreeMap<Status, usize>,
    /// Places that could not be read. The list may be missing items from them.
    pub problems: Vec<Problem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Problem {
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanRequest {
    pub source: Source,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Source {
    Installed(InventoryQuery),
    /// A folder, a Markdown file or a zip archive.
    Local {
        path: String,
    },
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
    Started {
        items: usize,
    },
    ItemStarted {
        index: usize,
        name: String,
    },
    ItemFinished {
        index: usize,
        decision: Decision,
    },
    /// Always the last event. The report is ready.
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
    /// The scan was stopped before every item was read.
    pub cancelled: bool,
}

impl Report {
    /// The most serious decision, taking gaps in the scan itself into account.
    pub fn decision(&self) -> Decision {
        let gaps = if self.cancelled || !self.problems.is_empty() { Decision::Incomplete } else { Decision::Pass };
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
    pub findings: Vec<Finding>,
    pub coverage: Coverage,
    /// Covers every path, file and link that was read. Equal hashes mean equal content.
    pub content_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Ability {
    pub kind: AbilityKind,
    pub detail: String,
    pub location: Location,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AbilityKind {
    StartsByItself,
    /// Declared, but switched off by default.
    CanStart,
    RunsWhenLoaded,
    AllowedWithoutAsking,
    Contacts,
}

impl AbilityKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::StartsByItself => "Starts by itself",
            Self::CanStart => "Off by default",
            Self::RunsWhenLoaded => "Runs when loaded",
            Self::AllowedWithoutAsking => "May run without asking",
            Self::Contacts => "Contacts",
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
    /// How many files were not read. 0 if the file was read but not fully understood.
    pub files: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "code", content = "message")]
pub enum Error {
    /// The request makes no sense, or the source does not exist.
    InvalidRequest(String),
    UnknownJob,
    /// The job is still running.
    NotFinished,
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => f.write_str(message),
            Self::UnknownJob => f.write_str("There is no such job."),
            Self::NotFinished => f.write_str("The job is still running."),
            Self::Internal(message) => write!(f, "Internal error: {message}"),
        }
    }
}

impl std::error::Error for Error {}
