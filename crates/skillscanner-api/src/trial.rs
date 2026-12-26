//! Running an item in a virtual machine that exists only for that. The only part that runs what it
//! checks, and only when a request says so.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{AbilityKind, ItemReport, Location, Severity, Source};

/// Whether trials are possible on this computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Machine {
    Ready,
    /// The Linux system for it has to be downloaded first, with [`Engine::start_prepare`](crate::Engine).
    Missing {
        files: usize,
        bytes: u64,
        /// The servers that it comes from.
        from: String,
    },
    Unsupported {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrialRequest {
    pub source: Source,
    /// The [`Item::id`](crate::Item::id), if the source holds several items.
    #[serde(default)]
    pub item: Option<String>,
}

/// What an item did in a virtual machine with Linux. That it did nothing bad does not mean that it is
/// harmless.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Trial {
    pub api_version: u32,
    pub engine_version: String,
    /// The usual scan, with the findings of this and earlier trials. Their rules start with `trial.`.
    pub report: ItemReport,
    pub steps: Vec<TrialStep>,
    /// What could not be started, and why.
    pub not_tried: Vec<NotTried>,
    /// Why the record is not complete. Then nothing speaks for the item.
    pub problem: Option<String>,
}

impl Trial {
    /// The most serious thing that a trial has found.
    pub fn worst(&self) -> Option<Severity> {
        let found = self.report.findings.iter().filter(|finding| finding.rule.starts_with("trial."));
        found.map(|finding| finding.severity).max()
    }

    /// Whether something could have happened that nobody saw.
    pub fn is_partial(&self) -> bool {
        !self.report.coverage.is_complete()
            || self.problem.is_some()
            || !self.not_tried.is_empty()
            || self.steps.iter().any(|step| !step.in_time)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrialStep {
    pub kind: TrialStepKind,
    /// The event, server or script. Written by whoever made the item, like all text here.
    pub name: String,
    pub command: String,
    pub location: Location,
    /// The exit code. `None` if it was stopped at the end.
    pub exit: Option<i32>,
    /// It ended by itself, and so did everything that it started. Always true for a server.
    pub in_time: bool,
    /// The start and the end of what it wrote.
    pub output: String,
    /// What it did, without repetitions.
    pub acts: Vec<Act>,
    /// How many further ones were left out.
    pub more_acts: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrialStepKind {
    /// With an example of the event that it waits for.
    Hook,
    /// An MCP server. It was asked for its tools.
    Server,
    /// A command that runs while a text is loaded.
    Injected,
    /// Anything else that starts by itself.
    Other,
    /// A script on its own, without arguments.
    Script,
}

impl TrialStepKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Server => "MCP server",
            Self::Injected => "command in a text",
            Self::Other => "starts by itself",
            Self::Script => "script",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Act {
    pub kind: AbilityKind,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NotTried {
    pub what: String,
    pub reason: String,
}

/// The exact item for which the user saw a report or task proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BenefitVersion {
    pub id: String,
    pub content_hash: String,
    /// For remote items this includes the resolved commit.
    pub origin: Option<String>,
}

impl From<&ItemReport> for BenefitVersion {
    fn from(report: &ItemReport) -> Self {
        Self {
            id: report.item.id.clone(),
            content_hash: report.content_hash.clone(),
            origin: report.item.origin.clone(),
        }
    }
}

impl BenefitVersion {
    pub fn matches(&self, report: &ItemReport) -> bool {
        self.id == report.item.id && self.content_hash == report.content_hash && self.origin == report.item.origin
    }
}

/// Asks whether a skill is worth having: Claude does the same task with and without it, each time in a
/// new virtual machine. Sends the text of the item to Anthropic and costs money.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BenefitRequest {
    pub source: Source,
    /// The [`Item::id`](crate::Item::id), if the source holds several items.
    #[serde(default)]
    pub item: Option<String>,
    /// At most [`BenefitRequest::MAX_TASKS`]. Without any, Claude only proposes one, and nothing runs.
    #[serde(default)]
    pub tasks: Vec<String>,
    /// Reject changes since selection or proposal before sending a paid request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<BenefitVersion>,
}

impl BenefitRequest {
    pub const MAX_TASKS: usize = 2;

    /// What the user gives away, and what it costs.
    pub const SENDS: &str = "Sends Anthropic the text files of the skill, the task, and what the commands of Claude \
                             print in the virtual machine, without the passwords and keys that Skillscanner \
                             recognises. Needs an account for the Claude API. Allow about 5 dollars per task at current rates. \
                             Costs vary. If another model takes over, Anthropic may charge for both attempts.";
}

/// One run is a hint and not a measurement. It never changes the decision about an item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Benefit {
    pub api_version: u32,
    pub engine_version: String,
    pub report: ItemReport,
    /// A task that Claude proposes, if the request had none.
    pub proposed: Option<String>,
    pub tasks: Vec<TaskResult>,
    /// Why some of the tasks have no result.
    pub problem: Option<String>,
    /// The address that was asked.
    pub server: String,
    /// Tokens reported by the provider, including partial responses and failed tasks.
    pub tokens: u64,
    /// Provider signals observed during this comparison, including proposals.
    #[serde(default, skip_serializing_if = "ComparisonEvents::is_empty")]
    pub provider_events: ComparisonEvents,
    /// Provider metadata by phase, when available.
    #[serde(default, skip_serializing_if = "crate::ComparisonModels::is_empty")]
    pub provider_models: crate::ComparisonModels,
}

/// Presence only. Repeated streaming updates and repeated proposals can report the same event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ComparisonEvents {
    /// The provider reported a handoff to a fallback model.
    pub fallback: bool,
    /// A response ended with an explicit refusal.
    pub refusal: bool,
}

impl ComparisonEvents {
    fn is_empty(&self) -> bool {
        !self.fallback && !self.refusal
    }

    pub fn include(&mut self, other: Self) {
        self.fallback |= other.fallback;
        self.refusal |= other.refusal;
    }

    pub fn note(self) -> Option<&'static str> {
        match (self.fallback, self.refusal) {
            (false, false) => None,
            (true, false) => Some("The provider reported a switch to a fallback model."),
            (false, true) => Some("The provider reported a refusal."),
            (true, true) => Some("The provider reported both a fallback and a refusal."),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskResult {
    pub task: String,
    pub with: Run,
    pub without: Run,
    pub better: Better,
    /// Why, in the words of Claude, who did not know which result is which.
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Better {
    With,
    Without,
    /// There is no real difference.
    Neither,
}

impl Better {
    pub fn label(self) -> &'static str {
        match self {
            Self::With => "better with the skill",
            Self::Without => "better without the skill",
            Self::Neither => "no real difference",
        }
    }
}

/// How Claude did a task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Run {
    pub answer: String,
    /// How many commands it ran.
    pub commands: usize,
    pub tokens: u64,
    /// Whether it opened the skill. `None` if there was none.
    pub used_skill: Option<bool>,
    /// What happened in the machine. Claude may have caused it, not the skill.
    pub acts: Vec<Act>,
    pub more_acts: usize,
    /// Why it was stopped before it was done.
    pub stopped: Option<String>,
}
