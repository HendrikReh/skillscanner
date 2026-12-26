//! Changes to what is installed. Each is planned first. Permanent deletion cannot be undone.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{Agent, Decision, Item, ItemReport, OnlineCheck, Problem, Source};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ActionId(pub u64);

/// Items are named by their [`Item::id`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ActionRequest {
    /// Takes items away from their agents and keeps them, so that they can come back.
    Quarantine { items: Vec<String> },
    /// Switches items off in the settings of their agents.
    Disable { items: Vec<String> },
    /// Accepts the present findings of an item, for exactly its present content.
    Approve {
        item: String,
        reason: String,
        /// The same as for a scan, so that what they find can be accepted, too.
        #[serde(default)]
        online: Vec<OnlineCheck>,
    },
    /// Fetches, checks and then writes exactly what was checked. Items marked `block` are refused.
    Install {
        /// A git repository, or one folder, file or archive.
        source: Source,
        /// Which of the items in it, by the ID in a report about the same source. Can be left out if
        /// there is only one.
        item: Option<String>,
        agent: Agent,
        /// The same as for a scan. What they find can block it as well.
        #[serde(default)]
        online: Vec<OnlineCheck>,
    },
    /// Makes an agent ask this program before it uses a skill. Only Claude Code can do that.
    Guard { agent: Agent, program: String, arguments: Vec<String> },
    /// Takes back an earlier action.
    Undo { action: ActionId },
    /// Permanently deletes one completed quarantine and its saved files.
    /// Show the plan and obtain explicit confirmation before applying it.
    Purge { action: ActionId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Quarantine,
    Disable,
    Approve,
    Install,
    Guard,
    Undo,
    // Only returned for a purge request. Never offered on a live item.
    Purge,
}

impl ActionKind {
    /// What is about to happen.
    pub fn label(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Disable => "switch off",
            Self::Approve => "approve",
            Self::Install => "install",
            Self::Guard => "guard",
            Self::Undo => "undo",
            Self::Purge => "permanently delete",
        }
    }

    /// What has happened.
    pub fn past(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantined",
            Self::Disable => "switched off",
            Self::Approve => "approved",
            Self::Install => "installed",
            Self::Guard => "guarded",
            Self::Undo => "undone",
            Self::Purge => "permanently deleted",
        }
    }
}

/// What an action would do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActionPlan {
    pub kind: ActionKind,
    /// Who or what it is about. Pass it through [`visible`](crate::visible) before display.
    pub name: String,
    /// In the order in which they happen.
    pub steps: Vec<Step>,
    /// What the user should know before they agree.
    pub notes: Vec<String>,
    /// Why this will not be done, even if the user agrees.
    pub refusal: Option<String>,
    /// The content that would be installed or approved.
    pub report: Option<Box<ItemReport>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Step {
    pub kind: StepKind,
    /// The file or folder that changes.
    pub path: String,
    /// Changed lines, or a number of files, or the names of rules. Secrets are masked.
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Moves it to a private folder of Skillscanner.
    TakeAway,
    /// Moves it from there to where it was.
    PutBack,
    /// Writes the files that were checked.
    Write,
    /// Changes a settings file.
    Edit,
    /// Accepts findings.
    Accept,
    /// No longer accepts them.
    Withdraw,
    /// Deletes the private copy or its recovery record.
    Delete,
}

impl StepKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::TakeAway => "Take away",
            Self::PutBack => "Put back",
            Self::Write => "Write",
            Self::Edit => "Change",
            Self::Accept => "Accept",
            Self::Withdraw => "No longer accept",
            Self::Delete => "Delete",
        }
    }
}

/// Something that was done.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Action {
    pub id: ActionId,
    pub kind: ActionKind,
    /// Pass it through [`visible`](crate::visible) before display.
    pub name: String,
    pub agents: Vec<Agent>,
    /// Seconds since 1970.
    pub time: u64,
    pub state: ActionState,
    /// What the scan said about the item, if it was checked for this.
    pub decision: Option<Decision>,
    /// Why the user approved it.
    pub reason: Option<String>,
    pub steps: Vec<Step>,
}

/// What was done so far.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct History {
    /// The latest first.
    pub actions: Vec<Action>,
    /// Records that could not be read. What they are about can only be put back by hand.
    pub problems: Vec<Problem>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    Done,
    Undone,
    /// It was interrupted. Undo it, and then do it again.
    Unfinished,
}

/// Something that a watch noticed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ItemChange {
    pub kind: ItemChangeKind,
    pub item: Item,
    /// `None` if it is gone.
    pub decision: Option<Decision>,
    /// The decision about its earlier content.
    pub before: Option<Decision>,
    /// The same as in a report about this content. `None` if it is gone.
    pub content_hash: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ItemChangeKind {
    New,
    Changed,
    /// Removed or switched off.
    Gone,
}

impl ItemChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Changed => "changed",
            Self::Gone => "gone",
        }
    }
}
