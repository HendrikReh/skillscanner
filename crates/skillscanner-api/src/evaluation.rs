//! How good a skill is, and how it gets along with the others. This never says whether it is safe.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{Agent, Gap, Item, ItemKind, Location, Pointer, Problem, ResolvedSource, Source};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvaluationRequest {
    pub source: Source,
    /// Only these items of it, by their [`Item::id`]. An empty list stands for all.
    #[serde(default)]
    pub items: Vec<String>,
}

impl From<Source> for EvaluationRequest {
    fn from(source: Source) -> Self {
        Self { source, items: Vec::new() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Evaluation {
    pub api_version: u32,
    pub engine_version: String,
    pub items: Vec<ItemEvaluation>,
    /// Items without skills, commands or subagents, such as hooks and servers.
    pub skipped: usize,
    /// How many installed skills, commands and subagents the items were compared with.
    pub compared_with: usize,
    pub problems: Vec<Problem>,
    /// The commit that was read, for a git repository.
    pub commit: Option<ResolvedSource>,
    /// Plugins that a marketplace offers from somewhere else. They were not read.
    pub elsewhere: Vec<Pointer>,
    /// It was stopped before every item was read.
    pub cancelled: bool,
}

impl Evaluation {
    pub fn grade(&self) -> Grade {
        self.items.iter().map(ItemEvaluation::grade).max().unwrap_or(Grade::Good)
    }

    /// Whether something was not read, so that the result may be missing parts.
    pub fn is_partial(&self) -> bool {
        self.cancelled
            || !self.problems.is_empty()
            || !self.elsewhere.is_empty()
            || self.items.iter().any(|item| !item.gaps.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ItemEvaluation {
    pub item: Item,
    /// One entry for each aspect that applies.
    pub quality: Vec<Quality>,
    pub weight: Weight,
    /// The closest first. Long lists are cut.
    pub overlaps: Vec<Overlap>,
    /// How many further overlaps were left out.
    pub more_overlaps: usize,
    /// Files that could not be read.
    pub gaps: Vec<Gap>,
}

impl ItemEvaluation {
    /// The worst grade. An overlap matters only if one agent has to choose.
    pub fn grade(&self) -> Grade {
        let overlap = self.overlaps.iter().any(|overlap| overlap.same_agent);
        let overlap = if overlap { Grade::Improve } else { Grade::Good };
        self.quality.iter().map(|quality| quality.grade).max().unwrap_or(Grade::Good).max(overlap)
    }
}

/// The order is from good to bad.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    Good,
    /// It works, but could be better.
    Improve,
    /// A part of it does not work, or an agent will hardly use it.
    Poor,
}

impl Grade {
    pub fn label(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Improve => "could be better",
            Self::Poor => "needs work",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Aspect {
    /// The header can be read, and the name follows the rules.
    Structure,
    /// It says what the skill does, and when to use it.
    Description,
    /// Files that the text names are there.
    References,
    /// How much of the agent's attention it takes.
    Size,
    License,
    /// Passwords and keys that someone forgot in the files.
    Secrets,
}

impl Aspect {
    pub fn label(self) -> &'static str {
        match self {
            Self::Structure => "Structure",
            Self::Description => "Description",
            Self::References => "References",
            Self::Size => "Size",
            Self::License => "License",
            Self::Secrets => "Secrets",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Quality {
    pub aspect: Aspect,
    /// The worst grade of the notes.
    pub grade: Grade,
    /// The result in a few words.
    pub summary: String,
    pub notes: Vec<Note>,
}

/// Something that could be better.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Note {
    pub grade: Grade,
    pub title: String,
    pub locations: Vec<Location>,
    /// How often it occurs, including places not listed.
    pub count: usize,
    /// An excerpt with secrets masked and invisible characters written out.
    pub evidence: String,
    pub advice: String,
}

/// Roughly how many tokens it takes. Every agent counts a little differently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Weight {
    /// In every session, for names and descriptions.
    pub always: usize,
    /// When the longest of its skills is used, without further files.
    pub in_use: usize,
}

/// Two skills that are the same, or that an agent could mix up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Overlap {
    pub kind: OverlapKind,
    /// The part of the evaluated item. Written by whoever made it, like all names here.
    pub name: String,
    pub location: Location,
    pub with: Neighbour,
    /// How much of the text or the description is the same, in percent.
    pub likeness: u8,
    /// Words that both descriptions use, the most telling first.
    pub shared: Vec<String>,
    /// Whether one agent loads both. If not, there is nothing to do.
    pub same_agent: bool,
    /// What it means, and what to do about it.
    pub explanation: String,
}

/// The order is from most to least alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverlapKind {
    /// The text is the same.
    Copy,
    /// Most of the text is the same, as with another version.
    Version,
    /// Only the name is the same.
    Name,
    /// The descriptions fit the same requests.
    Purpose,
}

impl OverlapKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Copy => "same text",
            Self::Version => "similar text",
            Self::Name => "same name",
            Self::Purpose => "similar purpose",
        }
    }
}

/// An installed skill, command or subagent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Neighbour {
    pub name: String,
    pub kind: ItemKind,
    /// The [`Item::id`] and name of the item that it belongs to.
    pub item: String,
    pub item_name: String,
    pub agent: Option<Agent>,
    /// The file, with its full path.
    pub path: String,
}
