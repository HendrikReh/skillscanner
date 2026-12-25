//! How good skills are, and how they get along. Reads the same files as a scan and runs nothing.

mod overlap;
mod quality;
#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::Value;
use skillscanner_api::{Gap, Item, ItemEvaluation, ItemKind, Location, Weight};

use crate::{
    analyse::readable,
    finding::at,
    parse::{self, line_of},
    tree::Tree,
};
pub(crate) use overlap::Installed;
pub(crate) use quality::is_license;

/// A skill, command or subagent in an item. The word for all of them is "skill" where it does not
/// matter.
pub(crate) struct Entry {
    pub kind: ItemKind,
    /// The name in its header, or that of its folder or file.
    pub name: String,
    /// What the folder or file is called, if that can be known.
    pub own_folder: Option<String>,
    /// The file, seen from the item.
    pub path: String,
    /// Empty or ends with `/`.
    pub folder: String,
    pub header: Header,
    pub text: String,
    /// Where the text after the header begins.
    pub body: usize,
}

pub(crate) enum Header {
    Missing,
    /// With the reason.
    Broken(String),
    Fields(Value),
}

/// Claude Code cuts the rest.
const MAX_LISTED: usize = 1_536;

impl Entry {
    fn field(&self, key: &str) -> &str {
        match &self.header {
            Header::Fields(fields) => fields[key].as_str().unwrap_or_default().trim(),
            _ => "",
        }
    }

    /// Whether the agent may use it by its own choice.
    fn is_offered(&self) -> bool {
        !matches!(&self.header, Header::Fields(fields) if fields["disable-model-invocation"] == true)
    }

    fn place(&self, key: &str) -> Location {
        let header = &self.text[..self.body];
        at(&self.path, line_of(header, &format!("{key}:")).or(Some(1)))
    }

    /// What the agent reads when it looks for a skill.
    fn listing(&self) -> String {
        let more = self.field("when_to_use");
        let whole = format!("{} {more}", self.field("description"));
        whole.trim().chars().take(MAX_LISTED).collect()
    }
}

/// What an agent reads about a skill before it opens it.
pub(crate) fn listing(item: &Item, tree: &Tree) -> String {
    entries(item, tree).iter().find(|entry| entry.folder.is_empty()).map(Entry::listing).unwrap_or_default()
}

/// All skills, commands and subagents of an item.
pub(crate) fn entries(item: &Item, tree: &Tree) -> Vec<Entry> {
    // A repository or an archive can be called anything, and the folder of a plugin is often its version.
    let is_named = item.path != "." && !is_archive(&item.path) && item.kind != ItemKind::Plugin;
    let whole = item.path.trim_end_matches('/').rsplit('/').next().filter(|_| is_named);
    let mut out = Vec::new();
    for (file, text) in readable(tree) {
        let (folder, name) = match file.path.rsplit_once('/') {
            Some((folder, name)) => (format!("{folder}/"), name),
            None => (String::new(), file.path.as_str()),
        };
        let is_noise =
            folder.split('/').any(|part| ["node_modules", ".git", "tests", "test", "fixtures"].contains(&part));
        let is_page = name.to_lowercase().ends_with(".md") && !name.eq_ignore_ascii_case("README.md");
        if is_noise || !is_page {
            continue;
        }
        let below = |names: [&str; 2]| names.iter().any(|name| folder.starts_with(name));
        let kind = if name.eq_ignore_ascii_case("SKILL.md") {
            ItemKind::Skill
        } else if item.kind == ItemKind::Command || below(["commands/", ".claude/commands/"]) {
            ItemKind::Command
        } else if item.kind == ItemKind::Subagent || below(["agents/", ".claude/agents/"]) {
            ItemKind::Subagent
        } else {
            continue;
        };
        let own_folder = match (kind, folder.trim_end_matches('/').rsplit('/').next()) {
            (ItemKind::Skill, Some("") | None) => whole.map(str::to_owned),
            (ItemKind::Skill, Some(folder)) => Some(folder.to_owned()),
            _ => name.rsplit_once('.').map(|(name, _)| name.to_owned()),
        };
        out.push(entry(kind, own_folder, file.path.clone(), folder, text, &item.name));
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn is_archive(path: &str) -> bool {
    let extension = path.rsplit('.').next().unwrap_or_default().to_lowercase();
    ["zip", "skill", "plugin", "mcpb", "dxt", "md"].contains(&extension.as_str())
}

fn entry(
    kind: ItemKind,
    own_folder: Option<String>,
    path: String,
    folder: String,
    text: Cow<str>,
    item: &str,
) -> Entry {
    let (header, body) = match parse::front_matter(&text) {
        None => (Header::Missing, 0),
        Some((header, body)) => match parse::yaml(header) {
            Ok(fields @ Value::Object(_)) => (Header::Fields(fields), body),
            Ok(_) => (Header::Broken("it has no fields".into()), body),
            Err(reason) => (Header::Broken(reason), body),
        },
    };
    let mut entry =
        Entry { kind, name: String::new(), own_folder, path, folder, header, text: text.into_owned(), body };
    // A command is called like its file.
    let named = if kind == ItemKind::Command { "" } else { entry.field("name") };
    entry.name =
        if named.is_empty() { entry.own_folder.as_deref().unwrap_or(item).to_owned() } else { named.to_owned() };
    entry
}

/// `license`: a file in the folder or repository around the item. `None` if there is nothing to
/// evaluate, or if the user has stopped it.
pub(crate) fn evaluate(
    item: Item,
    tree: &Tree,
    license: Option<&str>,
    installed: &Installed,
    cancel: &AtomicBool,
) -> Option<ItemEvaluation> {
    let entries = entries(&item, tree);
    if entries.is_empty() {
        return None;
    }
    let weight = Weight {
        always: entries.iter().filter(|entry| entry.is_offered()).map(|e| tokens(&e.name) + tokens(&e.listing())).sum(),
        in_use: entries.iter().map(|entry| tokens(&entry.text[entry.body..])).max().unwrap_or_default(),
    };
    let quality = quality::check(&item, tree, &entries, license, weight, cancel);
    let (overlaps, more_overlaps) = installed.overlaps(&item, &entries, cancel);
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let gaps: Vec<Gap> = tree.gaps.iter().chain(&tree.stopped).cloned().collect();
    Some(ItemEvaluation { item, quality, weight, overlaps, more_overlaps, gaps })
}

/// English text and code have about four characters for each token.
fn tokens(text: &str) -> usize {
    text.chars().count().div_ceil(4)
}
