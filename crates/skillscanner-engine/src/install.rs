//! Where a skill or plugin has to be so that an agent loads it.

use std::path::PathBuf;

use skillscanner_api::{Agent, ItemKind};

use crate::{agents::Locations, tree::Tree};

const MANIFEST: &str = ".claude-plugin/plugin.json";

/// Agents that load a folder with these contents from their skills folder. Other plugins need the
/// agent's own installer, which fetches them again.
pub(crate) fn agents(kind: ItemKind, tree: &Tree) -> Vec<Agent> {
    let has = |name: &str| tree.file(name).is_some();
    if kind == ItemKind::Folder {
        Vec::new()
    } else if has(MANIFEST) {
        vec![Agent::Claude]
    } else if has("SKILL.md") {
        vec![Agent::Claude, Agent::Codex, Agent::Shared, Agent::Gemini, Agent::Antigravity, Agent::Hermes]
    } else {
        Vec::new()
    }
}

/// The folder of the agent, and the one for its skills.
pub(crate) fn folders(locations: &Locations, agent: Agent) -> Option<(PathBuf, PathBuf)> {
    let (root, skills) = match agent {
        Agent::Claude => (&locations.claude, "skills"),
        Agent::Codex => (&locations.codex, "skills"),
        Agent::Shared => (&locations.shared, "skills"),
        Agent::Gemini => (&locations.gemini, "skills"),
        Agent::Antigravity => (&locations.gemini, "config/skills"),
        Agent::Hermes => (&locations.hermes, "skills"),
        Agent::ClaudeDesktop | Agent::Editor => return None,
    };
    Some((root.clone(), root.join(skills)))
}

/// The name of the new folder. It comes from a stranger.
pub(crate) fn folder_name(name: &str) -> Result<&str, String> {
    let is_plain = |c: char| c.is_alphanumeric() || "-_. ".contains(c);
    if name.is_empty() || name.len() > 100 || name.starts_with(['.', ' ', '-']) || !name.chars().all(is_plain) {
        return Err("The name of its folder has unusual characters, so it is not installed.".into());
    }
    Ok(name)
}

/// What a person should know before they install it.
pub(crate) fn describe(tree: &Tree) -> String {
    let count = tree.files.len() + tree.links.len();
    format!("{count} {}, exactly as checked", if count == 1 { "file" } else { "files" })
}
