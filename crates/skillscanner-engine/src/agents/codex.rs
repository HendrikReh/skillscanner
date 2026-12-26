//! Codex, and the `.agents` folder it shares with other agents.

use std::{cmp::Ordering, path::Path};

use serde_json::{Value, json};
use skillscanner_api::{Agent, ItemKind, RemoteSource, Status, Upstream, Version};

use super::{Content, Discovery, Entry, Locations, Origin, Settings, Switch, at_commit, is_same, name_of};
use crate::{
    components::{Components, Start, StartKind},
    edit::{Change, Key},
    finding::at,
    git::checked,
    parse::line_of,
};

const AGENT: Option<Agent> = Some(Agent::Codex);

pub(super) fn codex(locations: &Locations, out: &mut Discovery) {
    let root = &locations.codex;
    let config = out.settings(&root.join("config.toml"));
    let empty = Value::Null;
    let config_value = config.as_ref().map_or(&empty, |config| &config.value);

    let hooks = out.settings(&root.join("hooks.json"));
    for settings in [&hooks, &config].into_iter().flatten() {
        out.settings_items(AGENT, settings, |start| match start.kind {
            StartKind::Hook => hook_status(settings, config_value, start),
            _ => (Status::Active, "starts with every session".into()),
        });
    }
    skills(root, config_value, out);
    plugins(root, config_value, out);
    for path in out.files(&root.join("prompts"), &["md"]) {
        let name = path.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
        let (kind, status, reason) = (ItemKind::Command, Status::Active, "in your prompts folder");
        out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
    }
    for dir in out.folders(&root.join("automations"), false) {
        automation(&dir.join("automation.toml"), out);
    }
    out.leftovers(AGENT, root, |dir| {
        if [".tmp", "vendor_imports"].iter().any(|name| dir.starts_with(root.join(name))) {
            (Status::Catalogue, "offered by a marketplace")
        } else if dir.starts_with(root.join("plugins/cache")) {
            (Status::Copy, "a cached version that is not in use")
        } else {
            (Status::Copy, "Codex does not load this folder")
        }
    });
}

/// Codex skips a hook until the user has approved it, and records approvals by position.
fn hook_status(settings: &Settings, config: &Value, start: &Start) -> (Status, String) {
    let state = &config["hooks"]["state"][&hook_key(settings, start)];
    if state["enabled"] == Value::Bool(false) {
        (Status::Disabled, "switched off".into())
    } else if state["trusted_hash"].is_string() {
        (Status::Active, "you approved it in Codex".into())
    } else {
        (Status::Unknown, "Codex runs it only after you approve it; no approval was found".into())
    }
}

fn hook_key(settings: &Settings, start: &Start) -> String {
    let mut event = String::new();
    for c in start.name.chars() {
        if c.is_uppercase() && !event.is_empty() {
            event.push('_');
        }
        event.extend(c.to_lowercase());
    }
    format!("{}:{event}:{}:{}", settings.path.display(), start.index.0, start.index.1)
}

/// Taking a hook out would move the others, and Codex would no longer know that they are approved.
pub(super) fn hook_switch(settings: &Settings, starts: &[Start]) -> Switch {
    let set = |start: &Start| {
        let key = hook_key(settings, start);
        let path = ["hooks", "state", &key, "enabled"].map(Key::from).to_vec();
        Change::Set { path, value: false.into() }
    };
    Switch { file: settings.path.with_file_name("config.toml"), changes: starts.iter().map(set).collect() }
}

fn skills(root: &Path, config: &Value, out: &mut Discovery) {
    let system = root.join("skills/.system");
    let bundled_off = config["skills"]["bundled"]["enabled"] == Value::Bool(false);
    for dir in out.nested_skills(&root.join("skills"), &[]) {
        let name = name_of(&dir);
        let bundled = dir.starts_with(&system);
        let (status, reason) = if is_switched_off(config, &name, &dir) || bundled && bundled_off {
            (Status::Disabled, "switched off in config.toml")
        } else if bundled {
            (Status::Bundled, "came with Codex")
        } else {
            (Status::Active, "in your skills folder")
        };
        let kind = ItemKind::Skill;
        let found = out.add(Entry { agent: AGENT, kind, name: &name, path: &dir, status, reason, origin: None });
        let path = vec!["skills".into(), "config".into(), Key::Index(usize::MAX)];
        let value = json!({ "path": dir.join("SKILL.md").to_string_lossy(), "enabled": false });
        found.switch = Some(Switch { file: root.join("config.toml"), changes: vec![Change::Insert { path, value }] });
    }
}

fn is_switched_off(config: &Value, name: &str, dir: &Path) -> bool {
    config["skills"]["config"].as_array().into_iter().flatten().any(|entry| {
        // Tested: Codex ignores an entry that names the folder and not the file in it.
        let path = entry["path"].as_str().map(Path::new).filter(|path| path.ends_with("SKILL.md"));
        let same = path.and_then(Path::parent).is_some_and(|path| is_same(path, dir));
        entry["enabled"] == Value::Bool(false) && (same || entry["name"] == name)
    })
}

/// `plugins/cache/<marketplace>/<plugin>/<version>`; one version per plugin is in use.
fn plugins(root: &Path, config: &Value, out: &mut Discovery) {
    for marketplace in out.folders(&root.join("plugins/cache"), false) {
        // Codex updates marketplaces by itself, but then `last_revision` in its settings stays as it was.
        let record = root.join(".tmp/marketplaces").join(name_of(&marketplace)).join(".codex-marketplace-install.json");
        let record = out.settings(&record);
        let current = record.as_ref().and_then(|record| record.get("/revision").as_str());
        for plugin in out.folders(&marketplace, false) {
            let versions = out.folders(&plugin, true);
            let Some(path) = versions.iter().max_by(|a, b| compare_versions(&name_of(a), &name_of(b))) else {
                continue;
            };
            let (name, marketplace) = (name_of(&plugin), name_of(&marketplace));
            let entry = &config["plugins"][format!("{name}@{marketplace}")];
            let remote = path.join(".codex-remote-plugin-install.json").is_file();
            let (status, reason) = if entry["enabled"] == Value::Bool(false) {
                (Status::Disabled, "switched off in config.toml")
            } else if entry.is_null() && !remote {
                (Status::Copy, "in the cache, but not installed")
            } else if marketplace == "openai-bundled" {
                (Status::Bundled, "came with Codex")
            } else if entry.is_null() {
                (Status::Active, "installed through your account")
            } else {
                (Status::Active, "installed and switched on")
            };
            let source = &config["marketplaces"][&marketplace];
            let revision = current.or(source["last_revision"].as_str());
            let origin = source["source"].as_str().map(|url| Origin {
                text: at_commit(url, revision),
                upstream: upstream(url, source["ref"].as_str(), revision, None, Some(&name)),
            });
            let kind = ItemKind::Plugin;
            let found = out.add(Entry { agent: AGENT, kind, name: &name, path, status, reason, origin });
            if !entry.is_null() {
                let key = format!("{name}@{marketplace}");
                found.switch = Switch::set(root.join("config.toml"), &["plugins", &key, "enabled"], false);
            }
            found.comes_back = true;
        }
    }
}

/// `None` if the address is not one that can be read, such as a local folder.
fn upstream(
    url: &str,
    reference: Option<&str>,
    commit: Option<&str>,
    folder: Option<&str>,
    plugin: Option<&str>,
) -> Option<Upstream> {
    let version = |reference: Option<&str>| {
        let (url, path) = (url.to_owned(), folder.map(str::to_owned));
        let source =
            checked(&RemoteSource { url, reference: reference.map(str::to_owned), path, git_auth_host: None }).ok()?;
        Some(Version { source, plugin: plugin.map(str::to_owned) })
    };
    Some(Upstream { newest: version(reference)?, installed: commit.and_then(|commit| version(Some(commit))) })
}

/// `local` wins, then the highest version.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let key = |version: &str| {
        let numbers = version.split(['.', '-', '+']).map(|part| part.parse::<u64>().unwrap_or(0));
        (version == "local", numbers.collect::<Vec<_>>())
    };
    key(a).cmp(&key(b)).then_with(|| a.cmp(b))
}

fn automation(path: &Path, out: &mut Discovery) {
    let Some(settings) = out.settings(path) else { return };
    let name = settings.get("/name").as_str().unwrap_or("automation").to_owned();
    let active = settings.get("/status").as_str() == Some("ACTIVE");
    let (status, reason) =
        if active { (Status::Active, "a scheduled task") } else { (Status::Disabled, "a paused scheduled task") };
    let schedule = settings.get("/rrule").as_str().unwrap_or("unknown schedule");
    let start = Start {
        kind: StartKind::Background,
        name: name.clone(),
        command: format!("ask the agent on a schedule ({schedule})"),
        enabled: true,
        location: at(&name_of(path), line_of(&settings.text, "rrule")),
        index: (0, 0),
        place: Vec::new(),
        program: None,
    };
    let entry = Entry { agent: AGENT, kind: ItemKind::Background, name: &name, path, status, reason, origin: None };
    let components = Components { starts: vec![start], ..Components::default() };
    out.push(entry, Content::File(path.to_owned()), components, "");
}

/// `~/.agents/skills` is read by Codex, Gemini CLI and Antigravity, but not by Claude Code.
pub(super) fn shared(locations: &Locations, out: &mut Discovery) {
    let agent = Some(Agent::Shared);
    let root = &locations.shared;
    let lock = out.settings(&root.join(".skill-lock.json"));
    let mut readers = Vec::new();
    if locations.codex.is_dir() {
        readers.push("Codex");
    }
    if locations.gemini.is_dir() {
        readers.push("Gemini CLI and Antigravity");
    }
    let (status, reason) = if readers.is_empty() {
        (Status::Unknown, "none of the known agents that read this folder is installed".to_owned())
    } else {
        (Status::Active, format!("read by {}", readers.join(", ")))
    };
    for dir in out.nested_skills(&root.join("skills"), &[]) {
        let name = name_of(&dir);
        let record = lock.as_ref().map_or(&Value::Null, |lock| &lock.value["skills"][&name]);
        let commit = record["commit"].as_str();
        let origin = record["sourceUrl"].as_str().or(record["source"].as_str()).map(|url| Origin {
            text: at_commit(url, commit),
            upstream: record["skillPath"].as_str().and_then(|path| {
                let folder = path.strip_suffix("SKILL.md")?;
                upstream(url, record["ref"].as_str(), commit, Some(folder), None)
            }),
        });
        out.add(Entry { agent, kind: ItemKind::Skill, name: &name, path: &dir, status, reason: &reason, origin });
    }
    out.leftovers(agent, root, |_| (Status::Copy, "agents only read the skills folder"));
}

#[cfg(test)]
mod tests {
    use super::compare_versions;

    #[test]
    fn codex_uses_local_or_the_highest_version() {
        let newest = |versions: [&'static str; 3]| versions.into_iter().max_by(|a, b| compare_versions(a, b));
        assert_eq!(newest(["1.9.0", "1.10.0", "1.2.0"]), Some("1.10.0"));
        assert_eq!(newest(["9.0.0", "local", "1.0.0"]), Some("local"));
    }
}
