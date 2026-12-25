//! Gemini CLI and Antigravity, which share `~/.gemini`.

use serde_json::Value;
use skillscanner_api::{Agent, ItemKind, Status};

use super::{
    Content, Discovery, Entry, Locations, Switch, files, folders, is_plugin, manifest_flag, name_of, nested_skills,
};

const AGENT: Option<Agent> = Some(Agent::Antigravity);

pub(super) fn gemini(locations: &Locations, out: &mut Discovery) {
    cli(locations, out);
    let root = &locations.gemini;
    let personal = root.join("config");
    let config = out.settings(&personal.join("config.json"));
    let switch = |kind: &str, name: &str| config.as_ref()?.value.get(kind)?.get(name)?.get("enabled")?.as_bool();

    if let Some(config) = &config {
        out.settings_items(AGENT, config, |_| (Status::Active, "in your user settings".into()));
    }
    for name in ["hooks.json", "mcp_config.json"] {
        if let Some(settings) = out.settings(&personal.join(name)) {
            out.settings_items(AGENT, &settings, |_| (Status::Active, "in your user settings".into()));
        }
    }
    // These files can point anywhere, and their format is not documented well enough to follow.
    for name in ["skills.json", "plugins.json", "agents.json", "rules.json"] {
        let path = personal.join(name);
        if path.is_file() {
            out.problem(&path, "can load items from other folders; those were not looked up");
        }
    }

    let builtin = root.join("antigravity/builtin");
    for (dir, status, reason) in [
        (personal.join("skills"), Status::Active, "in your skills folder"),
        (root.join("antigravity-cli/skills"), Status::Active, "read by the Antigravity CLI"),
        (root.join("antigravity/skills"), Status::Active, "read by the Antigravity IDE"),
        (builtin.join("skills"), Status::Bundled, "came with Antigravity"),
    ] {
        for path in nested_skills(&dir, &[]) {
            let (name, kind) = (name_of(&path), ItemKind::Skill);
            out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
        }
    }
    for (dir, on, reason) in [
        (personal.join("plugins"), Status::Active, "installed; plugins are on by default"),
        (builtin.join("plugins"), Status::Bundled, "came with Antigravity"),
    ] {
        for path in folders(&dir, true).into_iter().filter(|dir| is_plugin(dir)) {
            let name = name_of(&path);
            let disabled = || {
                let manifests = [".antigravity-plugin/plugin.json", "plugin.json", ".gemini-plugin/plugin.json"];
                manifests.iter().find_map(|manifest| manifest_flag(&path, manifest, "disabled"))
            };
            let enabled = switch("plugins", &name).or_else(|| disabled().map(|disabled| !disabled));
            let (status, reason) =
                if enabled == Some(false) { (Status::Disabled, "switched off") } else { (on, reason) };
            let kind = ItemKind::Plugin;
            let found = out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
            found.switch = Switch::set(personal.join("config.json"), &["plugins", &name, "enabled"], false);
        }
    }
    for path in folders(&personal.join("sidecars"), true) {
        if path.join("sidecar.json").is_file() {
            let name = name_of(&path);
            let (status, reason) = if switch("sidecars", &name) == Some(true) {
                (Status::Active, "switched on; the app starts it")
            } else {
                (Status::Disabled, "not switched on")
            };
            let kind = ItemKind::Background;
            let found = out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
            found.switch = Switch::set(personal.join("config.json"), &["sidecars", &name, "enabled"], false);
        }
    }
    // Past conversations. They are private, large and not a place to install items.
    for name in ["antigravity/brain", "antigravity/conversations", "tmp", "history"] {
        out.claim(&root.join(name));
    }
    out.leftovers(AGENT, root, |_| (Status::Copy, "Antigravity and Gemini CLI do not load this folder"));
}

fn cli(locations: &Locations, out: &mut Discovery) {
    let agent = Some(Agent::Gemini);
    let root = &locations.gemini;
    if let Some(settings) = out.settings(&root.join("settings.json")) {
        out.settings_items(agent, &settings, |_| (Status::Active, "in your user settings".into()));
    }
    let enablement = out.settings(&root.join("extensions/extension-enablement.json"));
    for path in folders(&root.join("extensions"), true) {
        if !path.join("gemini-extension.json").is_file() {
            continue;
        }
        let name = name_of(&path);
        let overrides = enablement.as_ref().map_or(&Value::Null, |e| &e.value[&name]["overrides"]);
        let excluded = |rule: &Value| rule.as_str().is_some_and(|rule| rule.starts_with('!'));
        let (status, reason) = if overrides.as_array().is_some_and(|rules| rules.iter().any(excluded)) {
            (Status::Unknown, "switched off for some folders")
        } else {
            (Status::Active, "an installed extension")
        };
        let kind = ItemKind::Plugin;
        out.add(Entry { agent, kind, name: &name, path: &path, status, reason, origin: None });
    }
    for path in nested_skills(&root.join("skills"), &[]) {
        let (name, kind, status) = (name_of(&path), ItemKind::Skill, Status::Active);
        let reason = "read by Gemini CLI and the Antigravity CLI";
        out.add(Entry { agent, kind, name: &name, path: &path, status, reason, origin: None });
    }
    for path in files(&root.join("commands"), &["toml"]) {
        let name = name_of(&path.with_extension(""));
        let (kind, status, reason) = (ItemKind::Command, Status::Active, "in your commands folder");
        let entry = Entry { agent, kind, name: &name, path: &path, status, reason, origin: None };
        out.push(entry, Content::File(path.clone()), Default::default(), "");
    }
}
