//! Hermes Agent.

use std::{collections::HashSet, path::Path};

use serde_json::Value;
use skillscanner_api::{Agent, ItemKind, Status};

use super::{Content, Discovery, Entry, Locations, Removal, Settings, is_plugin, name_of};
use crate::{
    components::{Components, Start, StartKind},
    finding::at,
    parse::{self, line_of},
    tree::read_file,
};

const AGENT: Option<Agent> = Some(Agent::Hermes);
const NOT_LOADED: [&str; 5] = [".archive", ".hub", ".curator_backups", ".locks", ".git"];

pub(super) fn hermes(locations: &Locations, out: &mut Discovery) {
    let root = &locations.hermes;
    let config = out.settings(&root.join("config.yaml"));
    let names = |pointer: &str| -> HashSet<String> {
        let list = config.as_ref().map_or(&Value::Null, |config| config.get(pointer));
        list.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect()
    };
    if let Some(config) = &config {
        out.settings_items(AGENT, config, |start| match start.kind {
            StartKind::Hook => (Status::Active, "in your settings; Hermes asks once before the first run".into()),
            _ => (Status::Active, "starts with Hermes".into()),
        });
    }

    skills(locations, &names("/skills/disabled"), &names("/skills/external_dirs"), out);
    plugins(root, &names("/plugins/enabled"), &names("/plugins/disabled"), out);
    for path in out.folders(&root.join("hooks"), true) {
        if path.join("handler.py").is_file() {
            let (name, kind, reason) = (name_of(&path), ItemKind::Hook, "loaded when the gateway starts");
            out.add(Entry {
                agent: AGENT,
                kind,
                name: &name,
                path: &path,
                status: Status::Active,
                reason,
                origin: None,
            });
        }
    }
    for path in out.folders(&root.join("desktop-plugins"), true) {
        if path.join("plugin.js").is_file() {
            let (name, kind, status) = (name_of(&path), ItemKind::Plugin, Status::Unknown);
            let reason = "switched on or off inside the Hermes app, which cannot be read here";
            out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
        }
    }
    if let Some(jobs) = out.settings(&root.join("cron/jobs.json")) {
        scheduled_jobs(&jobs, out);
    }
    let source = root.join("hermes-agent");
    // Downloads, programs and past conversations.
    for name in ["cache", "node", "tools", "sessions", "logs"] {
        out.claim(&root.join(name));
    }
    out.leftovers(AGENT, root, |dir| {
        if dir.starts_with(source.join("plugins")) {
            (Status::Bundled, "came with Hermes")
        } else if dir.starts_with(source.join("skills")) || dir.starts_with(source.join("optional-skills")) {
            (Status::Catalogue, "offered by Hermes")
        } else {
            (Status::Copy, "Hermes does not load this folder")
        }
    });
}

fn skills(locations: &Locations, disabled: &HashSet<String>, external: &HashSet<String>, out: &mut Discovery) {
    let root = locations.hermes.join("skills");
    // One `name:hash` per line.
    let manifest = read_file(&root.join(".bundled_manifest"), 1 << 20).map(|(data, _)| data).unwrap_or_default();
    let manifest = String::from_utf8_lossy(&manifest);
    let bundled: HashSet<_> = manifest.lines().filter_map(|line| line.split(':').next()).collect();
    let add = |out: &mut Discovery, path: &Path, reason: &str| {
        let name = name_of(path);
        let (status, reason) = if disabled.contains(&name) {
            (Status::Disabled, "switched off in config.yaml")
        } else if bundled.contains(name.as_str()) {
            (Status::Bundled, "came with Hermes")
        } else {
            (Status::Active, reason)
        };
        out.add(Entry { agent: AGENT, kind: ItemKind::Skill, name: &name, path, status, reason, origin: None });
    };
    for path in out.nested_skills(&root, &NOT_LOADED) {
        add(out, &path, "in your skills folder");
    }
    for dir in external {
        let dir = match dir.strip_prefix("~/") {
            Some(rest) => locations.home.join(rest),
            None => dir.into(),
        };
        for path in out.nested_skills(&dir, &NOT_LOADED) {
            add(out, &path, "in an extra skills folder from config.yaml");
        }
    }
}

fn plugins(root: &Path, enabled: &HashSet<String>, disabled: &HashSet<String>, out: &mut Discovery) {
    let mut paths = Vec::new();
    for dir in out.folders(&root.join("plugins"), true) {
        // Plugins may sit one level deeper, in a category folder.
        if is_plugin(&dir) {
            paths.push(dir)
        } else {
            paths.extend(out.folders(&dir, true).into_iter().filter(|d| is_plugin(d)))
        }
    }
    for path in paths {
        let folder = name_of(&path);
        let manifest = manifest(&path);
        let name = manifest["name"].as_str().unwrap_or(&folder);
        let listed = |names: &HashSet<String>| names.contains(name) || names.contains(&folder);
        let (status, reason) = if listed(disabled) {
            (Status::Disabled, "switched off in config.yaml")
        } else if listed(enabled) {
            (Status::Active, "switched on in config.yaml")
        } else if manifest["kind"] == "model-provider" || path.parent().is_some_and(|p| p.ends_with("model-providers"))
        {
            (Status::Active, "a model provider; Hermes loads it when it needs one")
        } else {
            (Status::Disabled, "not switched on in config.yaml")
        };
        out.add(Entry { agent: AGENT, kind: ItemKind::Plugin, name, path: &path, status, reason, origin: None });
    }
}

/// Problems with the manifest are reported by the scan.
fn manifest(plugin: &Path) -> Value {
    ["plugin.yaml", "plugin.yml"]
        .iter()
        .find_map(|name| {
            let (data, _) = read_file(&plugin.join(name), 1 << 20).ok()?;
            parse::yaml(std::str::from_utf8(&data).ok()?).ok()
        })
        .unwrap_or_default()
}

fn scheduled_jobs(settings: &Settings, out: &mut Discovery) {
    let list = settings.value.as_array().or_else(|| settings.get("/jobs").as_array());
    for (index, job) in list.into_iter().flatten().enumerate() {
        let name = job["name"].as_str().or(job["id"].as_str()).unwrap_or("job");
        let paused = job["enabled"] == Value::Bool(false);
        let (status, reason) =
            if paused { (Status::Disabled, "a paused scheduled job") } else { (Status::Active, "a scheduled job") };
        let start = Start {
            kind: StartKind::Background,
            name: name.to_owned(),
            command: job["script"].as_str().unwrap_or("ask the agent on a schedule").to_owned(),
            enabled: true,
            location: at("jobs.json", line_of(&settings.text, name)),
            index: (0, 0),
            place: Vec::new(),
            program: None,
        };
        let kind = ItemKind::Background;
        let entry = Entry { agent: AGENT, kind, name, path: &settings.path, status, reason, origin: None };
        let components = Components { starts: vec![start], ..Components::default() };
        let found = out.push(entry, Content::File(settings.path.clone()), components, &index.to_string());
        found.removal = Removal::No("Remove the job in Hermes.".into());
    }
}
