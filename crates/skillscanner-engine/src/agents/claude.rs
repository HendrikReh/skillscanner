//! Claude Code and Claude Desktop.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use serde_json::Value;
use skillscanner_api::{Agent, ItemKind, RemoteSource, Status, Upstream, Version};

use super::{
    Content, Discovery, Entry, Locations, Origin, Settings, at_commit, files, folders, is_plugin, manifest_flag,
    name_of,
};
use crate::{
    components::{Components, StartKind},
    git::checked,
    marketplace::{MARKETPLACES, Offer, Place, offers},
};

const AGENT: Option<Agent> = Some(Agent::Claude);
const MANIFEST: &str = ".claude-plugin/plugin.json";

pub(super) fn code(locations: &Locations, out: &mut Discovery) {
    let root = &locations.claude;
    let settings = out.settings(&root.join("settings.json"));
    let off = |pointer: &str| settings.as_ref().and_then(|s| s.flag(pointer)) == Some(true);
    let hooks_off = off("/disableAllHooks");
    let enabled = |key: &str| {
        let plugins = settings.as_ref()?.value.get("enabledPlugins")?;
        plugins.get(key)?.as_bool()
    };

    if let Some(settings) = &settings {
        out.settings_items(AGENT, settings, |start| {
            if hooks_off && start.kind == StartKind::Hook {
                (Status::Disabled, "all hooks are switched off".into())
            } else {
                (Status::Active, "in your user settings".into())
            }
        });
    }
    state(&locations.claude_state, out);

    // Skills. Only folders directly below `skills` count, and one of them can be a whole plugin.
    for dir in folders(&root.join("skills"), true) {
        let name = name_of(&dir);
        let kind = if dir.join(MANIFEST).is_file() {
            ItemKind::Plugin
        } else if dir.join("SKILL.md").is_file() {
            ItemKind::Skill
        } else {
            continue;
        };
        let overridden = settings.as_ref().map(|s| &s.value["skillOverrides"][&name]);
        let on = if kind == ItemKind::Plugin {
            enabled(&format!("{name}@skills-dir")).or_else(|| manifest_flag(&dir, MANIFEST, "defaultEnabled"))
        } else {
            Some(overridden.and_then(Value::as_str) != Some("off"))
        };
        let (status, reason) = match on {
            Some(false) => (Status::Disabled, "switched off"),
            _ if kind == ItemKind::Plugin => (Status::Active, "a plugin in your skills folder"),
            _ => (Status::Active, "in your skills folder"),
        };
        out.add(Entry { agent: AGENT, kind, name: &name, path: &dir, status, reason, origin: None });
    }
    for (folder, kind) in [("commands", ItemKind::Command), ("agents", ItemKind::Subagent)] {
        for path in files(&root.join(folder), &["md"]) {
            let name = path.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
            let reason = "in your user folder";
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

    installed_plugins(root, &enabled, out);
    for dir in folders(&root.join("plugins/synced"), true).into_iter().filter(|dir| is_plugin(dir)) {
        let name = name_of(&dir);
        let on = enabled(&format!("{name}@synced")).or_else(|| manifest_flag(&dir, MANIFEST, "defaultEnabled"));
        let (status, reason) = match on {
            Some(false) => (Status::Disabled, "switched off"),
            _ => (Status::Active, "synced from your claude.ai account"),
        };
        out.add(Entry { agent: AGENT, kind: ItemKind::Plugin, name: &name, path: &dir, status, reason, origin: None });
    }
    out.leftovers(AGENT, root, |dir| {
        if dir.starts_with(root.join("plugins/marketplaces")) {
            (Status::Catalogue, "offered by a marketplace")
        } else if dir.starts_with(root.join("plugins/cache")) {
            (Status::Copy, "a cached version that is not installed")
        } else if dir.starts_with(root.join("skills")) {
            (Status::Copy, "too deep in the skills folder to be loaded")
        } else {
            (Status::Copy, "Claude Code does not load this folder")
        }
    });
}

fn installed_plugins(root: &Path, enabled: &dyn Fn(&str) -> Option<bool>, out: &mut Discovery) {
    let Some(installed) = out.settings(&root.join("plugins/installed_plugins.json")) else { return };
    let marketplaces = out.settings(&root.join("plugins/known_marketplaces.json"));
    let mut all_offers: HashMap<&str, Vec<Offer>> = HashMap::new();
    for (key, installs) in installed.get("/plugins").as_object().into_iter().flatten() {
        let (name, marketplace) = key.rsplit_once('@').unwrap_or((key, ""));
        let known = marketplaces.as_ref().map_or(&Value::Null, |m| &m.value[marketplace]);
        let source = ["repo", "url", "path"].iter().find_map(|field| known["source"][*field].as_str());
        // The marketplace can add hooks and servers that are not in the plugin's own folder.
        let offers = all_offers.entry(marketplace).or_insert_with(|| {
            let folder = known["installLocation"].as_str().map(PathBuf::from);
            let folder = folder.unwrap_or_else(|| root.join("plugins/marketplaces").join(marketplace));
            let file = if folder.is_file() { folder } else { folder.join(MARKETPLACES[0]) };
            let settings = out.settings(&file);
            settings.map(|s| offers("", &s.path.to_string_lossy(), &s.text, &s.value)).unwrap_or_default()
        });
        let offer = offers.iter().find(|offer| offer.name == name);
        let offered_on = || offer.and_then(|offer| offer.value["defaultEnabled"].as_bool());
        for install in installs.as_array().into_iter().flatten() {
            let Some(path) = install["installPath"].as_str().map(Path::new) else { continue };
            if !path.is_dir() {
                out.problem(path, format!("the plugin {name} is recorded as installed, but its folder is missing"));
                continue;
            }
            let project = install["projectPath"].as_str().map(Path::new);
            let on = match project {
                Some(project) => project_enables(project, key, out).or_else(|| enabled(key)),
                None => enabled(key)
                    .or_else(offered_on)
                    .or_else(|| manifest_flag(path, MANIFEST, "defaultEnabled"))
                    .or(Some(true)),
            };
            let (status, reason) = match (on, project) {
                (Some(true), None) => (Status::Active, "installed and switched on".to_owned()),
                (Some(true), Some(project)) => (Status::Active, format!("switched on in {}", project.display())),
                (_, None) => (Status::Disabled, "installed, but switched off".to_owned()),
                (_, Some(project)) => {
                    (Status::Disabled, format!("installed for {}, but switched off", project.display()))
                }
            };
            let commit = install["gitCommitSha"].as_str();
            let origin = source.map(|source| Origin {
                text: at_commit(source, commit),
                upstream: upstream(&known["source"], name, offer, commit),
            });
            let entry = Entry { agent: AGENT, kind: ItemKind::Plugin, name, path, status, reason: &reason, origin };
            let settings = offer.map(|offer| Components::of_offer(&offer.file.0, &offer.file.1, &offer.value));
            out.push(entry, Content::Dir(path.to_owned()), settings.unwrap_or_default(), key);
        }
    }
}

fn upstream(marketplace: &Value, name: &str, offer: Option<&Offer>, commit: Option<&str>) -> Option<Upstream> {
    let url = match marketplace["repo"].as_str() {
        Some(repository) => format!("https://github.com/{repository}"),
        None => marketplace["url"].as_str()?.to_owned(),
    };
    let reference = marketplace["ref"].as_str().map(str::to_owned);
    let source = checked(&RemoteSource { url, reference, path: None }).ok()?;
    let installed = commit.map(str::to_owned).and_then(|commit| match offer.map(|offer| &offer.place) {
        // The commit then belongs to the plugin's own repository.
        Some(Place::Elsewhere(_, own)) => {
            Some(Version { source: RemoteSource { reference: Some(commit), ..own.clone()? }, plugin: None })
        }
        _ => Some(Version {
            source: RemoteSource { reference: Some(commit), ..source.clone() },
            plugin: Some(name.to_owned()),
        }),
    });
    Some(Upstream { newest: Version { source, plugin: Some(name.to_owned()) }, installed })
}

fn project_enables(project: &Path, key: &str, out: &mut Discovery) -> Option<bool> {
    ["settings.local.json", "settings.json"].iter().find_map(|name| {
        let settings = out.settings(&project.join(".claude").join(name))?;
        settings.value.get("enabledPlugins")?.get(key)?.as_bool()
    })
}

/// `~/.claude.json` holds MCP servers for the user and for single projects.
fn state(path: &Path, out: &mut Discovery) {
    let Some(mut state) = out.settings(path) else { return };
    let projects = state.value.as_object_mut().and_then(|map| map.remove("projects"));
    out.settings_items(AGENT, &state, |_| (Status::Active, "starts in every project".into()));
    for (project, value) in projects.as_ref().and_then(Value::as_object).into_iter().flatten() {
        let settings = Settings { path: path.to_owned(), text: state.text.clone(), value: value.clone() };
        out.settings_items(AGENT, &settings, |_| (Status::Active, format!("starts in {project}")));
    }
}

pub(super) fn desktop(locations: &Locations, out: &mut Discovery) {
    let agent = Some(Agent::ClaudeDesktop);
    let root = &locations.claude_desktop;
    if let Some(settings) = out.settings(&root.join("claude_desktop_config.json")) {
        out.settings_items(agent, &settings, |_| (Status::Active, "starts with the app".into()));
    }
    for dir in folders(&root.join("Claude Extensions"), false) {
        let name = name_of(&dir);
        let settings = out.settings(&root.join("Claude Extensions Settings").join(format!("{name}.json")));
        let (status, reason) = match settings.and_then(|settings| settings.flag("/isEnabled")) {
            Some(true) => (Status::Active, "installed and switched on"),
            Some(false) => (Status::Disabled, "installed, but switched off"),
            None => (Status::Unknown, "the app has no setting for it"),
        };
        out.add(Entry { agent, kind: ItemKind::Extension, name: &name, path: &dir, status, reason, origin: None });
    }
    let sessions = root.join("local-agent-mode-sessions");
    out.leftovers(agent, &sessions, |dir| {
        if dir.components().any(|part| part.as_os_str() == "marketplaces") {
            (Status::Catalogue, "offered by a marketplace")
        } else {
            (Status::Unknown, "the app manages this folder; its rules are not documented")
        }
    });
}
