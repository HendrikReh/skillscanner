//! Claude Code and Claude Desktop.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use serde_json::Value;
use skillscanner_api::{Agent, ItemKind, RemoteSource, Status, Upstream, Version};

use super::{
    Content, Discovery, Entry, Found, Locations, Origin, Settings, Switch, at_commit, below, is_plugin, manifest_flag,
    name_of,
};
use crate::{
    components::{Components, StartKind},
    git::checked,
    marketplace::{MARKETPLACES, Offer, Place, offers},
    parse,
    tree::read_file,
};

const AGENT: Option<Agent> = Some(Agent::Claude);
const MANIFEST: &str = ".claude-plugin/plugin.json";

pub(super) fn code(locations: &Locations, out: &mut Discovery) {
    let root = &locations.claude;
    let file = root.join("settings.json");
    let settings = out.settings(&file);
    let plugin_switch = |key: &str| Switch::set(file.clone(), &["enabledPlugins", key], false);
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
    for dir in out.folders(&root.join("skills"), true) {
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
        let found = out.add(Entry { agent: AGENT, kind, name: &name, path: &dir, status, reason, origin: None });
        found.switch = match kind {
            ItemKind::Plugin => plugin_switch(&format!("{name}@skills-dir")),
            _ => Switch::set(file.clone(), &["skillOverrides", &name], "off"),
        };
    }
    for (folder, kind) in [("commands", ItemKind::Command), ("agents", ItemKind::Subagent)] {
        for path in out.files(&root.join(folder), &["md"]) {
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
    for dir in out.folders(&root.join("plugins/synced"), true).into_iter().filter(|dir| is_plugin(dir)) {
        let name = name_of(&dir);
        let key = format!("{name}@synced");
        let on = enabled(&key).or_else(|| manifest_flag(&dir, MANIFEST, "defaultEnabled"));
        let (status, reason) = match on {
            Some(false) => (Status::Disabled, "switched off"),
            _ => (Status::Active, "synced from your claude.ai account"),
        };
        let kind = ItemKind::Plugin;
        let found = out.add(Entry { agent: AGENT, kind, name: &name, path: &dir, status, reason, origin: None });
        found.switch = plugin_switch(&key);
        found.comes_back = true;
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
            if !path.is_dir() {
                // One that is switched off is not missed, for example after a quarantine.
                if status.is_default() {
                    out.problem(path, format!("the plugin {name} is recorded as installed, but its folder is missing"));
                }
                continue;
            }
            let commit = install["gitCommitSha"].as_str();
            let origin = source.map(|source| Origin {
                text: at_commit(source, commit),
                upstream: upstream(&known["source"], name, offer, commit),
            });
            let entry = Entry { agent: AGENT, kind: ItemKind::Plugin, name, path, status, reason: &reason, origin };
            let settings = offer.map(|offer| Components::of_offer(&offer.file.0, &offer.file.1, &offer.value));
            let found = out.push(entry, Content::Dir(path.to_owned()), settings.unwrap_or_default(), key);
            // The local settings of a project win over all others.
            let file = match project {
                Some(project) => project.join(".claude/settings.local.json"),
                None => root.join("settings.json"),
            };
            found.switch = Switch::set(file, &["enabledPlugins", key], false);
            // Tested: Claude Code installs an enabled plugin again if only its folder is gone.
            found.comes_back = true;
        }
    }
}

fn upstream(marketplace: &Value, name: &str, offer: Option<&Offer>, commit: Option<&str>) -> Option<Upstream> {
    let url = match marketplace["repo"].as_str() {
        Some(repository) => format!("https://github.com/{repository}"),
        None => marketplace["url"].as_str()?.to_owned(),
    };
    let reference = marketplace["ref"].as_str().map(str::to_owned);
    let source = checked(&RemoteSource { url, reference, path: None, git_auth_host: None }).ok()?;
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
        let place = vec!["projects".into(), project.as_str().into()];
        let settings = Settings { path: path.to_owned(), text: state.text.clone(), value: value.clone(), place };
        out.settings_items(AGENT, &settings, |_| (Status::Active, format!("starts in {project}")));
    }
}

/// Everything that Claude Code may load when someone uses this skill or command. If there are
/// several, it is not known which one it takes. The rules are findings 15 to 17 in
/// `docs/agent-behaviour.md`.
pub(crate) fn used(locations: &Locations, name: &str, project: Option<PathBuf>, cancel: &AtomicBool) -> Discovery {
    let mut out = Discovery::default();
    code(locations, &mut out);
    let (prefix, short) = name.rsplit_once(':').map_or((None, name), |(prefix, short)| (Some(prefix), short));
    let mut searched = 0;
    let mut is_used = |found: &Found| match found.item.kind {
        ItemKind::Plugin => match prefix {
            Some(prefix) => is_plugin_named(found, prefix.split(':').next().unwrap_or(prefix)),
            // Without the name of the plugin, only the name in the header counts.
            None => {
                let mut has = false;
                below(Path::new(&found.item.path), cancel, &mut searched, |dir| {
                    has |= dir.join("SKILL.md").is_file() && is_header_name(dir, name) != Some(false);
                });
                has
            }
        },
        ItemKind::Command => is_command(&locations.claude.join("commands"), found, name),
        ItemKind::Skill => is_skill(found, name) != Some(false),
        _ => false,
    };
    out.found.retain(|found| !matches!(found.item.status, Status::Copy | Status::Catalogue) && is_used(found));
    // Tested: a skill of the user comes before one deeper in the project.
    let is_settled = out.found.iter().any(|found| {
        found.item.kind == ItemKind::Skill && found.item.status.is_default() && is_skill(found, name) == Some(true)
    });

    // Projects can bring their own, also in the folders above.
    for root in project.iter().flat_map(|project| project.ancestors()).filter(|root| *root != locations.home) {
        let first = out.found.len();
        in_project(root, &mut out);
        let mut index = 0;
        out.found.retain(|found| {
            index += 1;
            let commands = root.join(".claude/commands");
            index <= first
                || match found.item.kind {
                    ItemKind::Command => is_command(&commands, found, name),
                    _ => is_used(found),
                }
        });
    }
    // Once Claude Code has read a file in a folder below, it knows the skills there. If the name is
    // taken already, it puts the folder in front.
    if let Some(project) = project.filter(|_| !is_settled) {
        let mut roots = Vec::new();
        // That would take long, and the system would ask the user about photos and other private data.
        let is_home = locations.home.starts_with(&project);
        let is_complete = !is_home
            && below(&project, cancel, &mut searched, |dir| {
                // Any part of this path can be a link.
                if dir.join(".claude/skills").is_dir() {
                    roots.push(dir.to_owned());
                }
            });
        if !is_complete {
            out.not_searched.push(project.to_string_lossy().into_owned());
        }
        for root in roots {
            let first = out.found.len();
            in_project(&root, &mut out);
            let mut index = 0;
            out.found.retain(|found| {
                index += 1;
                index <= first || found.item.kind == ItemKind::Skill && is_skill(found, short) != Some(false)
            });
        }
        let mut seen = HashSet::new();
        out.found.retain(|found| seen.insert(found.item.path.clone()));
    }
    // The desktop app hands some plugins to Claude Code itself.
    if let Some(prefix) = prefix.filter(|_| out.found.is_empty()) {
        let mut app = Discovery::default();
        desktop(locations, &mut app);
        app.found.retain(|found| found.item.kind == ItemKind::Plugin && is_plugin_named(found, prefix));
        out.found.extend(app.found);
    }
    out
}

fn in_project(root: &Path, out: &mut Discovery) {
    let (status, reason) = (Status::Active, "in the project");
    for path in out.folders(&root.join(".claude/skills"), true) {
        let kind = if path.join(MANIFEST).is_file() { ItemKind::Plugin } else { ItemKind::Skill };
        let name = name_of(&path);
        out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
    }
    for path in out.files(&root.join(".claude/commands"), &["md"]) {
        let name = name_of(&path.with_extension(""));
        let kind = ItemKind::Command;
        out.add(Entry { agent: AGENT, kind, name: &name, path: &path, status, reason, origin: None });
    }
}

/// The name in its manifest counts, which can be another one than in the marketplace.
fn is_plugin_named(found: &Found, name: &str) -> bool {
    let manifest = || {
        let (data, _) = read_file(&Path::new(&found.item.path).join(MANIFEST).canonicalize().ok()?, 8 << 20).ok()?;
        let manifest = parse::json(std::str::from_utf8(&data).ok()?).ok()?;
        Some(manifest["name"].as_str()?.trim() == name)
    };
    found.item.name == name || manifest() == Some(true)
}

/// `folder:name` for a file in a folder below.
fn is_command(root: &Path, found: &Found, name: &str) -> bool {
    let path = Path::new(&found.item.path).with_extension("");
    let parts = path.strip_prefix(root).ok().map(|path| path.iter().map(|part| part.to_string_lossy()));
    parts.is_some_and(|parts| parts.collect::<Vec<_>>().join(":") == name)
}

/// A skill can be used with the name of its folder and with the one in its header.
fn is_skill(found: &Found, name: &str) -> Option<bool> {
    if found.item.name == name { Some(true) } else { is_header_name(Path::new(&found.item.path), name) }
}

/// `None` if the header cannot be read, so that any name is possible.
fn is_header_name(folder: &Path, name: &str) -> Option<bool> {
    /// Reading more than this as YAML would take too long.
    const MAX_HEADER_BYTES: usize = 64 << 10;
    let Ok(path) = folder.join("SKILL.md").canonicalize() else { return Some(false) };
    let (data, _) = read_file(&path, 8 << 20).ok()?;
    let text = String::from_utf8_lossy(&data);
    let Some((header, _)) = parse::front_matter(&text) else { return Some(false) };
    let plain = |line: &str| {
        let value = line.trim_start().strip_prefix("name:")?.trim();
        Some(value.trim_matches(['"', '\'']).trim().to_owned())
    };
    let mut names: Vec<_> = header.lines().filter_map(plain).collect();
    let value = (header.len() <= MAX_HEADER_BYTES).then(|| parse::yaml(header).ok()).flatten();
    names.extend(value.as_ref().and_then(|value| value["name"].as_str()).map(|name| name.trim().to_owned()));
    if value.is_none() && names.is_empty() { None } else { Some(names.iter().any(|found| found == name)) }
}

pub(super) fn desktop(locations: &Locations, out: &mut Discovery) {
    let agent = Some(Agent::ClaudeDesktop);
    let root = &locations.claude_desktop;
    if let Some(settings) = out.settings(&root.join("claude_desktop_config.json")) {
        out.settings_items(agent, &settings, |_| (Status::Active, "starts with the app".into()));
    }
    for dir in out.folders(&root.join("Claude Extensions"), false) {
        let name = name_of(&dir);
        let file = root.join("Claude Extensions Settings").join(format!("{name}.json"));
        let settings = out.settings(&file);
        let has_settings = settings.is_some();
        let (status, reason) = match settings.and_then(|settings| settings.flag("/isEnabled")) {
            Some(true) => (Status::Active, "installed and switched on"),
            Some(false) => (Status::Disabled, "installed, but switched off"),
            None => (Status::Unknown, "the app has no setting for it"),
        };
        let kind = ItemKind::Extension;
        let found = out.add(Entry { agent, kind, name: &name, path: &dir, status, reason, origin: None });
        if has_settings {
            found.switch = Switch::set(file, &["isEnabled"], false);
        }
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
