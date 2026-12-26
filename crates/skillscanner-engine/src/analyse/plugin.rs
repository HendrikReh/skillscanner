//! A bounded view of the same files, starts and direct references the scanner inspected.

use std::collections::HashMap;

use skillscanner_api::{PluginMap, PluginPart, PluginPartKind as Part};

use super::{Kind, behaviour::Followed, is_script};
use crate::{
    components::{Start, StartKind},
    finding::{at, excerpt},
    tree::File,
};

const MAX_PARTS: usize = 300;
const MAX_REFERENCES: usize = 5;

pub(super) fn file(file: &File, kind: &Kind<'_>, pages: &HashMap<String, Part>) -> Option<Part> {
    let text = match kind {
        Kind::Program(_) => return Some(Part::Binary),
        Kind::Text(text, _) => text,
        _ => return None,
    };
    if let Some(part) = pages.get(&file.path) {
        return Some(*part);
    }
    let name = file.path.rsplit('/').next()?.to_ascii_lowercase();
    let extension = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    match name.as_str() {
        "package.json"
        | "package-lock.json"
        | "npm-shrinkwrap.json"
        | "yarn.lock"
        | "pnpm-lock.yaml"
        | "bun.lock"
        | "pyproject.toml"
        | "uv.lock"
        | "poetry.lock"
        | "pdm.lock"
        | "cargo.toml"
        | "cargo.lock" => Some(Part::DependencyFile),
        _ if name.starts_with("requirements") && matches!(extension, "txt" | "in") => Some(Part::DependencyFile),
        _ if is_script(extension) || text.starts_with("#!") || (file.executable && extension.is_empty()) => {
            Some(Part::Script)
        }
        _ => None,
    }
}

fn start_kind(kind: StartKind) -> Part {
    match kind {
        StartKind::Hook => Part::Hook,
        StartKind::Server => Part::McpServer,
        StartKind::RemoteServer => Part::RemoteMcpServer,
        StartKind::Bundle => Part::McpBundle,
        StartKind::LanguageServer => Part::LanguageServer,
        StartKind::Monitor => Part::Monitor,
        StartKind::Module => Part::Module,
        StartKind::Background => Part::Background,
        StartKind::Helper => Part::Helper,
        StartKind::Injected => Part::InlineCommand,
    }
}

pub(super) fn build(starts: &[Start], mut files: Vec<(Part, &str)>, followed: &Followed<'_>) -> PluginMap {
    // Prioritise entry points over support files when the display limit applies.
    files.sort_unstable();
    let mut map = PluginMap { limited: starts.len() + files.len() > MAX_PARTS, ..Default::default() };
    let mut by_path = HashMap::new();
    for unit in &followed.units {
        if let Some(index) = unit.start {
            if map.parts.len() == MAX_PARTS {
                return map;
            }
            let start = &starts[index];
            map.parts.push(PluginPart {
                kind: start_kind(start.kind),
                location: start.location.clone(),
                name: (!start.name.is_empty()).then(|| excerpt(&start.name)),
                enabled: Some(start.enabled),
                references: references(&unit.leads_to, followed, &mut map.limited),
            });
        } else {
            by_path.insert(unit.path, unit.leads_to.as_slice());
        }
    }
    for (kind, path) in files.into_iter().take(MAX_PARTS - map.parts.len()) {
        let targets = by_path.get(path).copied().unwrap_or_default();
        map.parts.push(PluginPart {
            kind,
            location: at(path, None),
            name: None,
            enabled: None,
            references: references(targets, followed, &mut map.limited),
        });
    }
    map
}

fn references(targets: &[usize], followed: &Followed<'_>, limited: &mut bool) -> Vec<String> {
    *limited |= targets.len() > MAX_REFERENCES;
    targets.iter().take(MAX_REFERENCES).map(|&i| followed.units[i].path.to_owned()).collect()
}
