//! Settings and extensions of VS Code and of the editors built from it.
//!
//! Only what an extension offers to agents is listed and checked. An extension's own code runs in
//! the editor, and judging it is a different task. The report says that it was not read.

mod settings;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use skillscanner_api::{Agent, Gap, ItemKind, Status};

use super::{Content, Discovery, Entry, Locations, Origin};
use crate::components::{Components, Extension};

const AGENT: Option<Agent> = Some(Agent::Editor);

const EDITORS: [(&str, &str); 7] = [
    (".vscode", "VS Code"),
    (".vscode-insiders", "VS Code Insiders"),
    (".vscode-oss", "VSCodium"),
    (".cursor", "Cursor"),
    (".windsurf", "Windsurf"),
    (".antigravity", "Antigravity"),
    (".antigravity-ide", "Antigravity IDE"),
];

/// The folders for the extensions of each editor.
pub(super) fn roots(locations: &Locations) -> impl Iterator<Item = (PathBuf, &'static str)> {
    EDITORS.into_iter().map(|(folder, editor)| (locations.editors.join(folder).join("extensions"), editor))
}

pub(super) fn editors(locations: &Locations, out: &mut Discovery) {
    settings::discover(locations, out);
    for (root, editor) in roots(locations) {
        let all = out.folders(&root, true);
        if all.is_empty() {
            continue;
        }
        // Updates leave the old versions behind for a while.
        let list = out.settings(&root.join("extensions.json"));
        let installed: Option<BTreeSet<PathBuf>> = list.as_ref().and_then(|list| {
            let folder = |entry: &serde_json::Value| {
                let name = entry["relativeLocation"].as_str().map(|name| root.join(name));
                name.or_else(|| entry["location"]["path"].as_str().map(PathBuf::from))
            };
            Some(list.value.as_array()?.iter().filter_map(folder).collect())
        });
        for dir in all {
            let is_installed = installed.as_ref().is_none_or(|installed| installed.contains(&dir));
            extension(&dir, editor, is_installed, out);
        }
    }
}

fn extension(dir: &Path, editor: &str, is_installed: bool, out: &mut Discovery) {
    let Some(manifest) = out.settings(&dir.join("package.json")) else { return };
    let words = out.settings(&dir.join("package.nls.json"));
    let words = words.map(|words| words.value).unwrap_or_default();
    let field = |name: &str| manifest.value[name].as_str().unwrap_or("unknown");
    let Extension { components, parts, is_empty } = Components::of_extension(&manifest.text, &manifest.value, &words);

    let on = format!("an extension of {editor}");
    let (status, reason) =
        if is_installed { (Status::Active, &*on) } else { (Status::Copy, "left over; the editor does not load it") };
    let version = field("version");
    if !is_empty {
        for part in &parts {
            out.claim(&dir.join(part));
        }
        let code = ["main", "browser"].iter().find_map(|key| manifest.value[*key].as_str());
        let unread = code.map(|path| Gap {
            path: path.trim_start_matches("./").to_owned(),
            reason: format!(
                "the code of the extension (version {version}) was not checked, only what it offers to agents"
            ),
            files: 1,
        });
        let name = format!("{}.{}", field("publisher"), field("name"));
        let origin = Some(Origin { text: format!("{name} {version}"), upstream: None });
        let entry = Entry { agent: AGENT, kind: ItemKind::Extension, name: &name, path: dir, status, reason, origin };
        out.push(entry, Content::Parts(dir.to_owned(), parts, unread), components, "");
    }
    // Skills that the extension carries without announcing them. Its code may still use them.
    for folder in out.folders(dir, false) {
        out.leftovers(AGENT, &folder, |_| {
            let status = if is_installed { Status::Unknown } else { Status::Copy };
            (status, "inside an editor extension that does not announce it")
        });
    }
}
