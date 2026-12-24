//! Turns one item into a report.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use sha2::{Digest as _, Sha256};
use skillscanner_api::{Coverage, Decision, Error, Finding, Item, ItemKind, ItemReport, Severity, Status};

use crate::{
    agents::{Content, Found, is_plugin, name_of},
    analyse::{self, words},
    components::Components,
    tree::{Tree, hex},
};

pub(crate) fn scan(found: Found, cancel: &AtomicBool) -> ItemReport {
    match &found.content {
        Content::Dir(path) => {
            let tree = Tree::from_dir(path, cancel);
            let components = Components::of_tree(&tree, false);
            report(found.item, &tree, merge(components, found.settings), false)
        }
        Content::File(path) => {
            let tree = Tree::from_files([(resolve(path), name_of(path))]);
            let components = Components::of_tree(&tree, false);
            report(found.item, &tree, merge(components, found.settings), false)
        }
        Content::None => {
            let scripts = found.settings.starts.iter().flat_map(|start| called_scripts(&start.command));
            let tree = Tree::from_files(scripts);
            report(found.item, &tree, found.settings, true)
        }
    }
}

/// Scans a folder, file or archive that the user named.
pub(crate) fn scan_local(path: &Path, cancel: &AtomicBool) -> Result<ItemReport, Error> {
    let invalid = |error: String| Error::InvalidRequest(format!("{} could not be opened: {error}", path.display()));
    let real = path.canonicalize().map_err(|error| invalid(error.to_string()))?;
    let is_archive = real
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ["zip", "skill", "mcpb", "dxt", "plugin"].contains(&ext.to_lowercase().as_str()));
    let tree = if real.is_dir() {
        Tree::from_dir(&real, cancel)
    } else if is_archive {
        Tree::from_zip(&real, cancel).map_err(invalid)?
    } else {
        Tree::from_files([(real.clone(), name_of(&real))])
    };
    let kind =
        if real.is_dir() && is_plugin(&real) || tree.files.iter().any(|f| f.path.ends_with("-plugin/plugin.json")) {
            ItemKind::Plugin
        } else if tree.files.iter().any(|f| f.path.rsplit('/').next() == Some("SKILL.md")) {
            ItemKind::Skill
        } else {
            ItemKind::Folder
        };
    let path = real.to_string_lossy().into_owned();
    let item = Item {
        id: hex(&Sha256::digest(&path)[..6]),
        name: name_of(&real),
        kind,
        agent: None,
        status: Status::Unknown,
        reason: "named by you".into(),
        path,
        linked_to: None,
        origin: None,
    };
    let components = Components::of_tree(&tree, true);
    Ok(report(item, &tree, components, false))
}

fn report(item: Item, tree: &Tree, components: Components, referenced: bool) -> ItemReport {
    let mut hash = Sha256::new();
    hash.update(tree.hash());
    for start in &components.starts {
        hash.update(format!("{:?}\0{}\0{}\0", start.kind, start.name, start.command));
    }
    let analysis = analyse::analyse(tree, components, referenced);
    ItemReport {
        decision: decide(&analysis.findings, &analysis.coverage),
        item,
        abilities: analysis.abilities,
        findings: analysis.findings,
        coverage: analysis.coverage,
        content_hash: hex(&hash.finalize()),
    }
}

/// The policy. Unread content can never pass.
fn decide(findings: &[Finding], coverage: &Coverage) -> Decision {
    match analyse::worst(findings) {
        Some(Severity::Block) => Decision::Block,
        Some(Severity::Review) => Decision::Review,
        _ if !coverage.is_complete() => Decision::Incomplete,
        _ => Decision::Pass,
    }
}

fn merge(mut a: Components, b: Components) -> Components {
    a.starts.extend(b.starts);
    a.grants.extend(b.grants);
    a.findings.extend(b.findings);
    a.gaps.extend(b.gaps);
    a
}

fn resolve(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

/// Scripts that a command in the user's own settings names by full path. Other files, such as a key
/// passed as an argument, are left alone.
fn called_scripts(command: &str) -> Vec<(PathBuf, String)> {
    let home = std::env::home_dir().unwrap_or_default();
    words(command)
        .filter_map(|word| {
            let rest = ["~/", "$HOME/", "${HOME}/"].iter().find_map(|prefix| word.strip_prefix(prefix));
            let path = rest.map_or_else(|| PathBuf::from(word), |rest| home.join(rest));
            let extension = path.extension().and_then(OsStr::to_str).unwrap_or_default();
            let is_script = path.is_absolute() && analyse::is_script(extension);
            (is_script && path.is_file()).then(|| (resolve(&path), path.to_string_lossy().into_owned()))
        })
        .collect()
}
