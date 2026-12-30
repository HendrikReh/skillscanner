//! Turns one item into a report.

use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use sha2::{Digest as _, Sha256};
use skillscanner_api::{Decision, Item, ItemKind, ItemReport, ResolvedSource, Severity, Status};

use crate::{
    agents::{Content, Found, name_of},
    analyse::{self, words},
    components::Components,
    install,
    online::Online,
    split::Part,
    tree::{Tree, hex},
    trial::Results,
};

pub(crate) fn scan(trials: &Results, found: Found, online: Option<&Online>, cancel: &AtomicBool) -> ItemReport {
    let referenced = matches!(found.content, Content::None);
    let tree = read(&found, cancel);
    let mut components = Components::default();
    if !referenced {
        components.merge(Components::of_tree(&tree, false, &[]));
    }
    components.merge(found.settings);
    report(trials, found.item, &tree, components, referenced, online, cancel)
}

/// Reads an installed item, or the scripts that a settings entry calls.
pub(crate) fn read(found: &Found, cancel: &AtomicBool) -> Tree {
    match &found.content {
        Content::Dir(path) => Tree::from_dir(path, cancel),
        Content::File(path) => Tree::from_files([(resolve(path), name_of(path))]),
        Content::Parts(path, parts, unread) => {
            let mut tree = Tree::from_parts(path, parts, cancel);
            tree.gaps.extend(unread.clone());
            tree
        }
        Content::None if found.project_setting => {
            let mut tree = Tree::default();
            for start in &found.settings.starts {
                for path in script_paths(&start.command) {
                    tree.gaps.push(skillscanner_api::Gap {
                        path: path.to_string_lossy().into_owned(),
                        files: 1,
                        reason: "a project setting named this script; only the command was checked".into(),
                    });
                }
            }
            tree
        }
        Content::None => Tree::from_files(found.settings.starts.iter().flat_map(|s| called_scripts(&s.command))),
    }
}

/// Reads a folder, file or archive that the user named.
pub(crate) fn read_local(path: &Path, cancel: &AtomicBool) -> Result<Tree, String> {
    let is_archive = path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ["zip", "skill", "mcpb", "dxt", "plugin"].contains(&ext.to_lowercase().as_str()));
    if path.is_dir() {
        // Unlike a folder below it, this one cannot be skipped.
        fs::read_dir(path).map_err(|error| error.to_string())?;
        Ok(Tree::from_dir(path, cancel))
    } else if is_archive {
        Tree::from_zip(path, cancel)
    } else {
        Ok(Tree::from_files([(path.to_owned(), name_of(path))]))
    }
}

/// Describes a part of something that is not installed. `root` is its path or address.
pub(crate) fn describe(part: &Part, root: &str, commit: Option<&ResolvedSource>) -> Item {
    let folder = part.folder.trim_end_matches('/');
    let path = match (commit, folder) {
        (Some(_), "") => ".".to_owned(),
        (Some(_), folder) => folder.to_owned(),
        (None, "") => root.to_owned(),
        (None, folder) => format!("{root}/{folder}"),
    };
    let reason = match (commit, part.kind) {
        (Some(_), ItemKind::Folder) => "files in the repository that belong to no plugin or skill",
        (Some(_), _) => "in the repository",
        (None, _) if folder.is_empty() => "named by you",
        (None, _) => "in the folder that you named",
    };
    Item {
        id: hex(&Sha256::digest(format!("{root}\0{folder}"))[..6]),
        name: part.name.clone(),
        kind: part.kind,
        agent: None,
        status: Status::Unknown,
        reason: reason.into(),
        path,
        linked_to: None,
        origin: commit.map(|commit| format!("{} @ {}", commit.url, commit.commit)),
        upstream: None,
        actions: Vec::new(),
        install_for: install::agents(part.kind, &part.tree),
    }
}

pub(crate) fn report(
    trials: &Results,
    item: Item,
    tree: &Tree,
    components: Components,
    referenced: bool,
    online: Option<&Online>,
    cancel: &AtomicBool,
) -> ItemReport {
    let mut hash = Sha256::new();
    let files = tree.hash();
    hash.update(&files);
    components.hash(&mut hash);
    let analysis = analyse::analyse(tree, components, referenced, item.kind == ItemKind::Plugin, cancel);
    let mut report = ItemReport {
        decision: Decision::Incomplete,
        item,
        abilities: analysis.abilities,
        plugin_map: analysis.plugin_map,
        privacy: analysis.privacy,
        findings: analysis.findings,
        coverage: analysis.coverage,
        lookups: Vec::new(),
        content_hash: hex(&hash.finalize()),
        acceptance_expired: false,
    };
    if let Some(online) = online {
        online.check(&mut report, tree, &analysis.needs, cancel);
    }
    // Approvals also cover the settings. Evidence about files follows them between agents.
    trials.add_to(&mut report, Results::file_backed(tree, referenced).then_some(&files));
    report.decision = decide(&report);
    report
}

/// Whether everything was read, and every check that was asked for has an answer.
pub(crate) fn is_complete(report: &ItemReport) -> bool {
    report.coverage.is_complete() && report.lookups.iter().all(|lookup| lookup.problem.is_none())
}

/// Unread content can never pass, and neither can an item with a check that was asked for and failed.
pub(crate) fn decide(report: &ItemReport) -> Decision {
    match analyse::worst(&report.findings) {
        Some(Severity::Block) => Decision::Block,
        Some(Severity::Review) => Decision::Review,
        _ if !is_complete(report) => Decision::Incomplete,
        _ => Decision::Pass,
    }
}

fn resolve(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

/// Scripts that a command in the user's own settings names by full path. Other files, such as a key
/// passed as an argument, are left alone.
pub(crate) fn called_scripts(command: &str) -> Vec<(PathBuf, String)> {
    script_paths(command).map(|path| (resolve(&path), path.to_string_lossy().into_owned())).collect()
}

fn script_paths(command: &str) -> impl Iterator<Item = PathBuf> + '_ {
    let home = std::env::home_dir().unwrap_or_default();
    words(command).filter_map(move |word| {
        let rest = ["~/", "$HOME/", "${HOME}/"].iter().find_map(|prefix| word.strip_prefix(prefix));
        let path = rest.map_or_else(|| PathBuf::from(word), |rest| home.join(rest));
        let extension = path.extension().and_then(OsStr::to_str).unwrap_or_default();
        let is_script = path.is_absolute() && analyse::is_script(extension);
        is_script.then_some(path)
    })
}
