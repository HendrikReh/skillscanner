//! Shared selection and loading rules for installed items, paths and repositories.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use skillscanner_api::{
    Contents, Error, EventKind, InventoryQuery, Item, ItemKind, RemoteSource, ResolvedSource, Source, Status,
};

use crate::{
    agents::{Discovery, Found, name_of},
    git::{Repository, repository_name},
    marketplace::MARKETPLACES,
    scan::{describe, read_local},
    split::{Part, Split, split},
};

use super::Workflow;

/// Usual names of the license of a repository.
const LICENSES: [&str; 5] = ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"];

impl Workflow<'_> {
    pub(super) fn fetch(&self, source: &RemoteSource) -> Result<Repository, Error> {
        let online = self.network()?;
        // Never echo a rejected URL (including embedded credentials) into progress.
        let url = crate::git::checked(source)?.url;
        self.job.send(EventKind::Fetching { url });
        Repository::fetch(online, source, &self.job.cancel)
    }

    pub(super) fn split_remote(&self, source: &RemoteSource) -> Result<(Split, ResolvedSource), Error> {
        let repository = self.fetch(source)?;
        let commit = &repository.source;
        let only = commit.path.as_ref().map(|path| format!("{path}/")).unwrap_or_default();
        let folders: Vec<&str> = match &commit.path {
            // A marketplace can add hooks to a plugin, so its files count as well.
            Some(path) => MARKETPLACES.into_iter().chain(LICENSES).chain([path.as_str()]).collect(),
            None => Vec::new(),
        };
        let tree = repository.tree(&folders, &self.job.cancel);
        if !tree.has_folder(&only) && tree.stopped.is_none() {
            return Err(no_folder(commit));
        }
        Ok((split(&tree, &repository_name(&commit.url), &only), commit.clone()))
    }

    /// Picks exactly one item. The other values are the path or address, and the commit.
    /// `or_folder`: loose files are fine if there is nothing else.
    pub(super) fn choose(
        &self,
        source: Source,
        wanted: Option<&str>,
        or_folder: bool,
    ) -> Result<(Part, String, Option<ResolvedSource>), Error> {
        let invalid = |message: &str| Err(Error::InvalidRequest(message.into()));
        let (split, root, commit) = match source {
            Source::Remote(source) => {
                let (split, commit) = self.split_remote(&source)?;
                (split, commit.url.clone(), Some(commit))
            }
            Source::Local { paths } => {
                let Some(path) = distinct(&paths).pop() else { return invalid("Name a folder or file.") };
                let root = path.to_string_lossy().into_owned();
                let tree = read_local(&path, &self.job.cancel)
                    .map_err(|error| Error::InvalidRequest(format!("{root} could not be opened: {error}")))?;
                (split(&tree, &name_of(&path), ""), root, None)
            }
            _ => return invalid("Only new items can be installed."),
        };
        let mut parts = split.parts;
        match wanted {
            Some(id) => parts.retain(|part| describe(part, &root, commit.as_ref()).id == id),
            None if or_folder && parts.iter().all(|part| part.kind == ItemKind::Folder) => {}
            // Loose files around a single skill are no reason to ask.
            None => parts.retain(|part| part.kind != ItemKind::Folder),
        }
        let count = parts.len();
        match (parts.pop(), count) {
            (Some(part), 1) => Ok((part, root, commit)),
            _ => invalid(match (wanted, count) {
                (Some(_), _) => "It is no longer there. Scan the source again.",
                (None, 0) => "There is no skill or plugin in it.",
                (None, _) => "There are several skills or plugins in it. Name one.",
            }),
        }
    }
}

pub(super) fn is_wanted(item: &Item, only: &[String]) -> bool {
    only.is_empty() || only.contains(&item.id)
}

pub(super) fn check_paths(paths: &[String]) -> Result<(), Error> {
    if paths.is_empty() {
        return Err(Error::InvalidRequest("Name at least one folder or file.".into()));
    }
    match paths.iter().find(|path| !Path::new(path).exists()) {
        Some(path) => Err(Error::InvalidRequest(format!("{path} does not exist."))),
        None => Ok(()),
    }
}

/// Splits a folder like a scan does.
pub(super) fn contents(path: &Path) -> Contents {
    let root = path.to_string_lossy().into_owned();
    match read_local(path, &AtomicBool::new(false)) {
        Ok(tree) => {
            let split = split(&tree, &name_of(path), "");
            let items = split.parts.iter().map(|part| describe(part, &root, None)).collect();
            let problem = tree.stopped.map(|gap| gap.reason);
            Contents { path: root, items, elsewhere: split.elsewhere, problem }
        }
        Err(error) => Contents {
            path: root,
            items: Vec::new(),
            elsewhere: Vec::new(),
            problem: Some(format!("could not be opened: {error}")),
        },
    }
}

pub(super) fn no_folder(source: &ResolvedSource) -> Error {
    let path = source.path.as_deref().unwrap_or(".");
    Error::InvalidRequest(format!("{} has no folder {path} at commit {}.", source.url, source.commit))
}

/// The real paths, without folders that lie inside another one of them.
pub(super) fn distinct(paths: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        let path = Path::new(path).canonicalize().unwrap_or_else(|_| path.into());
        let is_covered = |other: &PathBuf| &path == other || path.is_dir() && path.starts_with(other);
        if !out.iter().any(is_covered) {
            out.retain(|other| !(other.is_dir() && other.starts_with(&path)));
            out.push(path);
        }
    }
    out
}

/// Removes the items that the client did not ask for, but counts them.
pub(super) fn select(discovery: &mut Discovery, query: &InventoryQuery) -> BTreeMap<Status, usize> {
    let mut left_out: BTreeMap<Status, usize> = BTreeMap::new();
    discovery.found.retain(|Found { item, .. }| {
        let wanted = query.all || item.status.is_default();
        if !wanted {
            *left_out.entry(item.status).or_default() += 1;
        }
        wanted
    });
    left_out
}
