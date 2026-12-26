//! Locate the matching upstream version and compare it with an installed item.

use skillscanner_api::{
    Agent, CompareRequest, CompareWith, Comparison, Error, EventKind, InventoryQuery, Item, JobId, RemoteSource,
    ResolvedSource, Version,
};

use crate::{
    agents::{Content, Locations, discover},
    compare::{Side, compare},
    components::Components,
    git::{checked, is_commit, repository_name},
    marketplace::{MARKETPLACES, Offer, Place},
    online::Online,
    scan::{describe, read, report},
    split::{Part, has_manifest, part, split, tree_offers},
};

use super::{Done, LocalEngine, Workflow, sources::no_folder};

pub(super) fn start(engine: &LocalEngine, request: CompareRequest) -> Result<JobId, Error> {
    let online = Online::new(engine.is_offline, &[])?;
    engine.start(Some(online), |workflow, locations| Ok(Done::Compare(Box::new(workflow.compare(locations, request)?))))
}

impl Workflow<'_> {
    fn compare(&self, locations: &Locations, request: CompareRequest) -> Result<Comparison, Error> {
        let invalid = |message: String| Err(Error::InvalidRequest(message));
        let query = InventoryQuery { all: true, ..InventoryQuery::default() };
        let found =
            discover(locations, &query, &self.job.cancel).found.into_iter().find(|found| found.item.id == request.item);
        let Some(mut found) = found else {
            return invalid(format!("No installed item has the ID {}.", request.item));
        };
        let item = found.item.clone();
        if !matches!(found.content, Content::Dir(_)) {
            return invalid(format!("{} is not a folder, so there is nothing to compare it with.", item.name));
        }
        let (other, commit, has_offers) = match (request.with, item.upstream.clone()) {
            (CompareWith::Remote(source), _) => self.find(&source, &item)?,
            (_, None) => {
                return invalid(format!("No record says which repository {} came from. Name one.", item.name));
            }
            (CompareWith::Newest, Some(upstream)) => self.locate(&upstream.newest, &item, false)?,
            (CompareWith::Installed, Some(upstream)) => match &upstream.installed {
                Some(version) => self.locate(version, &item, true)?,
                None => return invalid(format!("No record says which commit of {} was installed.", item.name)),
            },
        };
        // What a marketplace adds is only comparable if both sides have it.
        if !has_offers {
            found.settings = Components::default();
        }
        self.job.send(EventKind::Started { items: 2 });
        self.job.send(EventKind::ItemStarted { index: 0, id: item.id.clone(), name: item.name.clone() });
        let tree = read(&found, &self.job.cancel);
        let mut components = Components::of_tree(&tree, false, &[]);
        components.merge(found.settings);
        let mut installed =
            Side { report: report(&self.trials, item, &tree, components, false, None, &self.job.cancel), tree };
        self.complete(&mut installed.report, &self.policy);
        self.job.send(EventKind::ItemFinished { index: 0, decision: installed.report.decision });
        let described = describe(&other, &commit.url, Some(&commit));
        self.job.send(EventKind::ItemStarted { index: 1, id: described.id.clone(), name: described.name.clone() });
        let mut other = Side {
            report: report(&self.trials, described, &other.tree, other.components, false, None, &self.job.cancel),
            tree: other.tree,
        };
        self.complete(&mut other.report, &self.policy);
        self.job.send(EventKind::ItemFinished { index: 1, decision: other.report.decision });
        Ok(compare(installed, other, commit))
    }

    /// Follows an agent's record of where an item came from. The flag says whether the part
    /// includes what the marketplace adds.
    fn locate(&self, version: &Version, item: &Item, is_exact: bool) -> Result<(Part, ResolvedSource, bool), Error> {
        let Some(name) = &version.plugin else {
            let (part, commit) = self.folder(&version.source, item, &[])?;
            return Ok((part, commit, false));
        };
        let invalid = |message: String| Err(Error::InvalidRequest(message));
        let repository = self.fetch(&version.source)?;
        let commit = repository.source.clone();
        let is_claude = item.agent == Some(Agent::Claude);
        // Claude Code knows only its own file. Codex prefers the ones below `.agents`.
        let order: &[usize] = if is_claude { &[0] } else { &[1, 2, 0, 3] };
        let files = repository.tree(&MARKETPLACES, &self.job.cancel);
        let mut offers = tree_offers(&files);
        offers.retain(|offer| &offer.name == name);
        let Some(offer) = order.iter().find_map(|index| offers.iter().find(|o| o.file.0 == MARKETPLACES[*index]))
        else {
            return invalid(format!("{} does not offer a plugin named {name} any more.", commit.url));
        };
        // Codex uses the entry only for plugins without a manifest.
        let given = std::slice::from_ref(offer);
        match &offer.place {
            Place::Folder(folder) => {
                let path = folder.trim_end_matches('/');
                let folders: &[&str] = if path.is_empty() { &[] } else { &[path] };
                let tree = repository.tree(folders, &self.job.cancel);
                if !tree.has_folder(folder) && tree.stopped.is_none() {
                    return Err(no_folder(&ResolvedSource { path: Some(path.into()), ..commit }));
                }
                let given = if is_claude || !has_manifest(&tree, folder) { given } else { &[] };
                let whole = repository_name(&commit.url);
                Ok((part(&tree, folder, item.kind, given, &whole, false), commit, true))
            }
            Place::Elsewhere(_, Some(source)) => {
                if is_exact && !source.reference.as_deref().is_some_and(is_commit) {
                    return invalid(format!("No record says which commit of {name} was installed."));
                }
                let (part, commit) = self.folder(source, item, if is_claude { given } else { &[] })?;
                Ok((part, commit, true))
            }
            Place::Elsewhere(location, None) => {
                invalid(format!("{name} comes from {location}, which this version cannot read."))
            }
        }
    }

    /// The item in exactly this folder of a repository.
    fn folder(&self, source: &RemoteSource, item: &Item, offers: &[Offer]) -> Result<(Part, ResolvedSource), Error> {
        let repository = self.fetch(source)?;
        let commit = repository.source.clone();
        let folders: Vec<&str> = commit.path.as_deref().into_iter().collect();
        let tree = repository.tree(&folders, &self.job.cancel);
        let folder = commit.path.as_ref().map(|path| format!("{path}/")).unwrap_or_default();
        if !tree.has_folder(&folder) && tree.stopped.is_none() {
            return Err(no_folder(&commit));
        }
        Ok((part(&tree, &folder, item.kind, offers, &repository_name(&commit.url), false), commit))
    }

    /// The item in a repository that the user named. Without a folder, its name must be clear.
    fn find(&self, source: &RemoteSource, item: &Item) -> Result<(Part, ResolvedSource, bool), Error> {
        // The address itself can name a folder.
        let source = checked(source)?;
        if source.path.is_some() {
            let (part, commit) = self.folder(&source, item, &[])?;
            return Ok((part, commit, false));
        }
        let repository = self.fetch(&source)?;
        let commit = repository.source.clone();
        let tree = repository.tree(&[], &self.job.cancel);
        let mut parts = split(&tree, &repository_name(&commit.url), "").parts;
        if parts.len() > 1 {
            parts.retain(|part| part.kind == item.kind && part.name == item.name);
        }
        match &parts[..] {
            [found] => {
                let (name, folder) = (&found.name, &found.folder);
                let commit = ResolvedSource {
                    path: Some(folder.trim_end_matches('/').to_owned()).filter(|path| !path.is_empty()),
                    ..commit
                };
                Ok((part(&tree, folder, item.kind, &[], name, false), commit, false))
            }
            parts => Err(Error::InvalidRequest(format!(
                "{} holds {} items named {}. Name the folder to compare with.",
                commit.url,
                if parts.is_empty() { "no" } else { "several" },
                item.name
            ))),
        }
    }
}
