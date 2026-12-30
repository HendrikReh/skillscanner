//! Scan the selected items, sharing work for installations of the same files.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

use skillscanner_api::{
    API_VERSION, Agent, Decision, Error, EventKind, Item, ItemReport, JobId, OnlineCheck, Pointer, Problem,
    RemoteSource, Report, ResolvedSource, ScanRequest, Source,
};

use crate::{
    actions,
    agents::{Discovery, Found, Locations, claude, discover, name_of},
    policy::Policy,
    scan::{describe, read_local, report, scan},
    split::{Split, split},
};

use super::{
    Done, LocalEngine, MAX_AI_ITEMS, VERSION, Workflow,
    sources::{check_paths, distinct, is_wanted, select},
    too_many_for_ai,
};

pub(super) fn start(engine: &LocalEngine, request: ScanRequest) -> Result<JobId, Error> {
    match &request.source {
        Source::Local { paths } => check_paths(paths)?,
        Source::Installed(_) | Source::Items { .. } | Source::Remote(_) => {}
        Source::Skill { agent: Agent::Claude, .. } => {}
        Source::Skill { agent, .. } => {
            let message = format!("It is not known what {} loads for the name of a skill.", agent.label());
            return Err(Error::InvalidRequest(message));
        }
    }
    let ScanRequest { source, items, online } = request;
    let online = engine.online(&source, items.len(), &online)?;
    engine.start(online, move |workflow, locations| Ok(Done::Scan(Box::new(workflow.scan(locations, source, &items)?))))
}

impl Workflow<'_> {
    /// `only`: the items that are wanted, or none for all.
    pub(super) fn scan(&self, locations: &Locations, source: Source, only: &[String]) -> Result<Report, Error> {
        let is_wanted = |found: &Found| is_wanted(&found.item, only);
        let mut report = match &source {
            Source::Installed(query) => {
                let mut discovery = discover(locations, query, &self.job.cancel);
                let left_out = select(&mut discovery, query);
                let Discovery { mut found, problems, moved, not_searched, .. } = discovery;
                found.retain(is_wanted);
                let items = self.scan_all(found, &self.policy);
                Ok(Report { left_out, problems, moved, not_searched, ..self.finish(items) })
            }
            Source::Items { ids } => {
                let mut found = actions::installed(locations);
                found.retain(|found| ids.contains(&found.item.id) && is_wanted(found));
                Ok(self.finish(self.scan_all(found, &self.policy)))
            }
            Source::Skill { name, project, .. } => {
                let project = project.as_deref().map(PathBuf::from);
                let Discovery { mut found, problems, not_searched, .. } =
                    claude::used(locations, name, project, &self.job.cancel);
                found.retain(is_wanted);
                let items = self.scan_all(found, &self.policy);
                Ok(Report { problems, not_searched, ..self.finish(items) })
            }
            Source::Local { paths } => self.scan_local(paths, only),
            Source::Remote(source) => self.scan_remote(source, only),
        }?;
        report.account_for(source.requested_ids(only));
        Ok(report)
    }

    fn scan_local(&self, paths: &[String], only: &[String]) -> Result<Report, Error> {
        let mut items = Vec::new();
        let mut elsewhere = Vec::new();
        let mut problems = Vec::new();
        let paths = distinct(paths);
        if self.is_reviewed() && paths.len() > 1 {
            // Before the first review is paid for.
            let splits = paths.iter().filter_map(|path| {
                let tree = read_local(path, &self.job.cancel).ok()?;
                let root = path.to_string_lossy();
                let parts = split(&tree, &name_of(path), "").parts;
                Some(parts.iter().filter(|part| is_wanted(&describe(part, &root, None), only)).count())
            });
            if splits.sum::<usize>() > MAX_AI_ITEMS {
                return Err(too_many_for_ai());
            }
        }
        for path in paths {
            if self.job.is_cancelled() {
                break;
            }
            let root = path.to_string_lossy();
            match read_local(&path, &self.job.cancel) {
                Ok(tree) => {
                    let split = split(&tree, &name_of(&path), "");
                    self.scan_parts(split, only, &root, None, &mut items, &mut elsewhere)?;
                }
                Err(error) => {
                    problems.push(Problem { path: root.into(), message: format!("could not be opened: {error}") });
                }
            }
        }
        match problems.first() {
            Some(Problem { path, message }) if items.is_empty() => {
                Err(Error::InvalidRequest(format!("{path} {message}")))
            }
            _ => Ok(Report { elsewhere, problems, ..self.finish(items) }),
        }
    }

    fn scan_remote(&self, source: &RemoteSource, only: &[String]) -> Result<Report, Error> {
        let (split, commit) = match self.split_remote(source) {
            Err(_) if self.job.is_cancelled() => return Ok(self.finish(Vec::new())),
            result => result?,
        };
        let mut items = Vec::new();
        let mut elsewhere = Vec::new();
        self.scan_parts(split, only, &commit.url, Some(&commit), &mut items, &mut elsewhere)?;
        Ok(Report { elsewhere, commit: Some(commit), ..self.finish(items) })
    }

    /// Whether an AI looks at each item, which costs money.
    fn is_reviewed(&self) -> bool {
        self.online.as_ref().is_some_and(|online| online.has(OnlineCheck::Ai))
    }

    fn scan_parts(
        &self,
        split: Split,
        only: &[String],
        root: &str,
        commit: Option<&ResolvedSource>,
        items: &mut Vec<ItemReport>,
        elsewhere: &mut Vec<Pointer>,
    ) -> Result<(), Error> {
        let mut parts: Vec<_> = split.parts.into_iter().map(|part| (describe(&part, root, commit), part)).collect();
        parts.retain(|(item, _)| is_wanted(item, only));
        let online = self.online.as_ref();
        if self.is_reviewed() && items.len() + parts.len() > MAX_AI_ITEMS {
            return Err(too_many_for_ai());
        }
        elsewhere.extend(split.elsewhere);
        self.job.send(EventKind::Started { items: items.len() + parts.len() });
        for (item, part) in parts {
            // The first one shows that the tree was not read to its end.
            if self.job.is_cancelled() && !items.is_empty() {
                break;
            }
            let index = items.len();
            self.job.send(EventKind::ItemStarted { index, id: item.id.clone(), name: item.name.clone() });
            let mut item = report(&self.trials, item, &part.tree, part.components, false, online, &self.job.cancel);
            self.complete(&mut item, &self.policy);
            self.job.send(EventKind::ItemFinished { index, decision: item.decision });
            items.push(item);
        }
        Ok(())
    }

    /// In the order of `found`. If the job is cancelled, some are missing.
    pub(super) fn scan_all(&self, found: Vec<Found>, policy: &Policy) -> Vec<ItemReport> {
        self.job.send(EventKind::Started { items: found.len() });
        // The same folder is often installed in several agents. Read it once.
        let mut groups: Vec<Vec<(usize, Found)>> = Vec::new();
        let mut known: HashMap<String, usize> = HashMap::new();
        for (index, found) in found.into_iter().enumerate() {
            let is_plain = found.settings.starts.is_empty() && found.settings.findings.is_empty();
            let group = match place(&found.item).filter(|_| is_plain) {
                Some(place) => *known.entry(place).or_insert(groups.len()),
                None => groups.len(),
            };
            groups.resize_with(groups.len().max(group + 1), Vec::new);
            groups[group].push((index, found));
        }
        let online = self.online.as_ref();
        let reports = self.job.in_parallel(groups, |_, group| {
            let mut reports: Vec<(usize, ItemReport)> = Vec::new();
            for (index, found) in group {
                self.job.send(EventKind::ItemStarted {
                    index,
                    id: found.item.id.clone(),
                    name: found.item.name.clone(),
                });
                let mut report = match reports.first() {
                    Some((_, first)) => {
                        let mut report = ItemReport { item: found.item, ..first.clone() };
                        self.memory.share(first, &mut report);
                        report
                    }
                    None => scan(&self.trials, found, online, &self.job.cancel),
                };
                self.complete(&mut report, policy);
                self.job.send(EventKind::ItemFinished { index, decision: report.decision });
                reports.push((index, report));
            }
            reports
        });
        let reports: BTreeMap<_, _> = reports.into_iter().flatten().collect();
        reports.into_values().collect()
    }

    fn finish(&self, items: Vec<ItemReport>) -> Report {
        let mut summary: BTreeMap<Decision, usize> = BTreeMap::new();
        for item in &items {
            *summary.entry(item.decision).or_default() += 1;
        }
        Report {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            items,
            summary,
            left_out: BTreeMap::new(),
            problems: Vec::new(),
            moved: Vec::new(),
            not_searched: Vec::new(),
            commit: None,
            elsewhere: Vec::new(),
            policy: self.policy.file().map(|file| file.to_string_lossy().into_owned()),
            cancelled: self.job.is_cancelled(),
        }
    }
}

fn place(item: &Item) -> Option<String> {
    Some(Path::new(&item.path).canonicalize().ok()?.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use skillscanner_api::Decision;

    use super::{Locations, Source, Workflow};
    use crate::engine::jobs::Job;

    #[test]
    fn selection_is_distinct_from_discovery() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let installed = Source::Installed(Default::default());
        let scan = |source, ids: &[&str]| {
            let only: Vec<_> = ids.iter().map(|id| (*id).to_owned()).collect();
            workflow.scan(&locations, source, &only).unwrap()
        };
        let empty = scan(installed.clone(), &[]);
        assert!(empty.items.is_empty() && empty.problems.is_empty());
        assert_eq!(empty.decision(), Decision::Pass);
        assert_eq!(scan(installed, &["absent"]).decision(), Decision::Incomplete);

        let folder = home.path().join("notes");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("SKILL.md"), "---\nname: notes\ndescription: Sort lines.\n---\n").unwrap();
        let local = Source::Local { paths: vec![folder.to_str().unwrap().into()] };
        let all = scan(local.clone(), &[]);
        let id = all.items[0].item.id.as_str();
        assert_eq!(scan(local.clone(), &[id, id]), all);
        let mixed = scan(local, &["z", id, "a", "z"]);
        assert_eq!(mixed.items, all.items);
        assert_eq!(mixed.decision(), Decision::Incomplete);
        assert_eq!(mixed.problems.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), ["a", "z"]);
    }

    #[test]
    fn baseline_cancelled_before_reading_is_not_empty_success() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let source = Source::Local { paths: vec![home.path().to_str().unwrap().into()] };
        job.cancel.store(true, Ordering::Relaxed);
        let report = workflow.scan(&locations, source, &["gone".into(), "gone".into()]).unwrap();
        assert_eq!(report.problems.len(), 1);
        assert_eq!(report.problems[0].path, "gone");
        assert!(report.cancelled && report.items.is_empty());
        assert_eq!(report.decision(), Decision::Incomplete);
    }
}
