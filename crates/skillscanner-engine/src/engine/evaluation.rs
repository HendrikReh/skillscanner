//! Evaluate requested items against the full set available to the agents.

use skillscanner_api::{
    API_VERSION, Error, Evaluation, EvaluationRequest, EventKind, InventoryQuery, Item, ItemEvaluation, JobId, Pointer,
    Problem, ResolvedSource, Source,
};

use crate::{
    actions,
    agents::{Found, Locations, discover, name_of},
    evaluate,
    scan::{describe, read, read_local},
    split::{Split, split},
    tree::Tree,
};

use super::{
    Done, LocalEngine, VERSION, Workflow,
    sources::{check_paths, distinct, is_wanted, select},
};

pub(super) fn start(engine: &LocalEngine, request: EvaluationRequest) -> Result<JobId, Error> {
    match &request.source {
        Source::Local { paths } => check_paths(paths)?,
        Source::Installed(_) | Source::Items { .. } | Source::Remote(_) => {}
        Source::Skill { .. } => {
            return Err(Error::InvalidRequest("Name the items to evaluate, not what an agent calls them.".into()));
        }
    }
    let online = engine.online(&request.source, 0, &[])?;
    engine.start(online, |workflow, locations| Ok(Done::Evaluate(Box::new(workflow.evaluate(locations, request)?))))
}

impl Workflow<'_> {
    fn evaluate(&self, locations: &Locations, request: EvaluationRequest) -> Result<Evaluation, Error> {
        let EvaluationRequest { source, items: only } = request;
        let mut out = Evaluation {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            items: Vec::new(),
            skipped: 0,
            compared_with: 0,
            problems: Vec::new(),
            commit: None,
            elsewhere: Vec::new(),
            cancelled: false,
        };
        // Things to read, each with the license around it.
        let mut parts: Vec<(Item, Tree, Option<String>)> = Vec::new();
        let mut wanted: Vec<Found> = Vec::new();
        let mut add = |split: Split, root: &str, commit: Option<&ResolvedSource>, elsewhere: &mut Vec<Pointer>| {
            let around: Vec<_> =
                split.parts.iter().map(|part| split.license_around(&part.folder).map(str::to_owned)).collect();
            elsewhere.extend(split.elsewhere);
            parts.extend(split.parts.into_iter().zip(around).map(|(part, license)| {
                let item = describe(&part, root, commit);
                (item, part.tree, license)
            }));
        };
        let query = InventoryQuery::default();
        let mut installed = discover(locations, &query, &self.job.cancel);
        select(&mut installed, &query);
        match source {
            Source::Installed(query) => {
                let mut discovery = discover(locations, &query, &self.job.cancel);
                select(&mut discovery, &query);
                (wanted, out.problems) = (discovery.found, discovery.problems);
            }
            Source::Items { ids } => {
                wanted = actions::installed(locations);
                wanted.retain(|found| ids.contains(&found.item.id));
            }
            Source::Local { paths } => {
                for path in distinct(&paths) {
                    let root = path.to_string_lossy();
                    match read_local(&path, &self.job.cancel) {
                        Ok(tree) => add(split(&tree, &name_of(&path), ""), &root, None, &mut out.elsewhere),
                        Err(error) => {
                            let message = format!("could not be opened: {error}");
                            out.problems.push(Problem { path: root.into(), message });
                        }
                    }
                }
            }
            Source::Remote(source) => match self.split_remote(&source) {
                Err(_) if self.job.is_cancelled() => {}
                result => {
                    let (split, commit) = result?;
                    add(split, &commit.url, Some(&commit), &mut out.elsewhere);
                    out.commit = Some(commit);
                }
            },
            Source::Skill { .. } => return Err(Error::InvalidRequest("Name the items to evaluate.".into())),
        }
        if parts.is_empty()
            && wanted.is_empty()
            && let Some(Problem { path, message }) = out.problems.first()
        {
            return Err(Error::InvalidRequest(format!("{path} {message}")));
        }
        parts.retain(|(item, ..)| is_wanted(item, &only));
        wanted.retain(|found| is_wanted(&found.item, &only));
        let count = parts.len() + wanted.len();
        self.job.send(EventKind::Started { items: count });
        // Everything that an agent has at hand, whatever the user asked about.
        let known = self.job.in_parallel(installed.found, |_, found| {
            evaluate::Installed::read(&found.item, &read(&found, &self.job.cancel))
        });
        let known = evaluate::Installed::new(known.into_iter().flatten().collect());
        out.compared_with = known.len();
        let first = parts.len();
        let judge = |index: usize, item: Item, tree: &Tree, license: Option<&str>| -> Option<Option<ItemEvaluation>> {
            self.job.send(EventKind::ItemStarted { index, id: item.id.clone(), name: item.name.clone() });
            let evaluation = evaluate::evaluate(item, tree, license, &known, &self.job.cancel);
            if self.job.is_cancelled() {
                return None;
            }
            self.job.send(EventKind::ItemEvaluated { index, grade: evaluation.as_ref().map(ItemEvaluation::grade) });
            // The outer option distinguishes cancellation from a completed skip.
            Some(evaluation)
        };
        let new =
            self.job.in_parallel(parts, |index, (item, tree, license)| judge(index, item, &tree, license.as_deref()));
        let old = self.job.in_parallel(wanted, |index, found| {
            let tree = read(&found, &self.job.cancel);
            judge(first + index, found.item, &tree, None)
        });
        for result in new.into_iter().chain(old).flatten() {
            match result {
                Some(item) => out.items.push(item),
                None => out.skipped += 1,
            }
        }
        out.cancelled = self.job.is_cancelled();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::jobs::Job;
    use std::{fs, sync::atomic::Ordering};

    #[test]
    fn only_completed_items_without_an_evaluation_count_as_skipped() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let skill = locations.claude.join("skills/notes");
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), "---\nname: notes\ndescription: Write notes\n---\nWrite notes.").unwrap();
        fs::write(home.path().join(".claude.json"), r#"{"mcpServers":{"other":{"command":"other"}}}"#).unwrap();

        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let evaluate = || {
            let request = EvaluationRequest::from(Source::Installed(InventoryQuery::default()));
            workflow.evaluate(&locations, request).unwrap()
        };
        let complete = evaluate();
        assert_eq!((complete.items.len(), complete.skipped), (1, 1));
        assert!(!complete.cancelled);

        // A prior progress event must not count towards this evaluation.
        job.cancel.store(true, Ordering::Relaxed);
        let cancelled = evaluate();
        assert!(cancelled.cancelled);
        assert!(cancelled.items.is_empty());
        assert_eq!(cancelled.skipped, 0);
    }
}
