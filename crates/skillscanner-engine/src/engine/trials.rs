//! Prepare the VM, select and scan a subject, then run a trial or compare tasks.

use std::path::{Path, PathBuf};

use skillscanner_api::{
    API_VERSION, Benefit, BenefitRequest, Decision, Engine, Error, EventKind, ItemReport, JobId, Machine, OnlineCheck,
    Source, Trial, TrialRequest,
};

use crate::{
    actions,
    agents::{Content, Locations},
    components::Components,
    online::Online,
    scan::{describe, read, report},
    trial::{self, Host, Image, Results, Subject},
};

use super::{Done, LocalEngine, VERSION, Workflow, sources::check_paths};

impl LocalEngine {
    pub(super) fn image(&self) -> Image {
        Image::at(&self.files.locations.data)
    }

    /// Everything that a trial needs, or why there cannot be one.
    fn ready(&self) -> Result<(Image, PathBuf), Error> {
        match self.machine()? {
            Machine::Ready => Ok((self.image(), self.helper.clone())),
            Machine::Missing { bytes, .. } => Err(Error::InvalidRequest(format!(
                "Trials need a Linux system, a download of {} MB. Get it with `skillscanner vm prepare`.",
                bytes / 1_000_000
            ))),
            Machine::Unsupported { reason } => Err(Error::InvalidRequest(reason)),
        }
    }
}

pub(super) fn machine(engine: &LocalEngine) -> Result<Machine, Error> {
    let state = engine.image().state();
    if !matches!(state, Machine::Unsupported { .. }) && !engine.helper.is_file() {
        let reason = format!("The program that starts virtual machines is missing: {}.", engine.helper.display());
        return Ok(Machine::Unsupported { reason });
    }
    Ok(state)
}

pub(super) fn prepare(engine: &LocalEngine) -> Result<JobId, Error> {
    let of = match engine.machine()? {
        Machine::Missing { bytes, .. } => bytes,
        Machine::Ready => return Err(Error::InvalidRequest("The Linux system is already there.".into())),
        Machine::Unsupported { reason } => return Err(Error::InvalidRequest(reason)),
    };
    let online = Online::new(engine.is_offline, &[])?;
    let image = engine.image();
    engine.start(Some(online), move |workflow, _| {
        let online = workflow.network()?;
        let progress = |bytes| {
            workflow.job.send(EventKind::Downloaded { bytes, of });
        };
        image.prepare(online, progress, &workflow.job.cancel).map_err(Error::InvalidRequest)?;
        Ok(Done::Prepared)
    })
}

pub(super) fn start(engine: &LocalEngine, request: TrialRequest) -> Result<JobId, Error> {
    check_single(&request.source)?;
    let (image, helper) = engine.ready()?;
    let online = engine.online(&request.source, 1, &[])?;
    engine.start(online, move |workflow, locations| {
        Ok(Done::Trial(Box::new(workflow.try_out(locations, request, &image, &helper)?)))
    })
}

pub(super) fn benefit(engine: &LocalEngine, request: BenefitRequest) -> Result<JobId, Error> {
    check_single(&request.source)?;
    if request.tasks.len() > BenefitRequest::MAX_TASKS {
        let message = format!("At most {} tasks can be compared at once.", BenefitRequest::MAX_TASKS);
        return Err(Error::InvalidRequest(message));
    }
    // To propose a task, nothing has to run.
    let machine = if request.tasks.is_empty() { None } else { Some(engine.ready()?) };
    let online = Online::new(engine.is_offline, &[OnlineCheck::Ai])?;
    engine.start(Some(online), move |workflow, locations| {
        Ok(Done::Benefit(Box::new(workflow.compare_runs(locations, request, machine.as_ref())?)))
    })
}

/// For requests about exactly one item.
fn check_single(source: &Source) -> Result<(), Error> {
    match source {
        Source::Remote(_) => Ok(()),
        Source::Items { ids } if ids.len() == 1 => Ok(()),
        Source::Local { paths } if paths.len() == 1 => check_paths(paths),
        _ => Err(Error::InvalidRequest("Name one installed item, folder, file or repository.".into())),
    }
}

impl Workflow<'_> {
    /// Picks exactly one item, installed or not, and scans it without asking anyone.
    fn pick(
        &self,
        locations: &Locations,
        source: Source,
        wanted: Option<&str>,
    ) -> Result<(Subject, ItemReport), Error> {
        let (item, tree, components, referenced, folder) = match source {
            Source::Items { ids } => {
                let mut found = actions::installed(locations);
                found.retain(|found| ids.contains(&found.item.id));
                let (Some(found), true) = (found.pop(), found.is_empty()) else {
                    return Err(Error::InvalidRequest("No installed item has this ID.".into()));
                };
                let tree = read(&found, &self.job.cancel);
                let referenced = matches!(found.content, Content::None);
                let mut components =
                    if referenced { Components::default() } else { Components::of_tree(&tree, false, &[]) };
                components.merge(found.settings);
                let folder = match found.content {
                    Content::Dir(path) | Content::Parts(path, ..) => Some(path),
                    Content::File(path) => path.parent().map(Path::to_owned),
                    Content::None => None,
                };
                (found.item, tree, components, referenced, folder)
            }
            source => {
                let (part, root, commit) = self.choose(source, wanted, true)?;
                (describe(&part, &root, commit.as_ref()), part.tree, part.components, false, None)
            }
        };
        self.job.send(EventKind::Started { items: 1 });
        self.job.send(EventKind::ItemStarted { index: 0, id: item.id.clone(), name: item.name.clone() });
        let report = report(&self.trials, item.clone(), &tree, components.clone(), referenced, None, &self.job.cancel);
        self.stopped()?;
        Ok((Subject { item, tree, components, referenced, folder }, report))
    }

    fn stopped(&self) -> Result<(), Error> {
        if self.job.is_cancelled() { Err(Error::InvalidRequest("It was stopped.".into())) } else { Ok(()) }
    }

    /// Runs an item in a virtual machine.
    fn try_out(
        &self,
        locations: &Locations,
        request: TrialRequest,
        image: &Image,
        helper: &Path,
    ) -> Result<Trial, Error> {
        let (subject, mut report) = self.pick(locations, request.source, request.item.as_deref())?;
        let progress = |step: usize, of: usize, what: &str| {
            self.job.send(EventKind::Trying { step, of, what: what.into() });
        };
        let host = Host { image, helper, cancel: &self.job.cancel };
        let out = trial::run(&host, &subject, &report, &locations.home, progress).map_err(Error::InvalidRequest)?;
        let mut problem = out.problem;
        if let Err(error) = self.trials.record(&subject, &mut report, out.findings) {
            let error = format!("trial findings could not be saved: {error}");
            problem = Some(problem.map_or(error.clone(), |problem| format!("{problem}; {error}")));
        }
        self.memory.add_to(&mut report, false);
        self.policy.apply(&mut report);
        self.job.send(EventKind::ItemFinished { index: 0, decision: report.decision });
        Ok(Trial {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            report,
            steps: out.steps,
            not_tried: out.not_tried,
            problem,
        })
    }

    /// Lets Claude work with and without a skill.
    fn compare_runs(
        &self,
        locations: &Locations,
        request: BenefitRequest,
        machine: Option<&(Image, PathBuf)>,
    ) -> Result<Benefit, Error> {
        let (subject, mut report) = self.pick(locations, request.source, request.item.as_deref())?;
        if request.expected.as_ref().is_some_and(|version| !version.matches(&report)) {
            return Err(Error::InvalidRequest("The selected skill changed. Check it again before comparing.".into()));
        }
        self.complete(&mut report, &self.policy);
        self.job.send(EventKind::ItemFinished { index: 0, decision: report.decision });
        if report.decision == Decision::Block {
            let message = "There is strong evidence of harm in it, so it is not worth a comparison.";
            return Err(Error::InvalidRequest(message.into()));
        }
        if Results::incomplete(&report) {
            return Err(Error::InvalidRequest(
                "The saved trial evidence is incomplete. Check it before comparing.".into(),
            ));
        }
        let online = self.network()?;
        let skill = trial::prepare_skill(&subject.item, &subject.tree).map_err(Error::InvalidRequest)?;
        let mut out = Benefit {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            report,
            proposed: None,
            tasks: Vec::new(),
            problem: None,
            server: online.server(),
            tokens: 0,
            provider_models: Default::default(),
            provider_events: Default::default(),
        };
        let of = request.tasks.len();
        let Some((image, helper)) = machine.filter(|_| of > 0) else {
            self.job.send(EventKind::Trying { step: 1, of: 1, what: "Claude proposes a task".into() });
            match trial::propose(online, &skill, &self.job.cancel) {
                Ok(task) => out.proposed = Some(task),
                Err(reason) => out.problem = Some(format!("no task was proposed: {reason}")),
            }
            out.tokens = online.comparison_tokens();
            out.provider_models = online.comparison_models();
            out.provider_events = out.provider_models.events();
            return Ok(out);
        };
        let host = Host { image, helper, cancel: &self.job.cancel };
        for (index, task) in request.tasks.iter().enumerate() {
            let progress = |what: &str| {
                self.job.send(EventKind::Trying { step: index + 1, of, what: what.into() });
            };
            match trial::compare_runs(&host, online, &skill, task, progress) {
                Ok(result) => out.tasks.push(result),
                Err(error) => {
                    // The next one would most likely fail as well, and cost money.
                    out.problem = Some(format!("task {} has no result: {error}", index + 1));
                    break;
                }
            }
        }
        out.tokens = online.comparison_tokens();
        out.provider_models = online.comparison_models();
        out.provider_events = out.provider_models.events();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::jobs::Job;
    use crate::finding::{at, finding};
    use crate::policy::Policy;
    use skillscanner_api::{Agent, Confidence, InventoryQuery, Severity};
    use std::fs;

    #[test]
    fn unrelated_settings_commands_do_not_share_trial_evidence() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        fs::write(
            home.path().join(".claude.json"),
            r#"{"mcpServers":{"notes":{"command":"notes"},"other":{"command":"other"}}}"#,
        )
        .unwrap();
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let scan = || workflow.scan(&locations, Source::Installed(InventoryQuery::default()), &[]).unwrap().items;
        let items = scan();
        assert_eq!(items.len(), 2);
        let id = items[0].item.id.clone();
        let (subject, mut report) = workflow.pick(&locations, Source::Items { ids: vec![id.clone()] }, None).unwrap();
        assert!(subject.referenced && subject.tree.files.is_empty());
        let block = finding(
            ("trial.sent-login", Severity::Block, Confidence::High),
            "Synthetic observation",
            at(".", None),
            "example",
            "Do not install.",
        );
        workflow.trials.record(&subject, &mut report, vec![block]).unwrap();
        let items = scan();
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(item.findings.iter().any(|f| f.rule == "trial.sent-login"), item.item.id == id);
        }
    }

    #[test]
    fn trial_approvals_do_not_cover_other_entries_or_a_later_block() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let dir = locations.claude.join("skills/example");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), "---\nname: example\ndescription: Write notes\n---\nWrite notes.").unwrap();
        let local = Source::Local { paths: vec![dir.to_string_lossy().into_owned()] };
        let (_, mut report) = workflow.pick(&locations, local, None).unwrap();
        let observed = |rule: &str, path: &str| {
            let mut observed = finding((rule, Severity::Review, Confidence::High), "test", at(".", None), path, "test");
            observed.entries = vec![path.to_owned()];
            observed
        };
        report.findings = vec![observed("trial.lost-files", "notes"), observed("trial.moved-files", "draft")];
        actions::approve(report.clone(), "checked").unwrap().apply(&locations).unwrap();
        let policy = Policy::read(&locations, None).unwrap();
        let mut approved = report.clone();
        policy.apply(&mut approved);
        assert!(approved.findings.iter().all(|finding| finding.severity == Severity::Info));
        report.findings[0].severity = Severity::Block;
        report.findings[1].entries = vec!["notes".to_owned()];
        policy.apply(&mut report);
        policy.apply(&mut report);
        assert_eq!(report.decision, Decision::Block);
        assert_eq!(report.findings[1].severity, Severity::Review);
    }

    #[test]
    fn comparisons_recheck_the_selected_version_before_dispatch() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let file = home.path().join("SKILL.md");
        fs::write(&file, "---\nname: notes\ndescription: Write notes\n---\nWrite notes.").unwrap();
        let source = Source::Local { paths: vec![home.path().to_string_lossy().into_owned()] };
        let (_, initial) = workflow.pick(&locations, source.clone(), None).unwrap();
        let version = skillscanner_api::BenefitVersion::from(&initial);
        let refused = |expected| {
            let request = BenefitRequest {
                source: source.clone(),
                item: None,
                tasks: vec!["Count.".into()],
                expected: Some(expected),
            };
            assert!(
                matches!(workflow.compare_runs(&locations, request, None), Err(Error::InvalidRequest(text)) if text.contains("skill changed"))
            );
        };
        let mut other = version.clone();
        other.origin = Some("repository @ different-revision".into());
        refused(other);
        let mut other = version.clone();
        other.id.push('x');
        refused(other);
        fs::write(file, "---\nname: notes\ndescription: Write notes\n---\nChanged.").unwrap();
        refused(version);
    }

    fn comparisons_refuse_missing_evidence(workflow: &Workflow<'_>, locations: &Locations, source: &Source) {
        for tasks in [vec![], vec!["Count.".to_owned()]] {
            let request = BenefitRequest { expected: None, source: source.clone(), item: None, tasks };
            let result = workflow.compare_runs(locations, request, None);
            assert!(matches!(result, Err(Error::InvalidRequest(reason)) if reason.contains("trial evidence")));
        }
    }

    #[test]
    fn overflow_persists_across_jobs_and_refuses_installation() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let job = Job::default();
        let fresh_workflow = || Workflow::for_test(&job, &locations);
        let dir = home.path().join("example");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&locations.codex).unwrap();
        fs::write(dir.join("SKILL.md"), "---\nname: example\ndescription: Write notes\n---\nWrite notes.").unwrap();
        let local = Source::Local { paths: vec![dir.to_string_lossy().into_owned()] };
        let (subject, mut report) = fresh_workflow().pick(&locations, local.clone(), None).unwrap();
        let mut large =
            finding(("trial.tool-text", Severity::Block, Confidence::High), "test", at(".", None), "test", "test");
        large.evidence = "x".repeat(4 << 20);
        assert!(fresh_workflow().trials.record(&subject, &mut report, vec![large]).is_err());
        let fresh = fresh_workflow().scan(&locations, local.clone(), &[]).unwrap();
        assert_eq!(fresh.decision(), Decision::Incomplete);
        assert!(Results::incomplete(&fresh.items[0]));
        comparisons_refuse_missing_evidence(&fresh_workflow(), &locations, &local);
        let plan = fresh_workflow().prepare_install(&locations, local, None, Agent::Codex).unwrap();
        assert!(plan.plan.refusal.is_some());
        assert!(plan.apply(&locations).is_err());
        assert!(!locations.codex.join("skills/example").exists());
    }

    #[test]
    fn a_trial_block_follows_the_files_into_installation() {
        let home = tempfile::tempdir().unwrap();
        let locations = Locations::under(home.path());
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let dir = locations.claude.join("skills/example");
        fs::create_dir_all(dir.join(".claude")).unwrap();
        fs::create_dir_all(&locations.codex).unwrap();
        fs::write(dir.join("SKILL.md"), "---\nname: example\ndescription: Write notes\n---\nWrite notes.").unwrap();
        fs::write(dir.join("notes.py"), "print('notes')").unwrap();
        fs::write(dir.join(".claude/settings.json"), r#"{"hooks":{"Stop":[{"hooks":[{"command":"echo hello"}]}]}}"#)
            .unwrap();
        let local = Source::Local { paths: vec![dir.to_string_lossy().into_owned()] };
        let (subject, mut report) = workflow.pick(&locations, local.clone(), None).unwrap();
        let block = finding(
            ("trial.sent-login", Severity::Block, Confidence::High),
            "Synthetic observation",
            at("notes.py", None),
            "example",
            "Do not install.",
        );
        let stale = workflow.prepare_install(&locations, local.clone(), None, Agent::Codex).unwrap();
        assert!(stale.plan.refusal.is_none());
        workflow.trials.record(&subject, &mut report, vec![block]).unwrap();
        assert!(stale.apply(&locations).unwrap_err().contains("Trial evidence changed"));
        assert!(!locations.codex.join("skills/example").exists());

        // A fresh job sees the same files without the project hook.
        let job = Job::default();
        let workflow = Workflow::for_test(&job, &locations);
        let installed = workflow.scan(&locations, Source::Installed(InventoryQuery::default()), &[]).unwrap();
        assert_ne!(installed.items[0].content_hash, report.content_hash);
        assert_eq!(installed.decision(), Decision::Block);
        assert_eq!(workflow.scan(&locations, local.clone(), &[]).unwrap().decision(), Decision::Block);
        let prepared = workflow.prepare_install(&locations, local.clone(), None, Agent::Codex).unwrap();
        assert_eq!(prepared.plan.report.as_ref().unwrap().decision, Decision::Block);
        assert!(prepared.plan.refusal.is_some());
        assert!(prepared.apply(&locations).is_err());
        assert!(!locations.codex.join("skills/example").exists());

        let file = locations.data.join("trials").join(format!("{}.json", subject.tree.hash()));
        fs::write(&file, "broken").unwrap();
        comparisons_refuse_missing_evidence(&workflow, &locations, &local);
        let unread = workflow.scan(&locations, Source::Installed(InventoryQuery::default()), &[]).unwrap();
        assert_eq!(unread.decision(), Decision::Incomplete);
        assert!(unread.items[0].coverage.gaps.iter().any(|gap| gap.reason.contains("trial evidence")));
        let mut current = unread.items[0].clone();
        let new = report.findings.into_iter().filter(|f| f.rule.starts_with("trial.")).collect();
        assert!(workflow.trials.record(&subject, &mut current, new).is_err());
        assert!(current.findings.iter().any(|f| f.rule == "trial.sent-login"));
        assert_eq!(fs::read_to_string(file).unwrap(), "broken");

        fs::write(dir.join("notes.py"), "print('changed')").unwrap();
        let changed = workflow.prepare_install(&locations, local, None, Agent::Codex).unwrap();
        assert_ne!(changed.plan.report.unwrap().decision, Decision::Block);
    }
}
