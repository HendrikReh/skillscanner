//! Plan mutations and keep the prepared operation single-use across clients.

use std::sync::{Arc, Mutex};

use skillscanner_api::{Action, ActionPlan, ActionRequest, Agent, Error, EventKind, JobId, Source};

use crate::{
    actions::{self, Prepared},
    agents::Locations,
    components::Components,
    marketplace::MARKETPLACES,
    scan::{describe, report},
    split::Part,
};

use super::{Done, Files, LocalEngine, Workflow, lock, size, sources::check_paths};

pub(super) struct Planned {
    pub(super) plan: ActionPlan,
    /// `None` once it was carried out.
    prepared: Mutex<Option<Prepared>>,
}

impl Planned {
    pub(super) fn retained_bytes(&self) -> u64 {
        size(&self.plan).saturating_add(lock(&self.prepared).as_ref().map_or(0, Prepared::retained_bytes))
    }

    pub(super) fn apply(&self, files: &Files) -> Result<Action, Error> {
        let prepared = lock(&self.prepared).take();
        let prepared = prepared.ok_or(Error::InvalidRequest("This was done already, or it has failed.".into()))?;
        prepared.apply(&files.locations()?).map_err(Error::InvalidRequest)
    }
}

pub(super) fn start(engine: &LocalEngine, request: ActionRequest) -> Result<JobId, Error> {
    let online = match &request {
        ActionRequest::Install { source, online, .. } => {
            match source {
                Source::Remote(_) => {}
                Source::Local { paths } if paths.len() == 1 => check_paths(paths)?,
                _ => {
                    let message = "Name one repository, folder or file to install from.";
                    return Err(Error::InvalidRequest(message.into()));
                }
            }
            engine.online(source, 1, online)?
        }
        ActionRequest::Approve { item, online, .. } => {
            engine.online(&Source::Items { ids: vec![item.clone()] }, 1, online)?
        }
        _ => None,
    };
    engine.start(online, |workflow, locations| {
        let prepared = workflow.prepare(locations, request)?;
        Ok(Done::Action(Arc::new(Planned { plan: prepared.plan.clone(), prepared: Mutex::new(Some(prepared)) })))
    })
}

impl LocalEngine {
    pub(super) fn planned(&self, id: JobId) -> Result<Arc<Planned>, Error> {
        match self.jobs.result(id)? {
            Done::Action(planned) => Ok(planned),
            _ => Err(Error::InvalidRequest("This job is not an action.".into())),
        }
    }
}

impl Workflow<'_> {
    fn prepare(&self, locations: &Locations, request: ActionRequest) -> Result<Prepared, Error> {
        match request {
            ActionRequest::Quarantine { items } => actions::quarantine(locations, &items),
            ActionRequest::Disable { items } => actions::disable(locations, &items),
            ActionRequest::Guard { agent, program, arguments } => {
                actions::guard(locations, agent, &program, &arguments)
            }
            ActionRequest::Undo { action } => actions::undo(locations, action),
            ActionRequest::Purge { action } => actions::purge(locations, action),
            ActionRequest::Approve { item, reason, online: _ } => {
                let mut found = actions::installed(locations);
                found.retain(|found| found.item.id == item);
                let report = self.scan_all(found, &self.policy).pop();
                let report = report.ok_or_else(|| format!("No installed item has the ID {item}."));
                report.and_then(|report| actions::approve(report, &reason))
            }
            ActionRequest::Install { source, item, agent, online: _ } => {
                return self.prepare_install(locations, source, item, agent);
            }
        }
        .map_err(Error::InvalidRequest)
    }

    pub(super) fn prepare_install(
        &self,
        locations: &Locations,
        source: Source,
        wanted: Option<String>,
        agent: Agent,
    ) -> Result<Prepared, Error> {
        let invalid = |message: &str| Err(Error::InvalidRequest(message.into()));
        let (part, root, commit) = self.choose(source, wanted.as_deref(), false)?;
        let is_added = |path: &str| MARKETPLACES.iter().any(|name| path.ends_with(name));
        let leaves_out = part.components.starts.iter().any(|start| is_added(&start.location.path));
        // Without what only counts in the marketplace, or while someone works in the folder.
        let components = Components::of_tree(&part.tree, false, &[]);
        let part = Part { components, ..part };
        let item = describe(&part, &root, commit.as_ref());
        self.job.send(EventKind::Started { items: 1 });
        self.job.send(EventKind::ItemStarted { index: 0, id: item.id.clone(), name: item.name.clone() });
        let online = self.online.as_ref();
        let mut checked = report(&self.trials, item, &part.tree, part.components, false, online, &self.job.cancel);
        self.complete(&mut checked, &self.policy);
        self.job.send(EventKind::ItemFinished { index: 0, decision: checked.decision });
        if self.job.is_cancelled() {
            return invalid("It was stopped.");
        }
        actions::install(locations, &part.name, part.kind, part.tree, checked, agent, leaves_out)
            .map_err(Error::InvalidRequest)
    }
}
