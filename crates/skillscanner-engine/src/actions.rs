//! Works out what an action would do. The [`Store`] then does it.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use serde_json::json;
use skillscanner_api::{
    Action, ActionId, ActionKind, ActionPlan, ActionState, Agent, Decision, InventoryQuery, ItemKind, ItemReport,
    Severity, Status, visible,
};

use crate::{
    agents::{Content, Found, Locations, Removal, Switch, discover},
    edit::{Change, Key},
    install,
    scan::is_complete,
    store::{NEW, Purge, Record, Step, Store},
    tree::Tree,
    trial::Results,
};

/// Claude Code waits this long for an answer. A large plugin takes a few seconds.
const GUARD_SECONDS: u64 = 60;

/// A plan, and all that is needed to carry it out.
pub(crate) struct Prepared {
    pub plan: ActionPlan,
    work: Work,
}

enum Work {
    New(Box<New>),
    Undo(ActionId),
    Purge(Purge),
}

struct New {
    record: Record,
    /// What will be installed.
    tree: Option<Tree>,
    /// Items that no agent may load afterwards.
    off: Vec<String>,
}

/// Every item, also those that are switched off.
pub(crate) fn installed(locations: &Locations) -> Vec<Found> {
    let query = InventoryQuery { all: true, ..InventoryQuery::default() };
    discover(locations, &query, &AtomicBool::new(false)).found
}

pub(crate) fn quarantine(locations: &Locations, ids: &[String]) -> Result<Prepared, String> {
    let found = installed(locations);
    let mut chosen = choose(&found, ids)?;
    let mut notes = Vec::new();
    // Without the folder, links to it are of no use, and other records of it would bring it back.
    let is_link = |found: &Found| found.item.linked_to.is_some();
    let is_moved = |found: &Found| matches!(found.removal, Removal::Move) && !is_link(found);
    let folders: HashSet<PathBuf> = chosen.iter().filter(|found| is_moved(found)).filter_map(|f| folder(f)).collect();
    for other in &found {
        let is_same = folder(other).is_some_and(|path| folders.contains(&path));
        if is_same && !chosen.iter().any(|known| known.item.id == other.item.id) {
            chosen.push(other);
        }
    }
    // The folder of one agent can be a link to that of another, so one place can have two paths.
    let mut places = HashSet::new();
    let mut moves: Vec<&Path> = Vec::new();
    let mut switches = Vec::new();
    for found in &chosen {
        match &found.removal {
            Removal::No(why) => return Err(format!("{} cannot be taken away. {why}", visible(&found.item.name))),
            Removal::Cut(switch) => switches.push(switch),
            Removal::Move => {
                let path = Path::new(&found.item.path);
                if places.insert(place(path)) {
                    moves.push(path);
                }
                if found.comes_back && found.item.status.is_default() {
                    let Some(switch) = &found.switch else {
                        return Err(format!(
                            "{} cannot be taken away: its agent would fetch it again. Remove it in {}.",
                            visible(&found.item.name),
                            found.item.agent.map_or("the agent", Agent::label)
                        ));
                    };
                    switches.push(switch);
                }
            }
        }
        if let Some(target) = &found.item.linked_to {
            let is_kept = !folders.contains(Path::new(target));
            notes.extend(is_kept.then(|| format!("Only the link is taken away. The folder stays at {target}.")));
        }
    }
    let mut steps = edits(&switches)?;
    for (number, path) in moves.iter().enumerate() {
        let advice = |why| format!("{why} Switch it off instead.");
        Store::at(&locations.data).can_hold(path).map_err(advice)?;
        steps.push(Step::take_away(path, number)?);
    }
    notes.extend(running(&chosen));
    // Entries in settings are gone afterwards, and others may take their place in the list.
    let off = chosen.iter().filter(|found| !matches!(found.removal, Removal::Cut(_)));
    let off = off.map(|found| found.item.id.clone()).collect();
    Ok(new(ActionKind::Quarantine, &chosen, steps, notes, off))
}

pub(crate) fn disable(locations: &Locations, ids: &[String]) -> Result<Prepared, String> {
    let found = installed(locations);
    let chosen = choose(&found, ids)?;
    let mut switches = Vec::new();
    for Found { item, switch, .. } in &chosen {
        let name = visible(&item.name);
        if !item.status.is_default() {
            return Err(format!("{name} is not in use already: {}.", item.reason));
        }
        let agent = item.agent.map_or("Its agent", Agent::label);
        switches.push(switch.as_ref().ok_or_else(|| format!("{agent} has no switch for {name}. Quarantine it."))?);
    }
    let off: Vec<_> = chosen.iter().map(|found| found.item.id.clone()).collect();
    let folders: HashSet<_> = chosen.iter().filter_map(|found| folder(found)).collect();
    let others = found.iter().filter(|other| other.item.status.is_default() && !off.contains(&other.item.id));
    let mut others: Vec<_> = others.filter(|other| folder(other).is_some_and(|path| folders.contains(&path))).collect();
    others.dedup_by_key(|other| other.item.agent);
    let mut notes: Vec<_> = others
        .into_iter()
        .filter_map(|other| Some(format!("{} can still use the same folder.", other.item.agent?.label())))
        .collect();
    notes.extend(running(&chosen));
    Ok(new(ActionKind::Disable, &chosen, edits(&switches)?, notes, off))
}

/// `report`: about the present content, with the policy applied.
pub(crate) fn approve(report: ItemReport, reason: &str) -> Result<Prepared, String> {
    let name = visible(&report.item.name);
    let reason = reason.trim();
    if reason.is_empty() {
        return Err("Say why you approve it.".into());
    }
    let open: Vec<_> = report.findings.iter().filter(|finding| finding.severity > Severity::Info).collect();
    if open.is_empty() {
        return Err(format!("There is nothing to approve: {name} has no findings that need your attention."));
    }
    let mut notes = vec!["This only counts for its present content. After any change, the findings are back.".into()];
    if report.decision == Decision::Block {
        notes.push("There is strong evidence of harm. Approve it only if you are sure that it is wrong.".into());
    }
    if open.iter().any(|finding| !finding.entries.is_empty()) {
        notes.push("Anything else that a public list or a trial says about it later is not approved.".into());
    }
    if !is_complete(&report) {
        notes.push("Parts of it could not be checked, so it will still be incomplete.".into());
    }
    // Each trial approval is scoped to one rule and its pre-policy severity.
    let mut groups = BTreeMap::new();
    for finding in open {
        let scope = finding.rule.starts_with("trial.").then(|| {
            let original = finding.policy.as_ref().map_or(finding.severity, |change| change.severity);
            (&finding.rule, original)
        });
        let (names, values) = groups.entry(scope).or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
        names.insert(finding.rule.clone());
        values.extend(finding.entries.iter().cloned());
    }
    let steps = groups
        .into_iter()
        .map(|(scope, (names, values))| Step::Accept {
            content: report.content_hash.clone(),
            rules: names.into_iter().collect(),
            entries: values.into_iter().collect(),
            severity: scope.map(|(_, level)| level),
        })
        .collect();
    let record = Record {
        name: report.item.name.clone(),
        agents: report.item.agent.into_iter().collect(),
        reason: Some(reason.to_owned()),
        decision: Some(report.decision),
        ..empty(ActionKind::Approve, steps)
    };
    let mut prepared = Prepared::new(record, notes);
    prepared.plan.report = Some(Box::new(report));
    Ok(prepared)
}

/// `report`: about exactly the files of `tree`.
pub(crate) fn install(
    locations: &Locations,
    name: &str,
    kind: ItemKind,
    tree: Tree,
    report: ItemReport,
    agent: Agent,
    leaves_out: bool,
) -> Result<Prepared, String> {
    let label = agent.label();
    if !install::agents(kind, &tree).contains(&agent) {
        return Err(format!("{label} does not load this from a folder. Skillscanner cannot install it there."));
    }
    let name = install::folder_name(name)?;
    let (root, skills) = install::folders(locations, agent).ok_or_else(|| format!("{label} has no skills folder."))?;
    if !root.is_dir() {
        return Err(format!("{label} is not on this computer: there is no folder {}.", root.display()));
    }
    let path = skills.join(name);
    Store::at(&locations.data).can_hold(&path)?;
    let mut notes = Vec::new();
    let mut steps = Vec::new();
    if path.symlink_metadata().is_ok() {
        if Tree::from_dir(&path, &AtomicBool::new(false)).hash() == tree.hash() {
            return Err(format!("Exactly this is installed already, at {}.", path.display()));
        }
        steps.push(Step::take_away(&path, 0)?);
        notes.push(format!("There is something at {} already. It is taken away first, and undo brings it back.", {
            path.display()
        }));
    }
    if leaves_out {
        notes.push("The marketplace adds hooks or servers to it. They are left out this way.".into());
    }
    if !is_complete(&report) {
        notes.push("Not everything in it could be checked. See the report.".into());
    }
    notes.push(format!("{label} can use it from the next session on."));
    let refusal = match report.decision {
        Decision::Block => Some("There is strong evidence of harm, so it is not installed.".to_owned()),
        _ if Results::incomplete(&report) => {
            Some("The saved trial evidence is incomplete. Check it before installing.".into())
        }
        _ => tree.check().err().map(|why| format!("It is not installed: {why}")),
    };
    steps.push(Step::Place {
        path,
        new: Path::new(NEW).join(name),
        inode: None,
        installed: None,
        what: install::describe(&tree),
    });
    let record = Record {
        name: name.to_owned(),
        agents: vec![agent],
        decision: Some(report.decision),
        ..empty(ActionKind::Install, steps)
    };
    let mut prepared = Prepared::with(New { record, tree: Some(tree), off: Vec::new() }, notes);
    prepared.plan.refusal = refusal;
    prepared.plan.report = Some(Box::new(report));
    Ok(prepared)
}

/// Adds hooks that ask Skillscanner before a skill is used.
pub(crate) fn guard(
    locations: &Locations,
    agent: Agent,
    program: &str,
    arguments: &[String],
) -> Result<Prepared, String> {
    if agent != Agent::Claude {
        return Err(format!("{} cannot ask before it uses a skill. Only Claude Code can.", agent.label()));
    }
    if !Path::new(program).is_absolute() || !Path::new(program).is_file() {
        return Err(format!("There is no program {program}."));
    }
    let file = locations.claude.join("settings.json");
    let hook = json!({
        "type": "command",
        "command": program,
        "args": arguments,
        "timeout": GUARD_SECONDS,
        // Without this, a guard that crashes would let everything pass.
        "onFailure": "block",
    });
    let settings = std::fs::read_to_string(&file).unwrap_or_default();
    let settings = crate::parse::json(&settings).unwrap_or_default();
    // The app and the command-line tool are two programs, but one of them is enough.
    let known = |event: &str| {
        let groups = settings["hooks"][event].as_array().into_iter().flatten();
        let mut hooks = groups.flat_map(|group| group["hooks"].as_array().into_iter().flatten());
        let known = hooks.find(|known| known["args"] == hook["args"]);
        known.map(|known| known["command"].as_str().unwrap_or_default().to_owned())
    };
    if let (Some(program), Some(_)) = (known("PreToolUse"), known("UserPromptExpansion")) {
        return Err(format!("Claude Code asks Skillscanner already, with {}.", visible(&program)));
    }
    let insert =
        |event: &str, value| Change::Insert { path: vec!["hooks".into(), event.into(), Key::Index(usize::MAX)], value };
    let changes = vec![
        insert("PreToolUse", json!({ "matcher": "Skill", "hooks": [hook] })),
        insert("UserPromptExpansion", json!({ "hooks": [hook] })),
    ];
    let mut notes = vec![
        "From the next session on, Claude Code asks before it uses a skill. Blocked ones are refused.".to_owned(),
        "This cannot stop hooks and servers that start with the session. Quarantine or switch off such plugins.".into(),
        format!("If {program} is missing or fails, Claude Code refuses every skill. Undo this before you remove it."),
    ];
    if settings["disableAllHooks"] == true {
        notes.push("All hooks are switched off in your settings, so this has no effect until you change that.".into());
    }
    let record = Record {
        name: agent.label().to_owned(),
        agents: vec![agent],
        ..empty(ActionKind::Guard, vec![Step::edit(&file, changes)?])
    };
    Ok(Prepared::new(record, notes))
}

pub(crate) fn undo(locations: &Locations, id: ActionId) -> Result<Prepared, String> {
    let store = Store::at(&locations.data);
    let record = store.record(id.0)?.ok_or_else(|| format!("There is no action {}.", id.0))?;
    store.check_undo(&record)?;
    let mut notes = Vec::new();
    if record.decision == Some(Decision::Block) && record.kind != ActionKind::Install {
        notes.push("The last scan found strong evidence of harm in it.".into());
    }
    if record.kind == ActionKind::Quarantine {
        notes.push("Its agent can use it again from the next session on.".into());
    }
    let plan = ActionPlan {
        kind: ActionKind::Undo,
        name: record.name.clone(),
        steps: store.shown_undo(&record)?,
        notes,
        refusal: None,
        report: None,
    };
    Ok(Prepared { plan, work: Work::Undo(id) })
}

pub(crate) fn purge(locations: &Locations, id: ActionId) -> Result<Prepared, String> {
    let (plan, purge) = Store::at(&locations.data).plan_purge(id)?;
    Ok(Prepared { plan, work: Work::Purge(purge) })
}

impl Prepared {
    /// Payload retained alongside the visible plan until the user applies it.
    pub fn retained_bytes(&self) -> u64 {
        let mut size = crate::engine::jobs::size(&self.plan);
        if let Work::New(new) = &self.work {
            size = size.saturating_add(crate::engine::jobs::size(&(&new.record, &new.off)));
            if let Some(tree) = &new.tree {
                size = size.saturating_add(tree.bytes);
            }
        }
        if let Work::Purge(purge) = &self.work {
            size = size.saturating_add(purge.retained_bytes());
        }
        size
    }

    fn new(record: Record, notes: Vec<String>) -> Self {
        Self::with(New { record, tree: None, off: Vec::new() }, notes)
    }

    fn with(new: New, notes: Vec<String>) -> Self {
        let record = &new.record;
        let plan = ActionPlan {
            kind: record.kind,
            name: record.name.clone(),
            steps: Store::shown(record),
            notes,
            refusal: None,
            report: None,
        };
        Self { plan, work: Work::New(Box::new(new)) }
    }

    /// Carries out an agreed plan. Only a purge is irreversible.
    pub fn apply(&self, locations: &Locations) -> Result<Action, String> {
        if let Some(refusal) = &self.plan.refusal {
            return Err(refusal.clone());
        }
        // Keep the evidence lock through installation so a writer cannot change
        // what was checked between the last check and placing the files.
        let _evidence = if let Work::New(new) = &self.work
            && let Some(tree) = &new.tree
        {
            let report = self.plan.report.as_deref().ok_or("Missing installation report.")?;
            Some(Results::at(&locations.data).verify_install(report, tree)?)
        } else {
            None
        };
        let store = Store::at(&locations.data);
        let record = match &self.work {
            Work::Purge(purge) => return store.purge(purge, &self.plan),
            Work::Undo(id) => store.undo(id.0),
            Work::New(new) => store.run(new.record.clone(), new.tree.as_ref(), || {
                if new.off.is_empty() {
                    return Ok(());
                }
                // The settings of an agent may say something that was not expected.
                let is_on = |found: &&Found| {
                    new.off.contains(&found.item.id) && matches!(found.item.status, Status::Active | Status::Bundled)
                };
                match installed(locations).iter().find(is_on) {
                    Some(Found { item, .. }) => {
                        Err(format!("{} would still be in use: {}.", visible(&item.name), item.reason))
                    }
                    None => Ok(()),
                }
            }),
        }?;
        Ok(Action::from(&record))
    }
}

fn new(kind: ActionKind, chosen: &[&Found], steps: Vec<Step>, notes: Vec<String>, off: Vec<String>) -> Prepared {
    let mut agents: Vec<_> = chosen.iter().filter_map(|found| found.item.agent).collect();
    agents.sort();
    agents.dedup();
    let mut names: Vec<_> = chosen.iter().map(|found| found.item.name.as_str()).collect();
    names.dedup();
    let record = Record { name: names.join(", "), agents, ..empty(kind, steps) };
    Prepared::with(New { record, tree: None, off }, notes)
}

fn empty(kind: ActionKind, steps: Vec<Step>) -> Record {
    Record {
        id: 0,
        kind,
        name: String::new(),
        agents: Vec::new(),
        time: 0,
        state: ActionState::Unfinished,
        decision: None,
        reason: None,
        steps,
        begun: 0,
    }
}

fn choose<'a>(found: &'a [Found], ids: &[String]) -> Result<Vec<&'a Found>, String> {
    if ids.is_empty() {
        return Err("Name at least one item.".into());
    }
    let find = |id: &String| {
        found.iter().find(|found| &found.item.id == id).ok_or_else(|| format!("No installed item has the ID {id}."))
    };
    ids.iter().map(find).collect()
}

/// One step for each file.
fn edits(switches: &[&Switch]) -> Result<Vec<Step>, String> {
    let mut files: Vec<(&Path, Vec<Change>)> = Vec::new();
    for Switch { file, changes } in switches {
        let changes = changes.iter().cloned();
        match files.iter_mut().find(|(known, _)| known == file) {
            Some((_, known)) => {
                for change in changes {
                    if !known.contains(&change) {
                        known.push(change);
                    }
                }
            }
            None => files.push((file, changes.collect())),
        }
    }
    let make = |(file, mut changes): (&Path, Vec<Change>)| {
        // Taking out an entry of a list moves those behind it, so begin with the last one.
        changes.sort_by(|a, b| b.path().cmp(a.path()));
        Step::edit(file, changes)
    };
    files.into_iter().map(make).collect()
}

/// The real place of its files. `None` for an entry in the settings.
fn folder(found: &Found) -> Option<PathBuf> {
    if matches!(found.content, Content::None) { None } else { Path::new(&found.item.path).canonicalize().ok() }
}

/// Where the file, folder or link itself is, whatever a link leads to.
fn place(path: &Path) -> PathBuf {
    let folder = path.parent().and_then(|folder| folder.canonicalize().ok());
    folder.zip(path.file_name()).map_or_else(|| path.to_owned(), |(folder, name)| folder.join(name))
}

fn running(chosen: &[&Found]) -> Vec<String> {
    let mut agents: Vec<_> = chosen.iter().filter_map(|found| found.item.agent).map(Agent::label).collect();
    agents.dedup();
    let who = if agents.len() == 1 { agents[0] } else { "its agents" };
    vec![format!("Restart {who}. What is running already goes on until then.")]
}
