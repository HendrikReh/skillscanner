//! Turns inventories and reports into text. Everything that comes from an item passes through
//! [`visible`], so that a scanned file cannot control the terminal.

use std::{
    collections::BTreeMap,
    env,
    fmt::Write as _,
    io::{self, IsTerminal as _},
    path::PathBuf,
    time::SystemTime,
};

use serde::Serialize;
use skillscanner_api::{
    Act, Action, ActionKind, ActionPlan, ActionState, Aspect, Benefit, ChangeKind, Comparison, Decision, Evaluation,
    FileChange, Finding, Grade, History, Inventory, Item, ItemChange, ItemEvaluation, ItemReport, Location, Machine,
    MovedFolder, Outcome, Pointer, Problem, Report, ResolvedSource, Rule, Run, Severity, Status, StepKind, Trial, ago,
    is_invisible, visible,
};

const FINDINGS_WITHOUT_DETAILS: usize = 3;
const NOTES_WITHOUT_DETAILS: usize = 3;
const POINTERS_WITHOUT_DETAILS: usize = 10;
const FILES_WITHOUT_DETAILS: usize = 20;
const FILES_IN_A_GROUP: usize = 4;
const ACTS_WITHOUT_DETAILS: usize = 8;
const MISSING: &str = "Items may be missing from this list:";

pub struct Style {
    home: PathBuf,
    color: bool,
}

#[derive(Clone, Copy)]
enum Color {
    Red = 31,
    Green = 32,
    Yellow = 33,
    Blue = 34,
    Grey = 90,
}

impl Style {
    pub fn new(home: PathBuf) -> Self {
        let color = io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
        Self { home, color }
    }

    fn paint(&self, color: Color, text: &str) -> String {
        if self.color { format!("\x1b[{}m{text}\x1b[0m", color as u8) } else { text.to_owned() }
    }

    fn bold(&self, text: &str) -> String {
        if self.color { format!("\x1b[1m{text}\x1b[0m") } else { text.to_owned() }
    }

    fn path(&self, path: &str) -> String {
        let home = self.home.to_string_lossy();
        match path.strip_prefix(&*home) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => visible(&format!("~{rest}")),
            _ => visible(path),
        }
    }

    fn location(&self, location: &Location) -> String {
        match location.line {
            Some(line) => format!("{}:{line}", self.path(&location.path)),
            None => self.path(&location.path),
        }
    }
}

/// JSON in which no character is invisible, so that it is safe to show as well.
pub fn json(value: &impl Serialize) -> serde_json::Result<String> {
    Ok(escaped(&serde_json::to_string_pretty(value)?))
}

pub fn json_line(value: &impl Serialize) -> serde_json::Result<String> {
    Ok(escaped(&serde_json::to_string(value)?))
}

fn escaped(json: &str) -> String {
    let mut out = String::new();
    for c in json.chars() {
        // Line breaks inside strings are escaped already.
        if is_invisible(c) && c != '\n' {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out.push('\n');
    out
}

/// What an action would do.
pub fn plan(style: &Style, plan: &ActionPlan) -> String {
    let mut out = String::new();
    if let Some(report) = &plan.report {
        item(style, &mut out, report, false);
    }
    let title = match plan.kind {
        ActionKind::Undo => format!("Undo: {}", visible(&plan.name)),
        kind => format!("This would {} {}:", kind.label(), visible(&plan.name)),
    };
    let _ = writeln!(out, "{}", style.bold(&title));
    for step in &plan.steps {
        let color = if step.kind == StepKind::Accept { Color::Yellow } else { Color::Blue };
        let label = style.paint(color, &format!("{:<16}", step.kind.label()));
        let _ = writeln!(out, "  {label}  {}", style.path(&step.path));
        patch(style, &mut out, &step.detail, "      ");
    }
    for note in &plan.notes {
        let home = format!("{}/", style.home.display());
        let _ = writeln!(out, "Note: {}", visible(&note.replace(&home, "~/")));
    }
    if let Some(refusal) = &plan.refusal {
        let _ = writeln!(out, "{}", style.paint(Color::Red, &visible(refusal)));
    }
    out
}

pub fn done(action: &Action) -> String {
    let (name, id) = (visible(&action.name), action.id.0);
    if action.kind == ActionKind::Purge {
        return format!("Permanently deleted quarantine {id} ({name}).\n");
    }
    if action.state == ActionState::Undone {
        return format!("Done. {name} is no longer {}.\n", action.kind.past());
    }
    format!("Done. {name} is {}. To take it back: skillscanner undo {id}\n", action.kind.past())
}

pub fn history(style: &Style, history: &History) -> String {
    let mut out = String::new();
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
    for action in &history.actions {
        let (color, state) = match action.state {
            ActionState::Done => (Color::Green, ""),
            ActionState::Undone => (Color::Grey, ", then undone"),
            ActionState::Unfinished => (Color::Red, ", interrupted. Undo it, and try again"),
        };
        let what = style.paint(color, &format!("{}{state}", action.kind.past()));
        let agents: Vec<_> = action.agents.iter().map(|agent| agent.label()).collect();
        let agents = if agents.is_empty() { String::new() } else { format!(" ({})", agents.join(", ")) };
        let when = style.paint(Color::Grey, &ago(action.time, now));
        let _ = writeln!(out, "{:>4}  {}{agents}  {what}  {when}", action.id.0, style.bold(&visible(&action.name)));
        for step in &action.steps {
            let _ = writeln!(out, "      {}: {}", step.kind.label(), style.path(&step.path));
        }
        if let Some(reason) = &action.reason {
            let _ = writeln!(out, "      Reason: {}", visible(reason));
        }
    }
    if history.actions.is_empty() {
        out.push_str("Nothing was changed so far.\n");
    }
    problems(style, &mut out, &history.problems, "These records cannot be read:");
    out
}

/// Something that a watch noticed.
pub fn change(style: &Style, change: &ItemChange) -> String {
    let ItemChange { kind, item, decision, before, .. } = change;
    let color = decision.map_or(Color::Grey, decision_color);
    let word = match (decision, before.filter(|before| Some(*before) != *decision)) {
        (Some(decision), Some(before)) => format!("{}, was {}", decision.label(), before.label()),
        (Some(decision), None) => decision.label().to_owned(),
        (None, _) => "no longer in use".to_owned(),
    };
    let owner = item.agent.map_or(String::new(), |agent| format!(", {}", agent.label()));
    let (label, name) = (format!("{:<8}", kind.label()), style.bold(&visible(&item.name)));
    let place = style.paint(Color::Grey, &style.path(&item.path));
    format!("{label}{name}  {}{owner}  {}\n        {place}\n", item.kind.label(), style.paint(color, &word))
}

pub fn inventory(style: &Style, inventory: &Inventory) -> String {
    let mut out = String::new();
    let mut agent = None;
    for item in &inventory.items {
        if agent != item.agent {
            agent = item.agent;
            let label = agent.map_or("Other places", |agent| agent.label());
            let count = inventory.items.iter().filter(|other| other.agent == agent).count();
            let _ = writeln!(out, "\n{} {}", style.bold(label), style.paint(Color::Grey, &format!("({count})")));
        }
        let status = style.paint(status_color(item.status), &format!("{:<9}", item.status.label()));
        let _ = writeln!(out, "  {status}  {:<15}  {}", item.kind.label(), visible(&item.name));
        let _ = writeln!(out, "  {:9}  {:15}  {}", "", "", style.paint(Color::Grey, &place(style, item)));
    }
    let _ = writeln!(out, "\n{}.", count(inventory.items.len(), "item"));
    left_out(&mut out, &inventory.left_out);
    moved(style, &mut out, &inventory.moved);
    not_searched(style, &mut out, &inventory.not_searched);
    problems(style, &mut out, &inventory.problems, MISSING);
    out
}

fn place(style: &Style, item: &Item) -> String {
    let mut out = visible(&item.reason);
    if item.path != "." {
        let _ = write!(out, " — {}", style.path(&item.path));
    }
    if let Some(target) = &item.linked_to {
        let _ = write!(out, " → {}", style.path(target));
    }
    if let Some(origin) = &item.origin {
        let _ = write!(out, " (from {})", visible(origin));
    }
    out
}

pub fn report(style: &Style, report: &Report, details: bool) -> String {
    let mut out = String::new();
    let mut items: Vec<_> = report.items.iter().collect();
    items.sort_by_key(|item| std::cmp::Reverse(item.decision));
    // Long lists of items without findings are only counted.
    let is_short = items.len() <= 10;
    for item in items {
        if details || is_short || item.decision >= Decision::Review || !item.privacy.is_empty() {
            self::item(style, &mut out, item, details);
        }
    }
    let _ = writeln!(out, "{}", style.bold(&format!("{} checked", count(report.items.len(), "item"))));
    for (decision, number) in report.summary.iter().rev() {
        let label = style.paint(decision_color(*decision), &format!("{:<10}", decision.label()));
        let _ = writeln!(out, "  {label}  {number:>5}  {}", decision.meaning());
    }
    if report.cancelled || !report.problems.is_empty() || !report.elsewhere.is_empty() {
        let _ = writeln!(out, "Overall: {}", report.decision().label());
    }
    if report.cancelled {
        let _ = writeln!(out, "The scan was cancelled.");
    }
    if let Some(commit) = &report.commit {
        let _ = writeln!(out, "Read from {}", self::commit(commit));
    }
    elsewhere(&mut out, &report.elsewhere, details);
    left_out(&mut out, &report.left_out);
    moved(style, &mut out, &report.moved);
    not_searched(style, &mut out, &report.not_searched);
    policy(style, &mut out, report);
    problems(style, &mut out, &report.problems, MISSING);
    let missing: Vec<_> = report.items.iter().flat_map(|item| &item.coverage.missing_checks).collect();
    if !missing.is_empty() {
        let names: std::collections::BTreeSet<_> = missing.iter().map(|check| check.label()).collect();
        let names = names.into_iter().collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "\nThis version cannot check yet: {names}.");
    }
    if !details {
        let _ = writeln!(out, "Add --details to see everything.");
    }
    out
}

fn item(style: &Style, out: &mut String, report: &ItemReport, details: bool) {
    let item = &report.item;
    let decision = style.paint(decision_color(report.decision), &report.decision.label().to_uppercase());
    let owner = item.agent.map_or(String::new(), |agent| format!(", {}", agent.label()));
    let _ = writeln!(out, "{decision}  {}  {}{owner}", style.bold(&visible(&item.name)), item.kind.label());
    let _ = writeln!(out, "  {}", style.paint(Color::Grey, &place(style, item)));

    if report.acceptance_expired {
        let _ = writeln!(out, "  You accepted an earlier version of this item. Its content has changed since.");
    }
    let shown = if details { report.findings.len() } else { FINDINGS_WITHOUT_DETAILS };
    let important = report.findings.iter().filter(|finding| details || finding.severity > Severity::Info);
    for finding in important.clone().take(shown) {
        self::finding(style, out, finding);
    }
    let hidden = important.count().saturating_sub(shown);
    if hidden > 0 {
        let _ = writeln!(out, "  + {}", count(hidden, "more finding"));
    }
    if !report.privacy.is_empty() {
        let _ = writeln!(out, "  {}", style.bold("Device privacy"));
        for (attribute, usage) in &report.privacy {
            let _ = writeln!(out, "    {}  {}", attribute.label(), usage.description());
        }
    }
    for lookup in &report.lookups {
        let _ =
            writeln!(out, "  {}: sent {} ({})", lookup.check.label(), visible(&lookup.sent), visible(&lookup.server));
        for call in &lookup.model_calls {
            let _ = writeln!(out, "    {}", call.description());
        }
        if let Some(problem) = &lookup.problem {
            let _ = writeln!(out, "    {}", style.paint(Color::Yellow, &format!("Not complete: {}", visible(problem))));
        }
    }
    if details {
        let mut kind = None;
        let mut abilities: Vec<_> = report.abilities.iter().collect();
        abilities.sort_by_key(|ability| ability.kind);
        for ability in abilities {
            if kind != Some(ability.kind) {
                kind = Some(ability.kind);
                let _ = writeln!(out, "  {}:", ability.kind.label());
            }
            let place = style.paint(Color::Grey, &style.location(&ability.location));
            let _ = writeln!(out, "    {}  {place}", visible(&ability.detail));
        }
        for gap in &report.coverage.gaps {
            let _ = writeln!(out, "  not checked: {} — {}", style.path(&gap.path), visible(&gap.reason));
        }
        let coverage = &report.coverage;
        let unread = coverage.files - coverage.analysed - coverage.identified;
        let _ = writeln!(
            out,
            "  {}: {} read, {} recognised as images, fonts or similar, {unread} not read",
            count(coverage.files, "file"),
            coverage.analysed,
            coverage.identified,
        );
        let _ = writeln!(out, "  content: {}", report.content_hash);
    } else if !report.coverage.gaps.is_empty() {
        let _ = writeln!(out, "  {} could not be checked", count(report.coverage.gaps.len(), "part"));
    }
    out.push('\n');
}

fn finding(style: &Style, out: &mut String, finding: &Finding) {
    let (color, label) = severity(finding.severity);
    let times = if finding.count > 1 { format!(" ({}×)", finding.count) } else { String::new() };
    let rule = style.paint(Color::Grey, &finding.rule);
    let _ =
        writeln!(out, "  {}  {}{times}  {rule}", style.paint(color, &format!("{label:<6}")), visible(&finding.title));
    let places: Vec<_> = finding.locations.iter().map(|location| style.location(location)).collect();
    let more = if finding.count > places.len() { ", …" } else { "" };
    let _ = writeln!(out, "          at {}{more}", places.join(", "));
    if !finding.evidence.is_empty() {
        let _ = writeln!(out, "          {}", visible(&finding.evidence));
    }
    let _ = writeln!(out, "          → {}", visible(&finding.advice));
    if let Some(change) = &finding.policy {
        let original = severity(change.severity).1;
        let _ = match &change.reason {
            Some(reason) => writeln!(out, "          accepted by you, otherwise {original}: {}", visible(reason)),
            None => writeln!(out, "          changed by your policy, otherwise {original}"),
        };
    }
}

/// What an item did in a virtual machine.
pub fn trial(style: &Style, trial: &Trial, details: bool) -> String {
    let mut out = String::new();
    let item = &trial.report.item;
    // Never a word that sounds like a recommendation.
    let (color, label) = match trial.worst().filter(|worst| *worst > Severity::Info) {
        Some(worst) => severity(worst),
        None if trial.is_partial() => (Color::Yellow, "incomplete"),
        None if trial.steps.is_empty() => (Color::Grey, "nothing to run"),
        None => (Color::Grey, "nothing noticed"),
    };
    let label = style.paint(color, &label.to_uppercase());
    let _ = writeln!(out, "{label}  {}  {}", style.bold(&visible(&item.name)), item.kind.label());
    let _ = writeln!(out, "  {}", style.paint(Color::Grey, &place(style, item)));
    let found: Vec<_> = trial.report.findings.iter().filter(|finding| finding.rule.starts_with("trial.")).collect();
    for finding in found.iter().filter(|finding| details || finding.severity > Severity::Info) {
        self::finding(style, &mut out, finding);
    }
    for (index, step) in trial.steps.iter().enumerate() {
        let end = match (step.in_time, step.exit) {
            (false, None) => "did not end in time, so the rest is not known".to_owned(),
            (false, Some(_)) => "left a program running that was stopped, so the rest is not known".to_owned(),
            (true, Some(0)) => "ended without an error".to_owned(),
            (true, Some(code)) => format!("ended with code {code}"),
            (true, None) => "stopped after its answer".to_owned(),
        };
        let name = style.bold(&format!("{}. {} {}", index + 1, step.kind.label(), visible(&step.name)));
        let _ = writeln!(out, "\n  {name}  {}", style.paint(Color::Grey, &end));
        if step.command != step.name {
            let _ = writeln!(out, "     {}", style.paint(Color::Grey, &visible(&step.command)));
        }
        acts(style, &mut out, &step.acts, step.more_acts, details);
        if details && !step.output.trim().is_empty() {
            let _ = writeln!(out, "     Printed:");
            for line in step.output.lines() {
                let _ = writeln!(out, "       {}", visible(line));
            }
        }
    }
    if !trial.not_tried.is_empty() {
        let _ = writeln!(out, "\n  Not tried:");
        for one in &trial.not_tried {
            let _ = writeln!(out, "    {}: {}", visible(&one.what), visible(&one.reason));
        }
    }
    if let Some(problem) = &trial.problem {
        let text = format!("The record is not complete: {}.", visible(problem));
        let _ = writeln!(out, "\n  {}", style.paint(Color::Yellow, &text));
    }
    if trial.steps.is_empty() && !trial.is_partial() {
        let _ = writeln!(out, "\nIt has no hook, server or script, so no virtual machine was started.");
        return out;
    }
    let is_noticed = found.iter().any(|finding| finding.severity > Severity::Info);
    let steps = count(trial.steps.len(), "step");
    let nothing = if is_noticed { "" } else { " Nothing was noticed, but that does not prove that it is harmless." };
    let _ = writeln!(out, "\n{steps} in a virtual machine with Linux, on made-up files and without network.{nothing}");
    if !details {
        let _ = writeln!(out, "Add --details to see everything that it did and printed.");
    }
    out
}

fn acts(style: &Style, out: &mut String, acts: &[Act], more: usize, details: bool) {
    let limit = if details { usize::MAX } else { ACTS_WITHOUT_DETAILS };
    for act in acts.iter().take(limit) {
        let kind = style.paint(Color::Blue, &format!("{:<9}", act.kind.label().to_lowercase()));
        let _ = writeln!(out, "     {kind} {}", visible(&act.detail));
    }
    let more = more + acts.len().saturating_sub(limit);
    if more > 0 {
        let _ = writeln!(out, "     + {more} more");
    }
}

/// How Claude did a task with and without a skill.
pub fn benefit(style: &Style, benefit: &Benefit) -> String {
    let mut out = String::new();
    let item = &benefit.report.item;
    let _ = writeln!(out, "{}  {}", style.bold(&visible(&item.name)), item.kind.label());
    for (index, result) in benefit.tasks.iter().enumerate() {
        let _ = writeln!(out, "\n  Task: {}", visible(&result.task));
        let _ = writeln!(out, "  {}: {}", style.bold(&capital(result.better.label())), visible(&result.reason));
        if let Some(warning) = benefit.provider_models.warning(index) {
            let _ = writeln!(out, "  {}", style.paint(Color::Yellow, warning));
        }
        run(style, &mut out, "With the skill", &result.with);
        run(style, &mut out, "Without it", &result.without);
    }
    if let Some(problem) = &benefit.problem {
        let text = format!("Not complete: {}.", visible(problem));
        let _ = writeln!(out, "\n  {}", style.paint(Color::Yellow, &text));
    }
    let _ = writeln!(out, "\n{} reported {} tokens.", visible(&benefit.server), benefit.tokens);
    for note in benefit.provider_models.notes() {
        let _ = writeln!(out, "{note}");
    }
    if let Some(note) = benefit.provider_events.note() {
        let _ = writeln!(out, "{note}");
    }
    let _ = writeln!(out, "One try is a hint and no measurement, and it says nothing about safety.");
    out
}

fn run(style: &Style, out: &mut String, title: &str, run: &Run) {
    let used = match run.used_skill {
        Some(false) => ", did not open the skill",
        _ => "",
    };
    let _ = writeln!(
        out,
        "\n  {}  {}",
        style.bold(title),
        style.paint(Color::Grey, &format!("{}, {} tokens{used}", count(run.commands, "command"), run.tokens))
    );
    if let Some(reason) = &run.stopped {
        let _ = writeln!(out, "     {}", style.paint(Color::Yellow, &format!("Stopped: {}", visible(reason))));
    }
    for line in run.answer.lines() {
        let _ = writeln!(out, "     {}", visible(line));
    }
}

fn capital(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default()
}

/// Whether trials are possible.
pub fn machine(machine: &Machine) -> String {
    match machine {
        Machine::Ready => "`skillscanner try` can run on this computer.\n".into(),
        Machine::Missing { files, bytes, from } => format!(
            "`skillscanner try` needs a Linux system: {files} packages of Debian, {} MB, from {from}.\n\
             Get it with `skillscanner vm prepare`.\n",
            bytes / 1_000_000
        ),
        Machine::Unsupported { reason } => format!("`skillscanner try` cannot run here. {}\n", visible(reason)),
    }
}

pub fn evaluation(style: &Style, evaluation: &Evaluation, details: bool) -> String {
    let mut out = String::new();
    let mut items: Vec<_> = evaluation.items.iter().collect();
    items.sort_by_key(|item| std::cmp::Reverse(item.grade()));
    let is_short = items.len() <= 10;
    for item in &items {
        if details || is_short || item.grade() > Grade::Good {
            evaluated(style, &mut out, item, details);
        }
    }
    let _ = writeln!(out, "{}", style.bold(&format!("{} evaluated", count(items.len(), "item"))));
    for grade in [Grade::Poor, Grade::Improve, Grade::Good] {
        let number = items.iter().filter(|item| item.grade() == grade).count();
        if number > 0 {
            let label = style.paint(grade_color(grade), &format!("{:<15}", grade.label()));
            let _ = writeln!(out, "  {label}  {number:>5}");
        }
    }
    let _ =
        writeln!(out, "Compared with what is installed: {} skills, commands and subagents.", evaluation.compared_with);
    if evaluation.skipped > 0 {
        let _ =
            writeln!(out, "Not evaluated: {} without a skill, command or subagent.", count(evaluation.skipped, "item"));
    }
    if evaluation.cancelled {
        let _ = writeln!(out, "It was cancelled.");
    }
    if let Some(commit) = &evaluation.commit {
        let _ = writeln!(out, "Read from {}", self::commit(commit));
    }
    elsewhere(&mut out, &evaluation.elsewhere, details);
    problems(style, &mut out, &evaluation.problems, MISSING);
    let more = if details { "" } else { " Add --details to see everything." };
    let _ = writeln!(out, "This says nothing about safety. Use `skillscanner scan` for that.{more}");
    out
}

fn evaluated(style: &Style, out: &mut String, evaluation: &ItemEvaluation, details: bool) {
    let item = &evaluation.item;
    let grade = evaluation.grade();
    let label = style.paint(grade_color(grade), &grade.label().to_uppercase());
    let owner = item.agent.map_or(String::new(), |agent| format!(", {}", agent.label()));
    let _ = writeln!(out, "{label}  {}  {}{owner}", style.bold(&visible(&item.name)), item.kind.label());
    let _ = writeln!(out, "  {}", style.paint(Color::Grey, &place(style, item)));
    for quality in &evaluation.quality {
        // The size is worth knowing even if it is fine.
        if details || quality.aspect == Aspect::Size || quality.grade > Grade::Good {
            let label = style.paint(grade_color(quality.grade), &format!("{:<11}", quality.aspect.label()));
            let _ = writeln!(out, "  {label}  {}", visible(&quality.summary));
        }
        let limit = if details { usize::MAX } else { NOTES_WITHOUT_DETAILS };
        for note in quality.notes.iter().take(limit) {
            let times = if note.count > 1 { format!(" ({}×)", note.count) } else { String::new() };
            let _ = writeln!(out, "    {}{times}", visible(&note.title));
            let places: Vec<_> = note.locations.iter().map(|location| style.location(location)).collect();
            let more = if note.count > places.len() { ", …" } else { "" };
            let _ = writeln!(out, "      at {}{more}", places.join(", "));
            if !note.evidence.is_empty() {
                let _ = writeln!(out, "      {}", visible(&note.evidence));
            }
            let _ = writeln!(out, "      → {}", visible(&note.advice));
        }
        if quality.notes.len() > limit {
            let _ = writeln!(out, "    + {} more", quality.notes.len() - limit);
        }
    }
    let overlaps: Vec<_> = evaluation.overlaps.iter().filter(|overlap| details || overlap.same_agent).collect();
    let limit = if details { usize::MAX } else { NOTES_WITHOUT_DETAILS };
    if !overlaps.is_empty() {
        let label = style.paint(Color::Yellow, "Overlap    ");
        let _ = writeln!(out, "  {label}  {}", count(overlaps.len() + evaluation.more_overlaps, "installed skill"));
    }
    for overlap in overlaps.iter().take(limit) {
        let with = &overlap.with;
        let agent = with.agent.map_or(String::new(), |agent| format!(", {}", agent.label()));
        let part =
            if with.name == with.item_name { String::new() } else { format!(" in {}", visible(&with.item_name)) };
        let likeness = if overlap.likeness > 0 { format!(" ({} %)", overlap.likeness) } else { String::new() };
        let _ = writeln!(
            out,
            "    {}{likeness}: {} and the {} {}{part}{agent}",
            overlap.kind.label(),
            visible(&overlap.name),
            with.kind.label(),
            style.bold(&visible(&with.name)),
        );
        let _ = writeln!(out, "      {}", style.paint(Color::Grey, &style.path(&with.path)));
        if !overlap.shared.is_empty() {
            let _ = writeln!(out, "      both mention: {}", visible(&overlap.shared.join(", ")));
        }
        let _ = writeln!(out, "      → {}", visible(&overlap.explanation));
    }
    let more = overlaps.len().saturating_sub(limit) + evaluation.more_overlaps;
    if more > 0 {
        let _ = writeln!(out, "    + {more} more");
    }
    for gap in evaluation.gaps.iter().filter(|_| details) {
        let _ = writeln!(out, "  not read: {} — {}", style.path(&gap.path), visible(&gap.reason));
    }
    if !details && !evaluation.gaps.is_empty() {
        let _ = writeln!(out, "  {} could not be read", count(evaluation.gaps.len(), "part"));
    }
    out.push('\n');
}

fn grade_color(grade: Grade) -> Color {
    match grade {
        Grade::Good => Color::Green,
        Grade::Improve => Color::Yellow,
        Grade::Poor => Color::Red,
    }
}

fn severity(severity: Severity) -> (Color, &'static str) {
    match severity {
        Severity::Block => (Color::Red, "block"),
        Severity::Review => (Color::Yellow, "review"),
        Severity::Info => (Color::Blue, "info"),
    }
}

/// Says what the policy changed. Someone else could have written it.
fn policy(style: &Style, out: &mut String, report: &Report) {
    let Some(file) = &report.policy else { return };
    let changes: Vec<_> =
        report.items.iter().flat_map(|item| &item.findings).filter_map(|f| f.policy.as_ref()).collect();
    let accepted = changes.iter().filter(|change| change.reason.is_some()).count();
    let changed = changes.len() - accepted;
    let _ = writeln!(
        out,
        "\nYour policy {}: {} accepted, {changed} made more or less serious.",
        style.path(file),
        count(accepted, "finding"),
    );
}

pub fn rules(style: &Style, rules: &[Rule]) -> String {
    let mut out = String::new();
    for rule in rules {
        let (color, label) = severity(rule.severity);
        let _ = writeln!(out, "{}  usually {}", style.bold(&rule.id), style.paint(color, label));
        let _ = writeln!(out, "  {}", rule.title);
        // A single rule is worth the whole text.
        if rules.len() == 1 {
            let _ = writeln!(out, "  {}", rule.explanation);
        }
    }
    out
}

fn left_out(out: &mut String, left_out: &BTreeMap<Status, usize>) {
    if !left_out.is_empty() {
        let parts: Vec<_> = left_out.iter().map(|(status, number)| format!("{number} {}", status.label())).collect();
        let _ = writeln!(out, "Not included: {}. Add --all to include them.", parts.join(", "));
    }
}

fn commit(source: &ResolvedSource) -> String {
    let reference = source.reference.as_deref().filter(|name| *name != source.commit);
    let reference = reference.map(|name| format!(" ({})", visible(name))).unwrap_or_default();
    format!("{} at commit {}{reference}", visible(&source.url), source.commit)
}

fn elsewhere(out: &mut String, elsewhere: &[Pointer], details: bool) {
    if elsewhere.is_empty() {
        return;
    }
    let number = count(elsewhere.len(), "plugin");
    let _ = writeln!(out, "\nNot checked: {number} that the marketplace offers from somewhere else.");
    let shown = if details { elsewhere.len() } else { POINTERS_WITHOUT_DETAILS };
    for Pointer { name, location, .. } in elsewhere.iter().take(shown) {
        let _ = writeln!(out, "  {}: {}", visible(name), visible(location));
    }
    if elsewhere.len() > shown {
        let _ = writeln!(out, "  + {} more", elsewhere.len() - shown);
    }
}

pub fn comparison(style: &Style, comparison: &Comparison, details: bool) -> String {
    let mut out = String::new();
    let item = &comparison.installed.item;
    let _ = writeln!(out, "{}  {}  {}", style.bold(&visible(&item.name)), item.kind.label(), style.path(&item.path));
    let folder = comparison.commit.path.as_ref().map(|path| format!(", folder {}", visible(path)));
    let _ = writeln!(out, "compared with {}{}\n", commit(&comparison.commit), folder.unwrap_or_default());

    for (sign, color, abilities, title) in [
        ('+', Color::Yellow, &comparison.new_abilities, "Only the other version can do this:"),
        ('-', Color::Green, &comparison.lost_abilities, "Only your copy can do this:"),
    ] {
        if !abilities.is_empty() {
            let _ = writeln!(out, "{}", style.bold(title));
            for ability in abilities {
                let line = format!("{sign} {}: {}", ability.kind.label(), visible(&ability.detail));
                let _ = writeln!(out, "  {}", style.paint(color, &line));
            }
            out.push('\n');
        }
    }
    for (findings, title) in [
        (&comparison.new_findings, "Findings only in the other version:"),
        (&comparison.lost_findings, "Findings only in your copy:"),
    ] {
        let shown: Vec<_> = findings.iter().filter(|finding| details || finding.severity > Severity::Info).collect();
        if !shown.is_empty() {
            let _ = writeln!(out, "{}", style.bold(title));
            shown.iter().for_each(|finding| self::finding(style, &mut out, finding));
            out.push('\n');
        }
    }
    if !comparison.files.is_empty() {
        let _ = writeln!(out, "{}", style.bold(&format!("{} differ:", count(comparison.files.len(), "file"))));
    }
    let (folders, files): (Vec<_>, Vec<_>) =
        groups(&comparison.files, details).into_iter().partition(|group| group.len() > 1);
    let limit = if details { usize::MAX } else { FILES_WITHOUT_DETAILS };
    for file in files.iter().take(limit).map(|group| group[0]) {
        let _ = write!(out, "  {:<18}  {}", file.kind.label(), visible(&file.path));
        if file.added + file.removed > 0 {
            let _ = write!(out, "  +{} -{}", file.added, file.removed);
        }
        out.push('\n');
        if details {
            patch(style, &mut out, &file.patch, "      ");
        }
    }
    if files.len() > limit {
        let _ = writeln!(out, "  + {}", count(files.len() - limit, "more file"));
    }
    for group in folders.iter().take(limit) {
        let folder = group[0].path.split('/').next().unwrap_or_default();
        let number = count(group.len(), "file");
        let _ = writeln!(out, "  {:<18}  {}/  ({number})", group[0].kind.label(), visible(folder));
    }
    if folders.len() > limit {
        let _ = writeln!(out, "  + {}", count(folders.len() - limit, "more folder"));
    }
    if !comparison.not_compared.is_empty() {
        let _ = writeln!(out, "\n{}", style.paint(Color::Yellow, "Not compared:"));
        for gap in &comparison.not_compared {
            let _ = writeln!(out, "  {}: {}", visible(&gap.path), visible(&gap.reason));
        }
    }
    let _ = match comparison.outcome() {
        Outcome::Same => writeln!(out, "Both are the same."),
        Outcome::Incomplete => writeln!(out, "\nNo difference was found in the parts that could be compared."),
        Outcome::Different if details => Ok(()),
        Outcome::Different => writeln!(out, "\nAdd --details to see the changed lines."),
    };
    out
}

fn patch(style: &Style, out: &mut String, patch: &str, indent: &str) {
    for line in patch.lines() {
        let color = match line.chars().next() {
            Some('+') => Color::Green,
            Some('-') => Color::Red,
            _ => Color::Grey,
        };
        let _ = writeln!(out, "{indent}{}", style.paint(color, &visible(line)));
    }
}

/// Changed files first. Unless all details are wanted, many files that only one side has count as
/// one, because agents and package managers add whole folders of their own.
fn groups(files: &[FileChange], details: bool) -> Vec<Vec<&FileChange>> {
    let mut files: Vec<_> = files.iter().collect();
    files.sort_by_key(|file| match file.kind {
        ChangeKind::Changed => 0,
        ChangeKind::Mode => 1,
        ChangeKind::Added => 2,
        ChangeKind::Removed => 3,
    });
    let folder = |file: &FileChange| file.path.split_once('/').map(|(folder, _)| folder.to_owned());
    let is_same = |a: &&FileChange, b: &&FileChange| {
        a.kind == b.kind
            && matches!(a.kind, ChangeKind::Added | ChangeKind::Removed)
            && folder(a).is_some()
            && folder(a) == folder(b)
    };
    let mut out = Vec::new();
    for group in files.chunk_by(is_same) {
        if details || group.len() < FILES_IN_A_GROUP {
            out.extend(group.iter().map(|file| vec![*file]));
        } else {
            out.push(group.to_vec());
        }
    }
    out
}

fn moved(style: &Style, out: &mut String, moved: &[MovedFolder]) {
    if !moved.is_empty() {
        let _ = writeln!(out, "\nNot in the usual place:");
        for MovedFolder { agent, path, usual_path, set_by } in moved {
            let (path, usual, set_by) = (style.path(path), style.path(usual_path), style.path(set_by));
            let _ = writeln!(out, "  {}: looked in {path} instead of {usual}, set by {set_by}", agent.label());
        }
    }
}

fn not_searched(style: &Style, out: &mut String, places: &[String]) {
    if !places.is_empty() {
        let _ = writeln!(out, "\nNot searched on purpose:");
        for place in places {
            let _ = writeln!(out, "  {}", style.path(place));
        }
    }
}

fn problems(style: &Style, out: &mut String, problems: &[Problem], title: &str) {
    if !problems.is_empty() {
        let _ = writeln!(out, "\n{}", style.paint(Color::Yellow, title));
        for problem in problems {
            let _ = writeln!(out, "  {}: {}", style.path(&problem.path), visible(&problem.message));
        }
    }
}

fn count(number: usize, thing: &str) -> String {
    format!("{number} {thing}{}", if number == 1 { "" } else { "s" })
}

fn status_color(status: Status) -> Color {
    match status {
        Status::Active => Color::Green,
        Status::Bundled => Color::Blue,
        Status::Unknown => Color::Yellow,
        Status::Disabled | Status::Catalogue | Status::Copy => Color::Grey,
    }
}

fn decision_color(decision: Decision) -> Color {
    match decision {
        Decision::Pass => Color::Green,
        Decision::Incomplete => Color::Blue,
        Decision::Review => Color::Yellow,
        Decision::Block => Color::Red,
    }
}
