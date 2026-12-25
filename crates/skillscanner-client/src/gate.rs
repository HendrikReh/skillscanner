//! Answers Claude Code when it asks whether a skill may be used.
//!
//! The answer never repeats text from the skill, because the agent reads it.

use std::{
    env,
    path::Path,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use skillscanner_api::{Agent, Decision, Engine, Error, EventKind, Report, ScanRequest, Severity, Source, visible};

/// Claude Code gives up a little later.
const TIME: Duration = Duration::from_secs(45);
const TITLES: usize = 3;

/// `input` is what Claude Code writes to a hook. `None` means that there is nothing to object to.
pub fn answer(engine: &dyn Engine, input: &str) -> Option<Value> {
    let input: Value = serde_json::from_str(input).unwrap_or_default();
    let is_typed = input["hook_event_name"] == "UserPromptExpansion";
    let name = if is_typed { &input["command_name"] } else { &input["tool_input"]["skill"] };
    // Claude Code ignores these around a name.
    let is_ignored = |c: char| c.is_whitespace() || c == '\u{feff}' || c == '/';
    let Some(name) = name.as_str().map(|name| name.trim_matches(is_ignored)).filter(|name| !name.is_empty()) else {
        return Some(ask(is_typed, "Skillscanner did not understand the question, so nothing was checked."));
    };
    let short: String = visible(name).chars().take(80).collect();
    // The session may have moved to a folder further below.
    let project = env::var("CLAUDE_PROJECT_DIR").ok();
    let project = match input["cwd"].as_str() {
        Some(now) => Some(project.filter(|start| Path::new(now).starts_with(start)).unwrap_or_else(|| now.to_owned())),
        None => project,
    };
    let report = match scan(engine, name.to_owned(), project) {
        Ok(report) => report,
        Err(error) => return Some(ask(is_typed, &format!("Skillscanner could not check {short}: {error}"))),
    };
    let is_unfinished = report.cancelled || !report.not_searched.is_empty();
    if report.items.is_empty() {
        // Claude Code brings many skills along, and nothing on the disk says which. They have no prefix.
        let is_expected = !is_unfinished && !name.contains(':');
        let why = format!("Skillscanner found no files for {short}, so it was not checked.");
        return Some(ask(is_typed || is_expected, &why));
    }
    let decision = if is_unfinished { Decision::Incomplete.max(report.decision()) } else { report.decision() };
    // Many honest skills name a package that is not here. To ask each time would be of no use.
    let has_unread = report.items.iter().flat_map(|item| &item.coverage.gaps).any(|gap| gap.files > 0);
    let why = titles(&report, decision);
    let advice = "Run `skillscanner scan --installed --details` to see more.";
    Some(match decision {
        Decision::Pass => return None,
        Decision::Block => {
            deny(is_typed, &format!("Skillscanner blocked {short}. There is strong evidence of harm: {why}. {advice}"))
        }
        Decision::Review => {
            ask(is_typed, &format!("Skillscanner advises you to look at {short} first: {why}. {advice}"))
        }
        Decision::Incomplete => ask(
            is_typed || !has_unread && !is_unfinished,
            &format!("Skillscanner could not check all of {short}. {advice}"),
        ),
    })
}

fn scan(engine: &dyn Engine, name: String, project: Option<String>) -> Result<Report, Error> {
    let start = Instant::now();
    let job = engine.start_scan(ScanRequest { source: Source::Skill { agent: Agent::Claude, name, project } })?;
    let mut seen = 0;
    loop {
        if start.elapsed() > TIME {
            engine.cancel(job)?;
        }
        for event in engine.events(job, seen, Duration::from_secs(1))? {
            seen = event.seq;
            if event.kind == EventKind::Finished {
                return engine.report(job);
            }
        }
    }
}

/// The rules that led to this decision, in our own words.
fn titles(report: &Report, decision: Decision) -> String {
    let wanted = if decision == Decision::Block { Severity::Block } else { Severity::Review };
    let findings = report.items.iter().flat_map(|item| &item.findings).filter(|finding| finding.severity == wanted);
    let mut rules: Vec<_> = findings.map(|finding| finding.rule.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    let more = if rules.len() > TITLES { format!(" and {} more", rules.len() - TITLES) } else { String::new() };
    format!("{}{more}", rules[..rules.len().min(TITLES)].join(", "))
}

/// If the person has typed the command, a warning is enough.
fn ask(is_enough: bool, why: &str) -> Value {
    if is_enough { json!({ "systemMessage": why }) } else { permission("ask", why) }
}

fn deny(is_typed: bool, why: &str) -> Value {
    if is_typed { json!({ "decision": "block", "reason": why }) } else { permission("deny", why) }
}

fn permission(decision: &str, why: &str) -> Value {
    json!({ "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": why,
    }})
}
