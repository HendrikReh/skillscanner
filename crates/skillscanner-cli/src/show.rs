//! Turns inventories and reports into text. Everything that comes from an item passes through
//! [`visible`], so that a scanned file cannot control the terminal.

use std::{
    collections::BTreeMap,
    env,
    fmt::Write as _,
    io::{self, IsTerminal as _},
    path::PathBuf,
};

use serde::Serialize;
use skillscanner_api::{
    Decision, Finding, Inventory, Item, ItemReport, Location, Problem, Report, Severity, Status, is_invisible, visible,
};

const FINDINGS_WITHOUT_DETAILS: usize = 3;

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
    let mut out = String::new();
    for c in serde_json::to_string_pretty(value)?.chars() {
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
    Ok(out)
}

pub fn inventory(style: &Style, inventory: &Inventory) -> String {
    let mut out = String::new();
    let mut agent = None;
    for item in &inventory.items {
        if agent != item.agent {
            agent = item.agent;
            let label = agent.map_or("Other", |agent| agent.label());
            let count = inventory.items.iter().filter(|other| other.agent == agent).count();
            let _ = writeln!(out, "\n{} {}", style.bold(label), style.paint(Color::Grey, &format!("({count})")));
        }
        let status = style.paint(status_color(item.status), &format!("{:<9}", item.status.label()));
        let _ = writeln!(out, "  {status}  {:<15}  {}", item.kind.label(), visible(&item.name));
        let _ = writeln!(out, "  {:9}  {:15}  {}", "", "", style.paint(Color::Grey, &place(style, item)));
    }
    let _ = writeln!(out, "\n{}.", count(inventory.items.len(), "item"));
    left_out(&mut out, &inventory.left_out);
    problems(style, &mut out, &inventory.problems);
    out
}

fn place(style: &Style, item: &Item) -> String {
    let mut out = format!("{} — {}", visible(&item.reason), style.path(&item.path));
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
        if details || is_short || item.decision >= Decision::Review {
            self::item(style, &mut out, item, details);
        }
    }
    let _ = writeln!(out, "{}", style.bold(&format!("{} checked", count(report.items.len(), "item"))));
    for (decision, number) in report.summary.iter().rev() {
        let label = style.paint(decision_color(*decision), &format!("{:<10}", decision.label()));
        let _ = writeln!(out, "  {label}  {number:>5}  {}", explain(*decision));
    }
    if report.cancelled {
        let _ = writeln!(out, "The scan was cancelled.");
    }
    left_out(&mut out, &report.left_out);
    problems(style, &mut out, &report.problems);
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

    let shown = if details { report.findings.len() } else { FINDINGS_WITHOUT_DETAILS };
    let important = report.findings.iter().filter(|finding| details || finding.severity > Severity::Info);
    for finding in important.clone().take(shown) {
        self::finding(style, out, finding);
    }
    let hidden = important.count().saturating_sub(shown);
    if hidden > 0 {
        let _ = writeln!(out, "  + {}", count(hidden, "more finding"));
    }
    if details {
        for ability in &report.abilities {
            let place = style.paint(Color::Grey, &style.location(&ability.location));
            let _ = writeln!(out, "  {}: {}  {place}", ability.kind.label(), visible(&ability.detail));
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
    } else if !report.coverage.gaps.is_empty() {
        let _ = writeln!(out, "  {} could not be checked", count(report.coverage.gaps.len(), "part"));
    }
    out.push('\n');
}

fn finding(style: &Style, out: &mut String, finding: &Finding) {
    let (color, label) = match finding.severity {
        Severity::Block => (Color::Red, "block"),
        Severity::Review => (Color::Yellow, "review"),
        Severity::Info => (Color::Blue, "info"),
    };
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
    let _ = writeln!(out, "          → {}", finding.advice);
}

fn left_out(out: &mut String, left_out: &BTreeMap<Status, usize>) {
    if !left_out.is_empty() {
        let parts: Vec<_> = left_out.iter().map(|(status, number)| format!("{number} {}", status.label())).collect();
        let _ = writeln!(out, "Not included: {}. Add --all to include them.", parts.join(", "));
    }
}

fn problems(style: &Style, out: &mut String, problems: &[Problem]) {
    if !problems.is_empty() {
        let _ = writeln!(out, "\n{}", style.paint(Color::Yellow, "Items may be missing from this list:"));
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

fn explain(decision: Decision) -> &'static str {
    match decision {
        Decision::Pass => "nothing found, and everything was checked",
        Decision::Incomplete => "nothing found, but not everything could be checked",
        Decision::Review => "read the findings before you use it",
        Decision::Block => "do not use it",
    }
}
