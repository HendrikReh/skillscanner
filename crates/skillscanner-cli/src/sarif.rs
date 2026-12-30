//! SARIF 2.1.0, the format that code hosts and editors read findings in.
//! <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>

use std::{collections::HashMap, fmt::Write as _, path::Path};

use serde_json::{Map, Value, json};
use skillscanner_api::{Capabilities, Decision, Finding, Item, ItemReport, Location, Report, Severity, visible};

/// `base` is the folder that paths are relative to, usually the current one.
pub fn report(report: &Report, capabilities: &Capabilities, base: &Path) -> Value {
    let paths = Paths { base, is_remote: report.commit.is_some() };
    let index: HashMap<_, _> = capabilities.rules.iter().enumerate().map(|(index, rule)| (&*rule.id, index)).collect();
    let rules = capabilities.rules.iter().map(|rule| {
        json!({
            "id": rule.id,
            "shortDescription": { "text": rule.title },
            "fullDescription": { "text": rule.explanation },
            "help": { "text": rule.explanation },
            "defaultConfiguration": { "level": level(rule.severity) },
            "properties": { "tags": ["security"] },
        })
    });
    let findings = report.items.iter().flat_map(|item| item.findings.iter().map(move |finding| (item, finding)));
    let results = findings.map(|(item, finding)| {
        let mut out = result(&paths, item, finding);
        if let Some(index) = index.get(finding.rule.as_str()) {
            out.insert("ruleIndex".into(), json!(index));
        }
        Value::Object(out)
    });

    let mut run = json!({
        "tool": { "driver": {
            "name": "Skillscanner",
            "version": report.engine_version,
            "informationUri": "https://hendrikreh.github.io/skillscanner/",
            "rules": rules.collect::<Vec<_>>(),
        }},
        "columnKind": "unicodeCodePoints",
        "results": results.collect::<Vec<_>>(),
        "invocations": [{
            "executionSuccessful": !report.cancelled,
            "toolExecutionNotifications": notifications(&paths, report),
        }],
    });
    if let Some(commit) = &report.commit {
        let mut source = json!({ "repositoryUri": commit.url, "revisionId": commit.commit });
        if let Some(reference) = &commit.reference {
            source["branch"] = json!(visible(reference));
        }
        run["versionControlProvenance"] = json!([source]);
    }
    json!({ "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run] })
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Block => "error",
        Severity::Review => "warning",
        Severity::Info => "note",
    }
}

fn result(paths: &Paths, item: &ItemReport, finding: &Finding) -> Map<String, Value> {
    let Item { name, kind, .. } = &item.item;
    let owner = format!("{} {}", kind.label(), visible(name));
    let evidence = visible(&finding.evidence);
    let shown = if evidence.is_empty() { String::new() } else { format!("\n{evidence}") };
    let title = visible(&finding.title);
    let text = format!("{title} ({owner}). {}{shown}", finding.advice);
    // Accepted findings keep their level. Other tools hide them because of the suppression.
    let accepted = finding.policy.as_ref().and_then(|change| Some((change.severity, change.reason.as_ref()?)));
    let severity = accepted.map_or(finding.severity, |(original, _)| original);

    let mut out = Map::new();
    out.insert("ruleId".into(), json!(finding.rule));
    out.insert("level".into(), json!(level(severity)));
    out.insert("message".into(), json!({ "text": text }));
    // The places are steps of one story, not copies of the same problem.
    let mut places = finding.locations.iter().map(|location| paths.location(&item.item, location));
    out.insert("locations".into(), json!(places.next().into_iter().collect::<Vec<_>>()));
    let mut related: Vec<Value> = Vec::new();
    places.for_each(|place| {
        // The same one twice is not allowed.
        if !related.contains(&place) {
            related.push(place);
        }
    });
    if !related.is_empty() {
        out.insert("relatedLocations".into(), json!(related));
    }
    if let Some((_, reason)) = accepted {
        out.insert("suppressions".into(), json!([{ "kind": "external", "justification": visible(reason) }]));
    }
    out.insert(
        "properties".into(),
        json!({ "item": visible(name), "confidence": finding.confidence, "count": finding.count, "contentHash": item.content_hash }),
    );
    out
}

/// What was not checked. A tool that shows only results would otherwise look too good.
fn notifications(paths: &Paths, report: &Report) -> Vec<Value> {
    let note = |id: &str, text: String, location: Option<Value>| {
        let mut out = json!({ "descriptor": { "id": id }, "level": "warning", "message": { "text": text } });
        if let Some(location) = location {
            out["locations"] = json!([location]);
        }
        out
    };
    let mut out = Vec::new();
    if report.cancelled {
        out.push(note("cancelled", "The scan was cancelled before it finished.".into(), None));
    }
    for item in &report.items {
        for gap in &item.coverage.gaps {
            let place = Location { path: gap.path.clone(), line: None };
            let text = format!("Not checked in {}: {}", visible(&item.item.name), visible(&gap.reason));
            out.push(note("not-checked", text, Some(paths.location(&item.item, &place))));
        }
        let mut missing = false;
        for lookup in &item.lookups {
            if let Some(problem) = &lookup.problem {
                missing = true;
                let text = format!(
                    "{} incomplete for {}: {}",
                    lookup.check.label(),
                    visible(&item.item.name),
                    visible(problem)
                );
                let mut warning = note("not-checked", text, None);
                warning["properties"] = json!({"check": lookup.check, "modelCalls": lookup.model_calls});
                out.push(warning);
            }
        }
        if !missing && item.decision == Decision::Incomplete && item.coverage.gaps.is_empty() {
            out.push(note(
                "not-checked",
                format!("{} could not be checked completely", visible(&item.item.name)),
                None,
            ));
        }
    }
    for pointer in &report.elsewhere {
        let text = format!("Not checked: {} comes from {}", visible(&pointer.name), visible(&pointer.location));
        out.push(note("elsewhere", text, None));
    }
    for problem in &report.problems {
        out.push(note("problem", format!("{}: {}", visible(&problem.path), visible(&problem.message)), None));
    }
    out
}

struct Paths<'a> {
    base: &'a Path,
    is_remote: bool,
}

impl Paths<'_> {
    fn location(&self, item: &Item, location: &Location) -> Value {
        let mut artifact = json!({});
        let path = Path::new(&item.path);
        // An installed command or a chosen file is an item of its own.
        let is_file = path.file_name().is_some_and(|name| name.to_string_lossy() == location.path) && !path.is_dir();
        let whole = if is_file && !self.is_remote { path.to_owned() } else { path.join(&location.path) };
        if self.is_remote {
            let relative = whole.strip_prefix(".").unwrap_or(&whole);
            artifact["uri"] = json!(encoded(&relative.to_string_lossy()));
        } else if let Ok(relative) = whole.strip_prefix(self.base) {
            artifact["uri"] = json!(encoded(&relative.to_string_lossy()));
            artifact["uriBaseId"] = json!("%SRCROOT%");
        } else {
            artifact["uri"] = json!(format!("file://{}", encoded(&whole.to_string_lossy())));
        }
        let mut place = json!({ "artifactLocation": artifact });
        if let Some(line) = location.line {
            place["region"] = json!({ "startLine": line.max(1) });
        }
        json!({ "physicalLocation": place })
    }
}

fn encoded(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            out.push(byte.into());
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
