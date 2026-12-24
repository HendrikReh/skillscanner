//! The checks. Each looks at the files in memory and never runs anything.

mod autorun;
mod hidden;
mod structure;

pub(crate) use autorun::words;
pub(crate) use structure::is_script;

use std::{
    borrow::Cow,
    collections::{HashMap, hash_map::Entry},
};

use skillscanner_api::{Ability, Check, Coverage, Finding, Gap, Severity};

use crate::{
    components::{Components, StartKind},
    tree::{File, Tree},
};

pub(crate) const CHECKS: [Check; 3] = [Check::Structure, Check::HiddenText, Check::AutoRun];
pub(crate) const MISSING_CHECKS: [Check; 3] = [Check::Instructions, Check::Code, Check::SupplyChain];

/// How many places a finding lists. The rest is only counted.
const MAX_LOCATIONS: usize = 5;

pub(crate) struct Analysis {
    pub findings: Vec<Finding>,
    pub abilities: Vec<Ability>,
    pub coverage: Coverage,
}

/// `referenced`: the files are scripts that a settings entry calls, not files of the item itself.
pub(crate) fn analyse(tree: &Tree, components: Components, referenced: bool) -> Analysis {
    let mut findings = components.findings;
    let mut about_files = Vec::new();
    let gaps = tree.gaps.iter().chain(&tree.stopped).chain(&components.gaps).cloned().collect();
    let mut coverage = Coverage { gaps, ..Coverage::default() };
    let mut missing = Vec::new();

    about_files.extend(structure::links(tree, &mut coverage.gaps));
    for file in &tree.files {
        about_files.extend(hidden::path(&file.path));
        let kind = structure::classify(file);
        if !referenced {
            about_files.extend(structure::disguise(file, &kind));
        }
        match kind {
            Kind::Text(text, note) => {
                coverage.analysed += 1;
                if let Some(reason) = note {
                    coverage.gaps.push(Gap { path: file.path.clone(), reason: reason.into(), files: 0 });
                }
                findings.extend(hidden::text(&file.path, &text));
                missing.extend(needed_checks(file, &text));
            }
            Kind::Media => coverage.identified += 1,
            Kind::Program(kind) => {
                missing.push(Check::Code);
                coverage.gaps.push(unread(file, format!("{kind}, contents not analysed")));
            }
            Kind::Archive(kind) => coverage.gaps.push(unread(file, format!("{kind}, not opened"))),
            Kind::Unknown => coverage.gaps.push(unread(file, "unknown file type".into())),
        }
    }
    findings.extend(grouped(about_files));
    if !components.starts.is_empty() {
        missing.push(Check::Code);
    }
    if components.starts.iter().any(|start| start.kind == StartKind::Bundle || autorun::uses_runner(&start.command)) {
        missing.push(Check::SupplyChain);
    }
    let (starts, abilities) = autorun::check(tree, &components.starts, &components.grants);
    findings.extend(starts);

    missing.sort_unstable();
    missing.dedup();
    coverage.missing_checks = missing;
    coverage.files = coverage.analysed + coverage.identified + coverage.gaps.iter().map(|gap| gap.files).sum::<usize>();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.confidence.cmp(&a.confidence)));
    Analysis { findings, abilities, coverage }
}

pub(crate) enum Kind<'a> {
    /// The note says what may be wrong with the text.
    Text(Cow<'a, str>, Option<&'static str>),
    /// Images, fonts, sound and video.
    Media,
    Program(&'static str),
    Archive(&'static str),
    Unknown,
}

fn unread(file: &File, reason: String) -> Gap {
    Gap { path: file.path.clone(), reason, files: 1 }
}

/// Which of the missing checks this file would need.
fn needed_checks(file: &File, text: &str) -> Option<Check> {
    let name = file.path.rsplit('/').next().unwrap_or(&file.path).to_lowercase();
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    const PACKAGES: [&str; 14] = [
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "requirements.txt",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "pipfile",
        "cargo.toml",
        "go.mod",
        "gemfile",
        "dockerfile",
    ];
    if PACKAGES.contains(&name.as_str()) {
        Some(Check::SupplyChain)
    } else if file.executable || text.starts_with("#!") || structure::is_script(extension) {
        Some(Check::Code)
    } else if matches!(extension, "md" | "mdx" | "mdc" | "txt" | "toml" | "") && !text.trim().is_empty() {
        Some(Check::Instructions)
    } else {
        None
    }
}

/// Merges equal findings about several files, so that they do not fill the report.
fn grouped(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut known: HashMap<(String, String), usize> = HashMap::new();
    for finding in findings {
        match known.entry((finding.rule.clone(), finding.title.clone())) {
            Entry::Occupied(first) => {
                let first = &mut out[*first.get()];
                first.count += finding.count;
                if first.locations.len() < MAX_LOCATIONS {
                    first.locations.extend(finding.locations);
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(out.len());
                out.push(finding);
            }
        }
    }
    out
}

pub(crate) fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|finding| finding.severity).max()
}
