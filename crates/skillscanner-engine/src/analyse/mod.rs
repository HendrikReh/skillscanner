//! The checks. Each looks at the files in memory and never runs anything.

mod autorun;
mod behaviour;
mod code;
mod hidden;
mod instructions;
mod needs;
mod plugin;
mod structure;
mod supply;
mod units;

pub(crate) use autorun::words;
pub(crate) use code::{STACK, counts_later, secrets};
pub(crate) use needs::{Named, Need, Needs};
pub(crate) use structure::is_script;
pub(crate) use supply::is_well_known;

use std::{
    borrow::Cow,
    collections::{HashMap, hash_map::Entry},
    sync::atomic::AtomicBool,
};

use skillscanner_api::{Ability, Check, Coverage, Finding, Gap, PluginMap, Severity};

use crate::{
    components::Components,
    parse::line_at,
    tree::{File, Tree},
};

pub(crate) const CHECKS: [Check; 6] =
    [Check::Structure, Check::HiddenText, Check::AutoRun, Check::Instructions, Check::Code, Check::SupplyChain];

/// How many places a finding lists. The rest is only counted.
const MAX_LOCATIONS: usize = 5;

pub(crate) struct Analysis {
    pub findings: Vec<Finding>,
    pub abilities: Vec<Ability>,
    pub coverage: Coverage,
    pub needs: Needs,
    pub plugin_map: Option<PluginMap>,
    pub privacy: skillscanner_api::DevicePrivacy,
}

/// `referenced`: the files are scripts that a settings entry calls, not files of the item itself.
pub(crate) fn analyse(
    tree: &Tree,
    components: Components,
    referenced: bool,
    is_plugin: bool,
    cancel: &AtomicBool,
) -> Analysis {
    let mut findings = components.findings;
    let mut about_files = Vec::new();
    let mut parts = Vec::new();
    let gaps = tree.gaps.iter().chain(&tree.stopped).chain(&components.gaps).cloned().collect();
    let mut coverage = Coverage { gaps, ..Coverage::default() };
    let mut texts = Vec::new();

    about_files.extend(structure::links(tree, &mut coverage.gaps));
    for file in &tree.files {
        about_files.extend(hidden::path(&file.path));
        let kind = structure::classify(file);
        if is_plugin && let Some(part) = plugin::file(file, &kind, &components.pages) {
            parts.push((part, file.path.as_str()));
        }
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
                texts.push((file, text));
            }
            Kind::Media => coverage.identified += 1,
            Kind::Program(kind) => {
                coverage.gaps.push(unread(file, format!("{kind}, contents not analysed")));
            }
            Kind::Archive(kind) => coverage.gaps.push(unread(file, format!("{kind}, not opened"))),
            Kind::Unknown => coverage.gaps.push(unread(file, "unknown file type".into())),
        }
    }
    findings.extend(grouped(about_files));
    let followed = behaviour::follow(tree, &texts, &components.starts, cancel);
    let privacy = code::privacy::summary(
        followed
            .units
            .iter()
            .filter(|unit| !matches!(unit.role, units::Role::About | units::Role::Test))
            .map(|unit| &unit.out.privacy),
    );
    let plugin_map = is_plugin.then(|| plugin::build(&components.starts, parts, &followed));
    let mut about_text = Vec::new();
    for (file, text) in &texts {
        let role = units::role(&file.path, texts.len() == 1);
        let code = followed.units.iter().find(|unit| unit.start.is_none() && unit.path == file.path);
        let found = match (units::content(&file.path), code) {
            (units::Content::Page, _) => instructions::page(&file.path, text, role),
            (units::Content::Settings, _) => {
                let settings = instructions::in_settings(text);
                instructions::texts(&file.path, settings.iter().map(|(line, text)| (*line, text.as_str())), role)
            }
            (_, Some(unit)) => {
                let texts = unit.out.texts.iter().map(|(line, text)| (*line, text.as_str()));
                instructions::texts(&file.path, texts, role)
            }
            _ => continue,
        };
        about_text.push((file.path.as_str(), found.1));
        findings.extend(found.0);
    }
    for (location, text) in &components.texts {
        let line = location.line.unwrap_or(1);
        for mut found in hidden::text(&location.path, text) {
            found.locations = vec![location.clone()];
            findings.push(found);
        }
        let (found, _) = instructions::texts(&location.path, [(line, text.as_str())], units::Role::Loaded);
        findings.extend(found);
    }
    let supply = supply::check(tree, &texts, &followed, &components.starts);
    findings.extend(grouped(supply.findings));
    coverage.gaps.extend(supply.gaps);
    findings.extend(behaviour::broken_promise(&followed.units, description(&texts)));
    findings.extend(behaviour::intent(&followed.units, &about_text));
    let (starts, mut abilities) = autorun::check(&followed, &components.starts, &components.grants);
    findings.extend(starts);
    findings.extend(grouped(followed.findings));
    abilities.extend(components.abilities);
    abilities.extend(followed.abilities);
    abilities.extend(supply.abilities);
    coverage.gaps.extend(followed.gaps);

    coverage.files = coverage.analysed + coverage.identified + coverage.gaps.iter().map(|gap| gap.files).sum::<usize>();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.confidence.cmp(&a.confidence)));
    Analysis { findings, abilities, coverage, needs: supply.needs, plugin_map, privacy }
}

/// Checks a text that agents read, but that is in no file, such as the description of a tool.
pub(crate) fn spoken(path: &str, text: &str) -> Vec<Finding> {
    let mut findings = hidden::text(path, text);
    findings.extend(instructions::texts(path, [(1, text)], units::Role::Loaded).0);
    findings
}

/// What the item says about itself: the `description` of its SKILL.md or manifest.
fn description<'a>(texts: &'a [(&'a File, Cow<'a, str>)]) -> Option<(&'a str, u32, &'a str)> {
    texts.iter().find_map(|(file, text)| {
        let is_page = file.path == "SKILL.md" || file.path.ends_with("/SKILL.md");
        let is_manifest = file.path.ends_with("plugin.json");
        let rest = if is_page { text.strip_prefix("---")? } else { text };
        let head = if is_page { rest.split("\n---").next()? } else { rest };
        let start = head.find("description").filter(|_| is_page || is_manifest)?;
        let offset = text.len() - rest.len() + start;
        let found = &head[start..];
        // A description can go on over several lines.
        let end = found.char_indices().nth(1_500).map_or(found.len(), |(end, _)| end);
        Some((file.path.as_str(), line_at(text, offset), &found[..end]))
    })
}

/// Files that a person could read, the most important first: what the agent loads, then code, then
/// the rest.
pub(crate) fn readable(tree: &Tree) -> Vec<(&File, Cow<'_, str>)> {
    let mut texts = Vec::new();
    for file in &tree.files {
        if let Kind::Text(text, _) = structure::classify(file) {
            let order = match units::role(&file.path, tree.files.len() == 1) {
                units::Role::Loaded => 0,
                units::Role::Script => 1,
                units::Role::Reference => 2,
                units::Role::About => 3,
                units::Role::Test => 4,
            };
            texts.push((order, file, text));
        }
    }
    texts.sort_by_key(|(order, _, text)| (*order, text.len()));
    texts.into_iter().map(|(_, file, text)| (file, text)).collect()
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
