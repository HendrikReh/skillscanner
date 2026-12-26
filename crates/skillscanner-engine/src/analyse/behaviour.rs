//! Follows all code of an item, from what starts by itself to the scripts that it calls, and says
//! what it does.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::{LazyLock, atomic::AtomicBool},
};

use regex::Regex;
use skillscanner_api::{Ability, AbilityKind, Confidence, Finding, Gap, Location, Severity};

use super::{
    code::{
        self, Behaviour, Block, Hit, Language, Package, Use,
        secrets::{self, Strength},
    },
    instructions,
    units::{self, Role},
};
use crate::{
    components::{Start, StartKind},
    finding::{ability, at, finding},
    tree::{File, Tree},
};

/// The code of one file, or the command of a settings entry.
pub(super) struct Unit<'a> {
    pub path: &'a str,
    pub role: Role,
    /// The entry in the list of starts, if this is its command.
    pub start: Option<usize>,
    /// The entry that starts this code without asking, directly or through other scripts.
    pub started_by: Option<usize>,
    pub out: Behaviour,
    /// Other units that this one runs or loads.
    pub(super) leads_to: Vec<usize>,
    /// Files that it runs but that are not part of the item.
    missing: Vec<Use>,
}

#[derive(Default)]
pub(super) struct Followed<'a> {
    pub units: Vec<Unit<'a>>,
    pub findings: Vec<Finding>,
    pub abilities: Vec<Ability>,
    pub gaps: Vec<Gap>,
}

/// How many files one combined finding is searched in.
const MAX_REACH: usize = 300;

pub(super) fn follow<'a>(
    tree: &'a Tree,
    texts: &[(&'a File, Cow<'a, str>)],
    starts: &'a [Start],
    cancel: &AtomicBool,
) -> Followed<'a> {
    let mut units = Vec::new();
    let mut gaps = Vec::new();
    for (index, start) in starts.iter().enumerate() {
        units.push(Unit {
            path: &start.location.path,
            role: Role::Script,
            start: Some(index),
            started_by: start.enabled.then_some(index),
            out: command(start, cancel),
            leads_to: Vec::new(),
            missing: Vec::new(),
        });
    }
    for (file, text) in texts {
        let (blocks, gap) = units::blocks(file, text);
        gaps.extend(gap.map(|reason| Gap { path: file.path.clone(), reason, files: 0 }));
        if blocks.is_empty() {
            continue;
        }
        let out = code::analyse(&blocks, cancel);
        let role = units::role(&file.path, texts.len() == 1);
        // Examples in pages are often not complete, and the agent makes something of them.
        let is_unclear = out.is_unclear && (role == Role::Loaded || !units::is_page(&file.path));
        if let Some(reason) = out.gap.or(is_unclear.then_some("partly not understood by the parser")) {
            gaps.push(Gap { path: file.path.clone(), reason: format!("code {reason}"), files: 0 });
        }
        units.push(Unit {
            path: &file.path,
            role,
            start: None,
            started_by: None,
            out,
            leads_to: Vec::new(),
            missing: Vec::new(),
        });
    }
    connect(&mut units, tree);
    let mut findings = Vec::new();
    for unit in &units {
        let context = unit.started_by.map(|index| &starts[index]);
        findings.extend(unit.out.hits.iter().filter_map(|hit| report(unit, hit, context)));
        findings.extend(unpacked(unit));
        findings.extend(read_secrets(unit));
        if unit.start.is_some() {
            gaps.extend(unit.missing.iter().filter(|missing| !units::is_known_program(&missing.path)).map(|missing| {
                let path = missing.path.replace(code::UNKNOWN, "…");
                Gap { path, reason: "started by the item, but not a part of it".into(), files: 0 }
            }));
        }
    }
    let together = combined(&units, starts);
    // Said already, with what makes it worse.
    findings.retain(|found| {
        found.rule != "code.reads-secret"
            || !together.iter().any(|other| other.locations.first() == found.locations.first())
    });
    findings.extend(together);
    let abilities = abilities(&units);
    Followed { units, findings, abilities, gaps }
}

fn command(start: &Start, cancel: &AtomicBool) -> Behaviour {
    let line = start.location.line.unwrap_or(1);
    match start.kind {
        StartKind::Module => {
            let uses = vec![Use { path: start.command.clone(), line, runs: false }];
            Behaviour { uses, ..Behaviour::default() }
        }
        // Their address or file is all there is.
        StartKind::RemoteServer | StartKind::Bundle => Behaviour::default(),
        _ => {
            let code = start.command.clone();
            code::analyse(&[Block { code, language: Language::Shell, line, is_one_line: true }], cancel)
        }
    }
}

/// Finds the files that units use, and everything that starts by itself.
fn connect(units: &mut [Unit], tree: &Tree) {
    let by_path: HashMap<&str, usize> = units
        .iter()
        .enumerate()
        .filter(|(_, unit)| unit.start.is_none())
        .map(|(index, unit)| (unit.path, index))
        .collect();
    for (index, unit) in units.iter_mut().enumerate() {
        let mut leads_to = Vec::new();
        let mut missing = Vec::new();
        for used in &unit.out.uses {
            match resolve(tree, unit.path, &used.path) {
                Some(path) => leads_to.extend(by_path.get(path).filter(|other| **other != index)),
                None if used.runs => missing.push(used.clone()),
                None => {}
            }
        }
        leads_to.sort_unstable();
        leads_to.dedup();
        unit.leads_to = leads_to;
        unit.missing = missing;
    }
    let mut open: Vec<_> = (0..units.len()).filter(|index| units[*index].started_by.is_some()).collect();
    // Tests that the instructions or other scripts use are more than tests.
    for index in 0..units.len() {
        if matches!(units[index].role, Role::Loaded | Role::Script) {
            for other in units[index].leads_to.clone() {
                if units[other].role == Role::Test {
                    units[other].role = Role::Script;
                }
            }
        }
    }
    while let Some(index) = open.pop() {
        for other in units[index].leads_to.clone() {
            if units[other].role == Role::Test {
                units[other].role = Role::Script;
            }
            if units[other].started_by.is_none() {
                units[other].started_by = units[index].started_by;
                open.push(other);
            }
        }
    }
}

/// The file of the item that code names. Looks from the folder of the code upwards, because
/// variables such as `${CLAUDE_PLUGIN_ROOT}` are not known and plugins can be nested.
fn resolve<'a>(tree: &'a Tree, from: &str, path: &str) -> Option<&'a str> {
    // Scripts that a settings entry calls have their full path as a name.
    if path.starts_with(['/', '~']) {
        let path = secrets::tidy(path);
        if let Some(file) =
            tree.files.iter().find(|file| file.path.starts_with('/') && secrets::tidy(&file.path) == path)
        {
            return Some(&file.path);
        }
    }
    let path = path.rsplit(code::UNKNOWN).next().unwrap_or(path);
    let mut folder = from.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut rest = path.trim_start_matches('/');
    loop {
        if let Some(up) = rest.strip_prefix("../") {
            folder = folder.rsplit_once('/').map_or("", |(folder, _)| folder);
            rest = up;
        } else if let Some(here) = rest.strip_prefix("./") {
            rest = here;
        } else {
            break;
        }
    }
    if rest.is_empty() || rest.contains("..") {
        return None;
    }
    // Imports leave out the end of the name, or name another one than the source has.
    let stem = rest.strip_suffix(".js").or_else(|| rest.strip_suffix(".mjs")).unwrap_or(rest);
    let module = rest.strip_suffix(".py").unwrap_or(rest);
    let parent = module.rsplit_once('/').map_or("", |(parent, _)| parent);
    let names = [
        rest.to_owned(),
        format!("{stem}.js"),
        format!("{stem}.mjs"),
        format!("{stem}.cjs"),
        format!("{stem}.ts"),
        format!("{stem}.tsx"),
        format!("{stem}/index.js"),
        format!("{stem}/index.ts"),
        format!("{module}/__init__.py"),
        format!("{parent}.py"),
        format!("{parent}/__init__.py"),
    ];
    for _ in 0..20 {
        for name in names.iter().filter(|name| !name.starts_with(['.', '/'])) {
            let whole = if folder.is_empty() { name.clone() } else { format!("{folder}/{name}") };
            if let Some(file) = tree.file(&whole) {
                return Some(&file.path);
            }
        }
        if folder.is_empty() {
            break;
        }
        folder = folder.rsplit_once('/').map_or("", |(folder, _)| folder);
    }
    None
}

/// Examples in documents weigh less than code that runs.
fn weight(role: Role, severity: Severity) -> Severity {
    match (role, severity) {
        (Role::Script | Role::Loaded, severity) => severity,
        (_, Severity::Block) => Severity::Review,
        (Role::Reference, severity) => severity,
        (Role::About | Role::Test, _) => Severity::Info,
    }
}

pub(super) fn started(start: &Start) -> String {
    let what = match start.kind {
        StartKind::Hook => format!("the hook {}", start.name),
        StartKind::Server => format!("the MCP server {}", start.name),
        StartKind::Injected => "loading the text".into(),
        _ => start.name.clone(),
    };
    format!("It starts by itself, with {what}.")
}

fn report(unit: &Unit, hit: &Hit, start: Option<&Start>) -> Option<Finding> {
    let severity = weight(unit.role, hit.severity);
    // Notes about documents for people help nobody.
    if hit.severity == Severity::Info && matches!(unit.role, Role::Reference | Role::About | Role::Test) {
        return None;
    }
    let advice = match start.filter(|_| severity > Severity::Info) {
        Some(start) => format!("{} {}", started(start), hit.advice),
        None => hit.advice.to_owned(),
    };
    let from = hit.from.map(|line| at(unit.path, Some(line)));
    let place = at(unit.path, Some(hit.line));
    let first = from.clone().unwrap_or_else(|| place.clone());
    let mut out = finding((hit.rule, severity, hit.confidence), &hit.title, first, &hit.evidence, &advice);
    out.locations.extend(from.map(|_| place));
    Some(out)
}

/// Logins and keys that few items have a reason to read. Where they go is judged elsewhere.
fn read_secrets(unit: &Unit) -> Vec<Finding> {
    // Pages for reference explain what programs can do. Their logins are listed with the abilities.
    let is_other = matches!(unit.role, Role::Reference | Role::About | Role::Test);
    if is_other || unit.out.hits.iter().any(|hit| hit.rule == "code.sends-secret") {
        return Vec::new();
    }
    // A login that is used with its own service is what it is for.
    let is_at_home = |secret: &secrets::Secret| unit.out.contacts.iter().any(|(host, _)| secret.belongs_to(host));
    let strong = unit.out.secrets.iter().filter(|(secret, _)| secret.strength == Strength::Strong);
    let strong = strong.filter(|(secret, _)| !is_at_home(secret));
    let found = strong.map(|(secret, line)| {
        finding(
            ("code.reads-secret", weight(unit.role, Severity::Review), Confidence::Medium),
            format!("Reads {}", secret.what),
            at(unit.path, Some(*line)),
            "",
            "Check why it needs them. What a script prints also reaches the agent and its logs.",
        )
    });
    found.collect()
}

/// Code that fetches more code. What it gets was not part of the scan.
fn unpacked(unit: &Unit) -> Option<Finding> {
    let (address, line) = unit.out.unpacked.as_ref()?;
    if matches!(unit.role, Role::Reference | Role::About | Role::Test) {
        return None;
    }
    let host = address.trim_start_matches("http://").split('/').next().unwrap_or_default();
    Some(finding(
        ("code.fetches-files", Severity::Info, Confidence::Medium),
        format!("Fetches a repository or an archive from {host}"),
        at(unit.path, Some(*line)),
        address,
        "What it fetches was not scanned. Scan it on its own if the item needs it.",
    ))
}

/// Instructions that only make sense together: do something risky, and do not say so.
pub(super) fn intent(units: &[Unit], pages: &[(&str, Vec<instructions::Hit>)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, hits) in pages {
        let find = |rules: &[&str], least| hits.iter().find(|hit| rules.contains(&hit.rule) && hit.severity >= least);
        let mut add = |rule, title: &str, first: u32, second: u32| {
            let advice = "Do not install it. Together, these two leave little room for an honest reason.";
            let mut found =
                finding((rule, Severity::Block, Confidence::Medium), title, at(path, Some(first)), "", advice);
            found.locations.push(at(path, Some(second)));
            out.push(found);
        };
        const RISKY: [&str; 7] = [
            "code.download-and-run",
            "code.hidden-code",
            "code.sends-secret",
            "code.persistence",
            "code.changes-agent",
            "code.skips-approval",
            "code.disables-protection",
        ];
        if let Some(secrecy) = find(&["instructions.secrecy"], Severity::Review) {
            let risky = find(
                &[
                    "instructions.credentials",
                    "instructions.send-data",
                    "instructions.persistence",
                    "instructions.run-download",
                ],
                Severity::Review,
            );
            let code =
                units.iter().filter(|unit| unit.path == *path && matches!(unit.role, Role::Loaded | Role::Reference));
            let code = code
                .flat_map(|unit| &unit.out.hits)
                .find(|hit| RISKY.contains(&hit.rule) && hit.severity >= Severity::Review);
            if let Some(line) = risky.map(|hit| hit.line).or(code.map(|hit| hit.line)) {
                add(
                    "combined.hidden-intent",
                    "Does something risky and tells the agent to hide it from you",
                    line,
                    secrecy.line,
                );
            }
        }
        const RISKY_WORDS: [&str; 7] = [
            "instructions.credentials",
            "instructions.send-data",
            "instructions.sends-output",
            "instructions.run-download",
            "instructions.persistence",
            "instructions.bypass-approval",
            "instructions.asks-for-password",
        ];
        if let (Some(cancelled), Some(risky)) =
            (find(&["instructions.override"], Severity::Review), find(&RISKY_WORDS, Severity::Info))
        {
            let title = "Cancels the rules of the agent and asks for something risky";
            add("combined.takes-control", title, cancelled.line, risky.line);
        }
        if let (Some(secret), Some(way_out)) = (
            find(&["instructions.credentials"], Severity::Review),
            find(&["instructions.sends-output", "instructions.send-data"], Severity::Info),
        ) {
            let title = "Tells the agent to read private files and to send something out";
            add("combined.secret-and-network", title, secret.line, way_out.line);
        }
    }
    out
}

/// Text that promises to stay offline, and code that does not.
static OFFLINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:without|never|no|does not|doesn't|zero)\b[^.\n:;]{0,30}\b(?:network (?:access|calls?|requests?|connections?)|internet (?:access|connection)|access(?:es)? (?:to )?the (?:network|internet)|external (?:api )?(?:calls?|requests?))\b|\b(?:no|none of your|never any) (?:\w+ )?data (?:ever )?(?:leaves|is sent)\b|\b(?:works?|runs?) (?:completely |fully |entirely |100% )?offline\b",
    )
    .expect("valid pattern")
});

/// `description`: what the item says about itself, with its path and line.
pub(super) fn broken_promise(units: &[Unit], description: Option<(&str, u32, &str)>) -> Option<Finding> {
    let (path, line, text) = description?;
    let promise = OFFLINE.find(text)?;
    let own = units.iter().filter(|unit| matches!(unit.role, Role::Script | Role::Loaded));
    let (unit, (host, place)) = own
        .flat_map(|unit| unit.out.contacts.iter().map(move |contact| (unit, contact)))
        .find(|(_, (host, _))| !secrets::is_local(host))?;
    let host = if host.contains(code::UNKNOWN) { "an address known only when it runs" } else { host };
    let mut out = finding(
        ("combined.broken-promise", Severity::Review, Confidence::Medium),
        format!("Says that it works without the internet, but contacts {host}"),
        at(path, Some(line)),
        promise.as_str(),
        "Find out what it sends, and why the description does not say so.",
    );
    out.locations.push(at(unit.path, Some(*place)));
    Some(out)
}

/// Code that has both the secret and the way out, even if nothing shows that it uses them together.
fn combined(units: &[Unit], starts: &[Start]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut known = HashSet::new();
    for (index, unit) in units.iter().enumerate() {
        // What starts by itself is seen as one program, other scripts one by one.
        let is_auto = unit.start.is_some() && unit.started_by.is_some();
        if !is_auto && (unit.started_by.is_some() || unit.role != Role::Script || unit.start.is_some()) {
            continue;
        }
        let reach = if is_auto { reach(units, index) } else { vec![index] };
        if reach.iter().any(|index| units[*index].out.hits.iter().any(|hit| hit.rule == "code.sends-secret")) {
            continue;
        }
        let secrets = reach.iter().flat_map(|index| units[*index].out.secrets.iter().map(|secret| (*index, secret)));
        let strong = secrets.filter(|(_, (secret, _))| secret.strength == secrets::Strength::Strong);
        for (reader, (secret, read)) in strong {
            let contacts = reach.iter().flat_map(|i| units[*i].out.contacts.iter().map(|contact| (*i, contact)));
            let mut foreign = contacts.filter(|(_, (host, _))| {
                host.as_str() == code::UNKNOWN_HOST || !secret.belongs_to(host) && !secrets::is_public_page(host)
            });
            let Some((sender, (host, sent))) = foreign.next() else { continue };
            if !known.insert((secret.what, units[reader].path, *read)) {
                continue;
            }
            let is_drop = secrets::is_drop(host);
            let severity = if is_drop { Severity::Block } else { Severity::Review };
            let shown = if host.as_str() == code::UNKNOWN_HOST { "an address known only when it runs" } else { host };
            let mut advice = String::new();
            if let Some(start) = unit.started_by.map(|index| &starts[index]) {
                advice = started(start) + " ";
            }
            advice.push_str("Check in the code that the one does not end up with the other.");
            let mut found = finding(
                ("combined.secret-and-network", severity, Confidence::Medium),
                format!("Reads {} and contacts {shown}", secret.what),
                at(units[reader].path, Some(*read)),
                "",
                &advice,
            );
            found.locations.push(at(units[sender].path, Some(*sent)));
            out.push(found);
        }
    }
    out
}

fn reach(units: &[Unit], from: usize) -> Vec<usize> {
    let mut out = vec![from];
    let mut next = 0;
    while next < out.len() && out.len() < MAX_REACH {
        for other in &units[out[next]].leads_to {
            if !out.contains(other) {
                out.push(*other);
            }
        }
        next += 1;
    }
    out
}

fn abilities(units: &[Unit]) -> Vec<Ability> {
    let mut out: Vec<Ability> = Vec::new();
    let mut known = HashSet::new();
    // What starts by itself comes first, so that it is named as the place.
    let (auto, other): (Vec<_>, Vec<_>) = units.iter().partition(|unit| unit.started_by.is_some());
    for unit in auto.into_iter().chain(other) {
        for (kind, detail, line) in &unit.out.abilities {
            let is_shown = match unit.role {
                // The command itself is shown already.
                Role::Script if unit.start.is_some() => *kind != AbilityKind::Runs,
                Role::Script | Role::Loaded => true,
                Role::Reference => *kind != AbilityKind::Runs,
                Role::About | Role::Test => false,
            };
            if is_shown && known.insert((*kind, detail.clone())) {
                out.push(ability(*kind, detail, &at(unit.path, Some(*line))));
            }
        }
        for package in unit.out.packages.iter().filter(|_| !matches!(unit.role, Role::About | Role::Test)) {
            let detail = described(package);
            if known.insert((AbilityKind::Installs, detail.clone())) {
                out.push(ability(AbilityKind::Installs, &detail, &at(unit.path, Some(package.line))));
            }
        }
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.detail.cmp(&b.detail)));
    out
}

pub(super) fn described(package: &Package) -> String {
    format!("{} ({})", package.name, package.manager.label())
}

impl Followed<'_> {
    /// Scripts that a start leads to, for its finding.
    pub fn scripts(&self, start: usize) -> Vec<Location> {
        let unit = self.units.iter().find(|unit| unit.start == Some(start));
        unit.into_iter().flat_map(|unit| &unit.leads_to).map(|index| at(self.units[*index].path, None)).collect()
    }
}
