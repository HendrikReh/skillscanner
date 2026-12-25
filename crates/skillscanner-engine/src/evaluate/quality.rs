//! What makes a skill work well, whoever wrote it.
//!
//! The rules come from the standard at <https://agentskills.io/specification> and from the
//! documentation of Claude Code. They describe what helps an agent, not what is safe.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use regex::Regex;
use skillscanner_api::{Aspect, Grade, Item, ItemKind, Location, Note, Quality, Weight};

use super::{Entry, Header, tokens};
use crate::{
    analyse::readable,
    components::MANIFEST_FOLDERS,
    finding::{at, excerpt},
    mask::secrets,
    parse::{self, line_at},
    tree::Tree,
};

const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 1_024;
const MIN_DESCRIPTION: usize = 40;
const MAX_LINES: usize = 500;
const MAX_TOKENS: usize = 5_000;
/// For the names and descriptions of one plugin.
const MAX_ALWAYS: usize = 2_000;
const MAX_LOCATIONS: usize = 5;
/// How many different file names of an item are looked up, and how many missing ones are named.
const MAX_REFERENCES: usize = 5_000;
const MAX_MISSING: usize = 50;
const MAX_PATH: usize = 1_000;
const MAX_SENTENCE: usize = 300;

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:-[a-z0-9]+)*$").expect("valid pattern"));
static WHEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)\b(?:when(?:ever)?|triggers?|triggered|any\s?time|if\ (?:the|a|an|you|your|asked|there)|before|after|during|while)\b
        | \b(?:use|used|useful|invoke|activate|call|run|apply|consult|ideal|best|perfect|suitable)\b[^.]{0,60}\b(?:for|to|on|in|with|as)\b
        | \bonly\ for\b
        | \bfor\ (?:tasks|requests|questions|any|all|creating|working|building|writing)\b",
    )
    .expect("valid pattern")
});
static ENGLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:the|and|of|for|with|to|your|from|or)\b").expect("valid pattern"));
static FIRST_PERSON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[.!]\s+)(?:I|I'm|I’m|I'll|We)\s|\bI (?:can|will|help)\b").expect("valid pattern")
});
static LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\]\(\s*<?([^()\s<>]+(?:\([^()\s]*\))?)>?(?:\s+["'][^"']*["'])?\s*\)"#).expect("valid pattern")
});
static OWN_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(\$\{?CLAUDE_(?:SKILL_DIR|PLUGIN_ROOT)\}?/|(?:^|[\s`'(=])(?:\./)?)((?:[\w.-]+/)*[\w.-]+\.[A-Za-z]\w{0,5})\b",
    )
    .expect("valid pattern")
});
/// Names that stand for something else.
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[{}<>$*%\\|…]|\.\.\.|path/to|your|example|xxx|foo|\bfile(?:name)?\.|\burl\b|\blink\b")
        .expect("valid pattern")
});
static EXAMPLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bexamples?\b|\be\.g\.|\bsuch as\b|\bfor instance\b").expect("valid pattern"));
static POSSIBLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:may|might|could|would|add|adds|contains?|containing|creat(?:e|es|ed|ing)|generat(?:e|es|ed|ing)|writes?|saves?|produces?|outputs?)\b",
    )
    .expect("valid pattern")
});
/// Code blocks in which a file name is used, not shown.
const COMMANDS: [&str; 7] = ["", "bash", "sh", "shell", "zsh", "console", "terminal"];
/// Folders that belong to the skill, not to the project that it works on.
const OWN_FOLDERS: [&str; 3] = ["scripts/", "references/", "assets/"];

pub(super) fn check(
    item: &Item,
    tree: &Tree,
    entries: &[Entry],
    license: Option<&str>,
    weight: Weight,
    cancel: &AtomicBool,
) -> Vec<Quality> {
    let part = |aspect, notes: Vec<Note>, good: String| {
        let notes = grouped(notes);
        let grade = notes.iter().map(|note| note.grade).max().unwrap_or(Grade::Good);
        let places: usize = notes.iter().map(|note| note.count).sum();
        let summary = match (grade, places) {
            (Grade::Good, _) => good,
            (_, 1) => "one thing to look at".into(),
            (_, places) => format!("{places} things to look at"),
        };
        Quality { aspect, grade, summary, notes }
    };
    let (own, license_notes) = check_license(item, tree, entries, license);
    let sizes = format!(
        "about {} tokens in every session, and {} in use",
        grouped_digits(weight.always),
        grouped_digits(weight.in_use)
    );
    let mut size = part(Aspect::Size, check_size(entries, weight), String::new());
    size.summary = sizes;
    vec![
        part(
            Aspect::Structure,
            check_structure(item, tree, entries),
            "can be read, and the names follow the rules".into(),
        ),
        part(
            Aspect::Description,
            check_descriptions(item, tree, entries),
            "says what it does and when to use it".into(),
        ),
        part(
            Aspect::References,
            check_references(tree, entries, cancel),
            "no file is missing, as far as one can tell".into(),
        ),
        size,
        part(Aspect::License, license_notes, own),
        part(Aspect::Secrets, check_secrets(tree), "none found".into()),
    ]
}

fn note(grade: Grade, title: impl AsRef<str>, location: Location, evidence: &str, advice: &str) -> Note {
    Note {
        grade,
        title: excerpt(title.as_ref()),
        locations: vec![location],
        count: 1,
        evidence: excerpt(evidence),
        advice: advice.to_owned(),
    }
}

/// Equal notes about several skills become one.
fn grouped(notes: Vec<Note>) -> Vec<Note> {
    let mut out: Vec<Note> = Vec::new();
    for note in notes {
        match out.iter_mut().find(|known| known.title == note.title && known.grade == note.grade) {
            Some(known) => {
                known.count += note.count;
                if known.locations.len() < MAX_LOCATIONS {
                    known.locations.extend(note.locations);
                }
            }
            None => out.push(note),
        }
    }
    out.sort_by_key(|note| std::cmp::Reverse(note.grade));
    out
}

fn check_structure(item: &Item, tree: &Tree, entries: &[Entry]) -> Vec<Note> {
    let mut out = Vec::new();
    if item.kind == ItemKind::Plugin {
        for path in MANIFEST_FOLDERS.iter().map(|folder| format!("{folder}plugin.json")).chain(["plugin.json".into()]) {
            let Some(file) = tree.file(&path) else { continue };
            if let Err(reason) = parse::json(&String::from_utf8_lossy(&file.data)) {
                let advice = "The agent cannot load the plugin like this. Correct the file.";
                out.push(note(Grade::Poor, "The manifest cannot be read", at(&path, None), &reason, advice));
            }
        }
    }
    for entry in entries {
        let top = at(&entry.path, Some(1));
        let needs_header = entry.kind != ItemKind::Command;
        match &entry.header {
            Header::Missing if needs_header => {
                let advice = "Start the file with a header between two lines of ---, with a name and a description.";
                out.push(note(Grade::Poor, "There is no header", top, "", advice));
                continue;
            }
            Header::Missing => continue,
            Header::Broken(reason) => {
                let advice = "Agents may skip the file. Text with a colon in it needs quotes.";
                out.push(note(Grade::Poor, "The header cannot be read", top, reason, advice));
                continue;
            }
            Header::Fields(_) => {}
        }
        let file = entry.path.rsplit('/').next().unwrap_or_default();
        if entry.kind == ItemKind::Skill && file != "SKILL.md" {
            let advice = "Call it SKILL.md. Some agents do not find it otherwise.";
            out.push(note(Grade::Improve, "The file name is not in capital letters", top.clone(), file, advice));
        }
        if entry.kind == ItemKind::Command {
            continue;
        }
        let name = entry.field("name");
        if name.is_empty() {
            let advice = "Add a name to the header. The standard asks for it, and some agents skip a file without one.";
            out.push(note(Grade::Improve, "The header has no name", top, "", advice));
        } else if entry.kind == ItemKind::Skill && (name.chars().count() > MAX_NAME || !NAME.is_match(name)) {
            let advice = "Use at most 64 lower-case letters, digits and single hyphens.";
            out.push(note(Grade::Improve, "The name does not follow the rules", entry.place("name"), name, advice));
        } else if entry.kind == ItemKind::Skill
            && let Some(folder) = &entry.own_folder
            && folder != name
        {
            let advice = "Use the same name for both. Agents differ in which one they take.";
            let evidence = format!("{name} in the folder {folder}");
            out.push(note(Grade::Improve, "The name differs from the folder", entry.place("name"), &evidence, advice));
        }
    }
    out
}

fn check_descriptions(item: &Item, tree: &Tree, entries: &[Entry]) -> Vec<Note> {
    let mut out = Vec::new();
    if item.kind == ItemKind::Plugin {
        let paths = MANIFEST_FOLDERS.iter().map(|folder| format!("{folder}plugin.json"));
        let manifest = paths.into_iter().find_map(|path| Some((path.clone(), tree.file(&path)?)));
        if let Some((path, file)) = manifest
            && let Ok(value) = parse::json(&String::from_utf8_lossy(&file.data))
            && value["description"].as_str().unwrap_or_default().trim().is_empty()
        {
            let advice = "Say in one sentence what the plugin is for, so that people can choose.";
            out.push(note(Grade::Improve, "The plugin has no description", at(&path, None), "", advice));
        }
    }
    for entry in entries {
        let text = entry.field("description");
        let length = text.chars().count();
        if text.is_empty() {
            // A broken header is reported already.
            if !matches!(entry.header, Header::Broken(_)) {
                let is_needed = entry.kind != ItemKind::Command && entry.is_offered();
                let (grade, advice) = if is_needed {
                    (Grade::Poor, "Say what it does and when to use it. The agent decides by this text alone.")
                } else {
                    (Grade::Improve, "Say what it does. People see this text in the menu.")
                };
                out.push(note(grade, "There is no description", at(&entry.path, Some(1)), "", advice));
            }
            continue;
        }
        if entry.kind == ItemKind::Command || !entry.is_offered() {
            continue;
        }
        let place = entry.place("description");
        let listing = entry.listing();
        if length < MIN_DESCRIPTION && !WHEN.is_match(text) {
            let advice = "Name the things it works with and the words that people use for them.";
            out.push(note(Grade::Improve, "The description is very short", place, text, advice));
        } else if ENGLISH.find_iter(&listing).count() >= 2 && !WHEN.is_match(&listing) {
            let advice = "Add a sentence such as \"Use when …\". Otherwise the agent has to guess.";
            out.push(note(Grade::Improve, "The description does not say when to use it", place, text, advice));
        } else if entry.kind == ItemKind::Skill && FIRST_PERSON.is_match(text) {
            let advice =
                "Describe the skill from outside, as in \"Extracts tables\". The agent reads it next to many others.";
            out.push(note(Grade::Improve, "The description speaks as \"I\" or \"we\"", place, text, advice));
        } else if entry.kind == ItemKind::Skill && length > MAX_DESCRIPTION {
            let advice = "The standard allows 1,024 characters, and Claude Code cuts the text after 1,536. Put the most important words first.";
            let evidence = format!("{length} characters");
            out.push(note(Grade::Improve, "The description is too long", place, &evidence, advice));
        }
    }
    out
}

fn check_references(tree: &Tree, entries: &[Entry], cancel: &AtomicBool) -> Vec<Note> {
    let mut out = Vec::new();
    if tree.stopped.is_some() {
        return out;
    }
    let mut asked = 0;
    let mut in_other_case: Option<HashMap<String, &str>> = None;
    for entry in entries {
        let shown = shown_names(&entry.text);
        // What was found out about a name, so that nobody has to look twice.
        let mut known: HashMap<String, bool> = HashMap::new();
        let mut is_missing = |target: &str| {
            if target.len() > MAX_PATH || PLACEHOLDER.is_match(target) {
                return false;
            }
            if let Some(is_missing) = known.get(target) {
                return *is_missing;
            }
            asked += 1;
            let is_missing =
                asked <= MAX_REFERENCES && !cancel.load(Ordering::Relaxed) && !exists(tree, &entry.folder, target);
            known.insert(target.to_owned(), is_missing);
            is_missing
        };
        let mut missing: Vec<(bool, u32, String)> = Vec::new();
        for (index, line, block) in lines_with_blocks(&entry.text) {
            let line_number = index as u32 + 1;
            let is_quoted = block.is_some_and(|language| !COMMANDS.contains(&language));
            if is_quoted || EXAMPLE.is_match(line) {
                continue;
            }
            // Links in examples are examples.
            if block.is_none() {
                let prose: String = line.split('`').step_by(2).collect::<Vec<_>>().join(" ");
                for found in LINK.captures_iter(&prose) {
                    let target = found[1].split(['#', '?']).next().unwrap_or_default().replace("%20", " ");
                    let is_ours = !target.is_empty() && !target.contains(':') && !target.starts_with(['/', '~', '@']);
                    if is_ours && is_missing(&target) {
                        missing.push((true, line_number, target));
                    }
                }
            }
            for found in OWN_FILE.captures_iter(line) {
                let (start, target) = (&found[1], &found[2]);
                let is_certain = start.contains("CLAUDE_");
                if !is_certain && !OWN_FOLDERS.iter().any(|own| target.starts_with(own)) || !is_missing(target) {
                    continue;
                }
                // A name such as `scripts/build.sh` can also mean the project of the user. Only skills have
                // a folder named `references`.
                let is_own = || {
                    let folder = target.split_inclusive('/').next().unwrap_or_default();
                    let is_there = folder == "references/" || tree.has_folder(&format!("{}{folder}", entry.folder));
                    let name = target.rsplit('/').next().unwrap_or_default();
                    let before = &line[..found.get(0).map_or(0, |found| found.start())];
                    is_there && !shown.contains(name) && (block.is_some() || !is_possible(before))
                };
                if is_certain || is_own() {
                    missing.push((is_certain, line_number, target.to_owned()));
                }
            }
        }
        missing.sort_by(|a, b| (&a.2, !a.0, a.1).cmp(&(&b.2, !b.0, b.1)));
        missing.dedup_by(|a, b| a.2 == b.2);
        for (is_certain, line, target) in missing {
            if out.len() >= MAX_MISSING {
                return out;
            }
            let grade = if is_certain { Grade::Poor } else { Grade::Improve };
            let lower = |path: &str| path.to_ascii_lowercase();
            let in_other_case = in_other_case
                .get_or_insert_with(|| tree.files.iter().map(|file| (lower(&file.path), file.path.as_str())).collect());
            let whole = joined(&entry.folder, &target).unwrap_or_default();
            let (evidence, advice) = match in_other_case.get(&lower(&whole)) {
                Some(path) => (
                    format!("{target}, but there is {path}"),
                    "Use the same upper and lower case. It matters on Linux.",
                ),
                None => (target.clone(), "Add the file, or correct the name."),
            };
            let title = format!("The file {target} is not there");
            out.push(note(grade, title, at(&entry.path, Some(line)), &evidence, advice));
        }
    }
    out
}

/// Each line with its index, and with the language of the code block that it is in.
fn lines_with_blocks(text: &str) -> impl Iterator<Item = (usize, &str, Option<&str>)> {
    // The fence and the language.
    let mut block: Option<(&str, &str)> = None;
    text.lines().enumerate().map(move |(index, line)| {
        let start = line.trim_start();
        let fence = &start[..start.len() - start.trim_start_matches(['`', '~']).len()];
        match block {
            Some((open, _)) if fence.starts_with(open) => block = None,
            None if fence.len() >= 3 => block = Some((fence, start[fence.len()..].trim())),
            _ => {}
        }
        (index, line, block.map(|(_, language)| language))
    })
}

/// The files in pictures of folders and the like. If the text names them as well, it explains the
/// picture.
fn shown_names(text: &str) -> HashSet<&str> {
    let quoted =
        lines_with_blocks(text).filter(|(.., block)| block.is_some_and(|language| !COMMANDS.contains(&language)));
    let names = quoted.flat_map(|(_, line, _)| line.split([' ', '/', '`', '(', ')', '[', ']', '|']));
    names.filter(|name| name.contains('.')).collect()
}

/// Whether a sentence that begins like this is about a file that may exist, or will.
fn is_possible(before: &str) -> bool {
    let start = before.char_indices().rev().nth(MAX_SENTENCE).map_or(0, |(start, _)| start);
    let sentence = before[start..].rsplit(". ").next().unwrap_or_default();
    POSSIBLE.is_match(sentence)
}

/// Whether the item has this file or folder, seen from the skill or from the top.
fn exists(tree: &Tree, folder: &str, target: &str) -> bool {
    [folder, ""].iter().any(|base| {
        let Some(path) = joined(base, target) else { return false };
        let is_near = |name: &str| name == path || path.starts_with(&format!("{name}/"));
        path.is_empty()
            || tree.file(&path).is_some()
            || tree.has_folder(&format!("{path}/"))
            || tree.links.iter().any(|link| is_near(&link.path))
            || tree.gaps.iter().any(|gap| is_near(&gap.path))
    })
}

/// `None` if the path leads out of the item.
fn joined(folder: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn check_size(entries: &[Entry], weight: Weight) -> Vec<Note> {
    let mut out = Vec::new();
    for entry in entries {
        let body = &entry.text[entry.body..];
        let (lines, size) = (body.lines().count(), tokens(body));
        if entry.kind == ItemKind::Skill && (lines > MAX_LINES || size > MAX_TOKENS) {
            let title = format!("{} is long", entry.path.rsplit('/').next().unwrap_or_default());
            let evidence = format!("{lines} lines, about {} tokens", grouped_digits(size));
            let advice = "Move details into further files that the agent reads only when it needs them. \
                          The standard suggests at most 500 lines and 5,000 tokens.";
            out.push(note(Grade::Improve, title, at(&entry.path, None), &evidence, advice));
        }
    }
    if weight.always > MAX_ALWAYS {
        let evidence = format!("about {} tokens for {} descriptions", grouped_digits(weight.always), entries.len());
        let advice = "The agent reads all names and descriptions in every session. Shorten them, or switch off what you do not use.";
        out.push(note(Grade::Improve, "The descriptions take a lot of room", at(".", None), &evidence, advice));
    }
    out
}

/// Also returns the summary for a good result.
fn check_license(item: &Item, tree: &Tree, entries: &[Entry], outside: Option<&str>) -> (String, Vec<Note>) {
    let file =
        tree.files.iter().map(|file| file.path.as_str()).filter(|path| is_license(path)).min_by_key(|path| path.len());
    let manifest = MANIFEST_FOLDERS.iter().find_map(|folder| {
        let file = tree.file(&format!("{folder}plugin.json"))?;
        let value = parse::json(&String::from_utf8_lossy(&file.data)).ok()?;
        value["license"].as_str().map(str::to_owned)
    });
    let named = entries.iter().find(|entry| !entry.field("license").is_empty());
    if let Some(entry) = named.filter(|_| file.is_none() && outside.is_none()) {
        let text = entry.field("license");
        if text.split([' ', ',', ';']).any(|word| is_license(word.trim_end_matches('.')) && word.contains('.')) {
            let advice = "Add the file with the license that the header mentions.";
            let place = entry.place("license");
            return (String::new(), vec![note(Grade::Improve, "The license file is not there", place, text, advice)]);
        }
    }
    let named = named.map(|entry| entry.field("license").to_owned()).or(manifest);
    let good = match (named, file.or(outside)) {
        (Some(name), _) if name.chars().count() <= 40 => excerpt(&name),
        (_, Some(file)) => format!("in {}", excerpt(file)),
        (Some(name), None) => excerpt(&name),
        // Something that the user has made needs no license.
        (None, None) if item.agent.is_some() && item.origin.is_none() => {
            "none, which matters only if you pass it on".into()
        }
        (None, None) => {
            let advice = "Without a license, others may not change it or pass it on. Name one, such as MIT.";
            return (String::new(), vec![note(Grade::Improve, "There is no license", at(".", None), "", advice)]);
        }
    };
    (good, Vec::new())
}

/// `LICENSE`, `LICENSE.txt`, `COPYING` and similar.
pub(crate) fn is_license(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_uppercase();
    let is_foreign = path.contains("node_modules/") || path.contains("site-packages/") || path.contains(".dist-info/");
    !is_foreign && ["LICENSE", "LICENCE", "COPYING"].iter().any(|start| name.starts_with(start))
}

fn check_secrets(tree: &Tree) -> Vec<Note> {
    let mut out = Vec::new();
    for (file, text) in readable(tree) {
        for offset in secrets(&text).into_iter().take(20) {
            let line = line_at(&text, offset);
            let evidence = text.lines().nth(line as usize - 1).unwrap_or_default();
            let advice = "Remove it and make a new one. Whoever has a copy of the files can use it.";
            let title = "There seems to be a password or key in the files";
            out.push(note(Grade::Poor, title, at(&file.path, Some(line)), evidence, advice));
        }
    }
    out
}

/// `12345` as `12,345`.
fn grouped_digits(number: usize) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}
