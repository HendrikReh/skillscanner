//! Finds installed skills that are the same as another one, or that an agent could mix up with it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::{DefaultHasher, Hasher as _},
    path::Path,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use regex::Regex;
use skillscanner_api::{Agent, Item, ItemKind, Neighbour, Overlap, OverlapKind};

use super::{Entry, entries};
use crate::tree::Tree;

/// How many overlaps of an item are listed.
const MAX_LISTED: usize = 10;
/// Words that follow each other and count as one place in a text.
const RUN: usize = 5;
const MAX_WORDS: usize = 20_000;
/// A run that so many texts have, such as a license, says nothing.
const TOO_COMMON: usize = 100;
const MIN_TEXT: f64 = 0.5;
const MIN_PURPOSE: f64 = 0.42;
const MIN_SHARED: usize = 3;
const SHOWN_WORDS: usize = 6;

static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{L}\p{N}]+").expect("valid pattern"));

/// Words of descriptions that say nothing about the purpose.
const FILLERS: &str = " a about across after all also an and any are as ask asked asks at automatically based be before best both but by \
    can claude code complete comprehensive create creating custom do does each especially even etc every existing file for format from full \
    generate get give guide handle has have help helps how if in include including instead into is it its just keep like make \
    mention more need new no not of on one only or other out over perform project provide request requests run several should \
    similar simple skill so some something specific such support task tasks than that the their them then there these they thing \
    this those to tool trigger triggers type up use used user uses using various via want wants we what when whenever where \
    whether which while who whose will with within without work working workflow you your ";

/// What the agents on this computer have at the moment.
#[derive(Default)]
pub(crate) struct Installed {
    all: Vec<Known>,
    /// Which texts have a run of words.
    runs: HashMap<u64, Vec<usize>>,
    /// Which descriptions have a word.
    words: HashMap<String, Vec<usize>>,
}

/// The skills of one installed item.
pub(crate) type Neighbours = Vec<Known>;

pub(crate) struct Known {
    about: Neighbour,
    is_prefixed: bool,
    print: Print,
}

/// What two skills are compared by.
struct Print {
    text: u64,
    runs: BTreeSet<u64>,
    /// Without their endings, each with a way in which it is written.
    words: BTreeMap<String, String>,
}

impl Print {
    fn of(entry: &Entry) -> Self {
        let body = entry.text[entry.body..].to_lowercase();
        let words: Vec<_> = WORD.find_iter(&body).take(MAX_WORDS).map(|word| word.as_str()).collect();
        // A skill without a description is not chosen by it.
        let listing = if entry.is_offered() { entry.listing() } else { String::new() };
        Self {
            text: hash(&words),
            runs: words.windows(RUN.min(words.len().max(1))).map(|run| hash(&run)).collect(),
            words: telling(&listing),
        }
    }
}

impl Installed {
    pub fn read(item: &Item, tree: &Tree) -> Neighbours {
        let of = |entry: Entry| Known {
            print: Print::of(&entry),
            is_prefixed: item.kind == ItemKind::Plugin,
            about: Neighbour {
                name: entry.name,
                kind: entry.kind,
                item: item.id.clone(),
                item_name: item.name.clone(),
                agent: item.agent,
                path: full_path(item, &entry.path),
            },
        };
        entries(item, tree).into_iter().map(of).collect()
    }

    pub fn new(all: Neighbours) -> Self {
        let mut out = Self { all, ..Self::default() };
        for (index, known) in out.all.iter().enumerate() {
            known.print.runs.iter().for_each(|run| out.runs.entry(*run).or_default().push(index));
            known.print.words.keys().for_each(|word| out.words.entry(word.clone()).or_default().push(index));
        }
        out
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }

    /// The closest ones first, and how many more there are.
    pub fn overlaps(&self, item: &Item, entries: &[Entry], cancel: &AtomicBool) -> (Vec<Overlap>, usize) {
        let mut out = Vec::new();
        for entry in entries.iter().take_while(|_| !cancel.load(Ordering::Relaxed)) {
            // The same file, linked for several agents, is only there once.
            let own = resolved(&full_path(item, &entry.path));
            let is_other = |known: &Known| known.about.item != item.id && resolved(&known.about.path) != own;
            let mut found: Vec<_> = self.close_to(&Print::of(entry)).into_iter().collect();
            let same_name = |known: &Known| {
                known.about.name.eq_ignore_ascii_case(&entry.name)
                    && !known.is_prefixed
                    && item.kind != ItemKind::Plugin
            };
            for (index, known) in self.all.iter().enumerate() {
                if same_name(known) && !found.iter().any(|(other, ..)| *other == index) {
                    found.push((index, (OverlapKind::Name, 0.0, Vec::new())));
                }
            }
            for (index, (kind, likeness, shared)) in found {
                let known = &self.all[index];
                if !is_other(known) {
                    continue;
                }
                let kind = if kind == OverlapKind::Purpose && same_name(known) { OverlapKind::Name } else { kind };
                let agent = common_agent(item, known.about.agent);
                // What another agent has does not get in the way.
                if agent.is_none() && kind >= OverlapKind::Name {
                    continue;
                }
                out.push(Overlap {
                    kind,
                    name: entry.name.clone(),
                    location: entry.place("description"),
                    with: known.about.clone(),
                    likeness: (likeness * 100.0) as u8,
                    shared,
                    same_agent: agent.is_some(),
                    explanation: explain(kind, agent, known.about.agent),
                });
            }
        }
        out.sort_by(|a, b| {
            let key = |o: &Overlap| (!o.same_agent, o.kind, u8::MAX - o.likeness);
            key(a).cmp(&key(b)).then_with(|| a.with.path.cmp(&b.with.path))
        });
        // One copy for each agent that shares a folder is enough.
        let mut seen = BTreeSet::new();
        out.retain(|overlap| seen.insert((overlap.name.clone(), resolved(&overlap.with.path), overlap.same_agent)));
        let more = out.len().saturating_sub(MAX_LISTED);
        out.truncate(MAX_LISTED);
        (out, more)
    }

    fn close_to(&self, print: &Print) -> BTreeMap<usize, (OverlapKind, f64, Vec<String>)> {
        let mut out = BTreeMap::new();
        // By purpose first, because the text counts more.
        let weight = |word: &str| {
            let owners = self.words.get(word).map_or(0, Vec::len);
            (1.0 + self.all.len() as f64 / (1.0 + owners as f64)).ln()
        };
        let size = |words: &BTreeMap<String, String>| words.keys().map(|word| weight(word).powi(2)).sum::<f64>().sqrt();
        let own = size(&print.words);
        let mut shared: HashMap<usize, Vec<&String>> = HashMap::new();
        for word in print.words.keys() {
            for index in self.words.get(word).into_iter().flatten() {
                shared.entry(*index).or_default().push(word);
            }
        }
        for (index, mut words) in shared {
            if words.len() < MIN_SHARED {
                continue;
            }
            let both: f64 = words.iter().map(|word| weight(word).powi(2)).sum();
            let likeness = both / (own * size(&self.all[index].print.words));
            if likeness >= MIN_PURPOSE {
                words.sort_by(|a, b| weight(b).total_cmp(&weight(a)).then_with(|| a.cmp(b)));
                let words = words.into_iter().take(SHOWN_WORDS).map(|word| print.words[word].clone()).collect();
                out.insert(index, (OverlapKind::Purpose, likeness.min(1.0), words));
            }
        }
        let mut runs: HashMap<usize, usize> = HashMap::new();
        for run in &print.runs {
            let owners = self.runs.get(run).into_iter().flatten();
            owners.take(TOO_COMMON).for_each(|index| *runs.entry(*index).or_default() += 1);
        }
        for (index, both) in runs {
            let other = &self.all[index].print;
            let likeness = both as f64 / (print.runs.len() + other.runs.len() - both) as f64;
            if other.text == print.text {
                out.insert(index, (OverlapKind::Copy, 1.0, Vec::new()));
            } else if likeness >= MIN_TEXT {
                out.insert(index, (OverlapKind::Version, likeness.min(0.99), Vec::new()));
            }
        }
        out
    }
}

fn hash(value: &impl std::hash::Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// For something in a repository, this is only the folder there, which starts without a slash.
fn full_path(item: &Item, path: &str) -> String {
    let base = Path::new(&item.path);
    let is_whole = base.is_absolute() && base.is_file();
    if is_whole { item.path.clone() } else { base.join(path).to_string_lossy().into_owned() }
}

fn resolved(path: &str) -> String {
    if !Path::new(path).is_absolute() {
        return path.to_owned();
    }
    Path::new(path).canonicalize().map_or_else(|_| path.to_owned(), |path| path.to_string_lossy().into_owned())
}

/// The words that tell what something is for, without their endings.
fn telling(text: &str) -> BTreeMap<String, String> {
    let text = text.to_lowercase();
    let words = WORD.find_iter(&text).map(|word| word.as_str());
    let words = words.filter(|word| word.chars().count() > 2 && !FILLERS.contains(&format!(" {word} ")));
    let words = words.map(|word| (stem(word), word.to_owned()));
    words.filter(|(stem, _)| !FILLERS.contains(&format!(" {stem} "))).collect()
}

/// `reviews`, `reviewing` and `reviewed` are the same word. Good enough to compare, not to show off.
fn stem(word: &str) -> String {
    let stem = ["ing", "ed", "ies", "es", "s"].iter().find_map(|end| {
        let stem = word.strip_suffix(end)?;
        let is_whole = stem.is_ascii() && stem.len() >= 4 && !stem.ends_with('s');
        is_whole.then(|| if *end == "ies" { format!("{stem}y") } else { stem.to_owned() })
    });
    let stem = stem.unwrap_or_else(|| word.to_owned());
    // `write` and `writing`
    stem.strip_suffix('e').filter(|short| short.len() >= 4).map(str::to_owned).unwrap_or(stem)
}

/// Several agents read `~/.agents`.
fn readers(agent: Agent) -> Vec<Agent> {
    match agent {
        Agent::Shared => vec![Agent::Shared, Agent::Codex, Agent::Gemini, Agent::Antigravity],
        agent => vec![agent],
    }
}

/// An agent that would load both. For something that is not installed, one that it could be
/// installed for.
fn common_agent(item: &Item, other: Option<Agent>) -> Option<Agent> {
    let other = readers(other?);
    let own: Vec<_> = item.agent.iter().chain(item.install_for.iter().filter(|_| item.agent.is_none())).collect();
    if own.is_empty() {
        return other.first().copied();
    }
    // The agent itself is a better answer than the folder that several share.
    let common = own.into_iter().flat_map(|agent| readers(*agent)).filter(|agent| other.contains(agent));
    common.max_by_key(|agent| *agent != Agent::Shared)
}

fn explain(kind: OverlapKind, agent: Option<Agent>, other: Option<Agent>) -> String {
    let theirs = other.map_or("another agent", Agent::label);
    match (kind, agent.map(Agent::label)) {
        (OverlapKind::Copy, Some(agent)) => format!("{agent} loads both. One is enough."),
        (OverlapKind::Copy, None) => format!("This one is for {theirs}. There is nothing to do."),
        (OverlapKind::Version, Some(agent)) => {
            format!("{agent} loads both, and they may contradict each other. Keep the one you want.")
        }
        (OverlapKind::Version, None) => format!("This one is for {theirs}. Check that both are up to date."),
        (OverlapKind::Name, Some(agent)) => {
            format!("{agent} may use only one of them, and not the one you mean. Rename or remove one.")
        }
        (OverlapKind::Name, None) => format!("This one is for {theirs}."),
        (OverlapKind::Purpose, Some(agent)) => {
            format!(
                "{agent} may pick either one for the same request. Say more clearly when to use which, or remove one."
            )
        }
        (OverlapKind::Purpose, None) => format!("This one is for {theirs}."),
    }
}
