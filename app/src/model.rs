//! What the lists show, without any drawing.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

use skillscanner_api::{AbilityKind, Agent, Decision, Item, ItemReport, Location, Report, ResolvedSource, visible};

/// One line of a list. The same item in several agents is one line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Positions in the list of items. The first one stands for all.
    pub items: Vec<usize>,
    pub name: String,
    pub kind: &'static str,
    pub agents: String,
    /// `None` while it is being checked.
    pub decision: Option<Decision>,
    /// How many things in it start by themselves.
    pub starts: usize,
    /// Everything that a search looks at, in lower case.
    text: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Order {
    /// The most serious first.
    #[default]
    Decision,
    Name,
    Kind,
    Agents,
    Starts,
}

/// Lists items before their report is there.
pub fn rows_of_items(items: &[Item], decisions: &HashMap<String, Decision>, paths: &Paths) -> Vec<Row> {
    let items: Vec<_> = items.iter().collect();
    let same = |a: usize, b: usize| decisions.get(&items[a].id) == decisions.get(&items[b].id);
    let row = |group: Vec<usize>| {
        let decision = decisions.get(&items[group[0]].id).copied();
        new_row(&items, group, decision, 0)
    };
    groups(&items, paths, same).into_iter().map(row).collect()
}

pub fn rows_of_report(report: &Report, paths: &Paths) -> Vec<Row> {
    let items: Vec<_> = report.items.iter().map(|report| &report.item).collect();
    let same = |a: usize, b: usize| {
        let (a, b) = (&report.items[a], &report.items[b]);
        // Settings of one agent can add something to the same files.
        a.content_hash == b.content_hash && a.decision == b.decision && a.findings == b.findings
    };
    let row = |group: Vec<usize>| {
        let first = &report.items[group[0]];
        new_row(&items, group, Some(first.decision), starts(first))
    };
    groups(&items, paths, same).into_iter().map(row).collect()
}

fn starts(report: &ItemReport) -> usize {
    report.abilities.iter().filter(|ability| ability.kind == AbilityKind::StartsByItself).count()
}

/// Puts items together that are the same folder on the disk.
fn groups(items: &[&Item], paths: &Paths, same: impl Fn(usize, usize) -> bool) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut known: HashMap<_, Vec<usize>> = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        let place = item.linked_to.as_ref().unwrap_or(&item.path).as_str();
        let short = paths.in_home(place);
        let candidates =
            known.entry((item.kind.label(), &item.name, short.is_some(), short.unwrap_or(place))).or_default();
        // Settings are not folders. Two hooks in one file are two items.
        let is_folder = item.agent.is_some() && Path::new(place).extension().is_none();
        match candidates.iter().find(|group| is_folder && same(groups[**group][0], index)) {
            Some(group) => groups[*group].push(index),
            None => {
                candidates.push(groups.len());
                groups.push(vec![index]);
            }
        }
    }
    for group in &mut groups {
        // Only one of the agents may know where it came from.
        group.sort_by_key(|index| items[*index].upstream.is_none());
    }
    groups
}

fn new_row(items: &[&Item], group: Vec<usize>, decision: Option<Decision>, starts: usize) -> Row {
    let first = items[group[0]];
    let mut agents: Vec<_> = group.iter().map(|index| agent_label(items[*index].agent)).collect();
    agents.dedup();
    let (name, agents) = (visible(&first.name), agents.join(", "));
    let text = format!("{name}\n{}\n{agents}\n{}", first.kind.label(), visible(&first.path)).to_lowercase();
    Row { items: group, name, kind: first.kind.label(), agents, decision, starts, text }
}

pub fn agent_label(agent: Option<Agent>) -> &'static str {
    agent.map_or("—", Agent::label)
}

impl Row {
    pub fn matches(&self, search: &str, decision: Option<Decision>) -> bool {
        let is_wanted = decision.is_none_or(|decision| self.decision == Some(decision));
        is_wanted && search.to_lowercase().split_whitespace().all(|word| self.text.contains(word))
    }
}

pub fn sort(rows: &mut [Row], order: Order, is_reversed: bool) {
    rows.sort_by(|a, b| {
        let by_name = || a.name.to_lowercase().cmp(&b.name.to_lowercase());
        let order = match order {
            Order::Decision => b.decision.cmp(&a.decision),
            Order::Name => by_name(),
            Order::Kind => a.kind.cmp(b.kind),
            Order::Agents => a.agents.cmp(&b.agents),
            Order::Starts => b.starts.cmp(&a.starts),
        };
        if is_reversed { order.reverse() } else { order }.then_with(by_name).then_with(|| a.items.cmp(&b.items))
    });
}

/// Counts items, not lines, like the command-line tool.
pub fn summary(items: &[Item], decisions: &HashMap<String, Decision>) -> BTreeMap<Decision, usize> {
    let mut out = BTreeMap::new();
    for item in items {
        if let Some(decision) = decisions.get(&item.id) {
            *out.entry(*decision).or_default() += 1;
        }
    }
    out
}

/// Writes paths in the user's home folder the short way.
#[derive(Clone, Default)]
pub struct Paths {
    /// More than one if the home folder is a link, because the engine follows some links.
    homes: Vec<PathBuf>,
}

impl Paths {
    pub fn new(home: PathBuf) -> Self {
        let real = home.canonicalize().ok().filter(|real| *real != home);
        Self { homes: [Some(home), real].into_iter().flatten().collect() }
    }

    fn in_home<'a>(&self, path: &'a str) -> Option<&'a str> {
        let rest = |home: &PathBuf| path.strip_prefix(&*home.to_string_lossy());
        self.homes.iter().filter_map(rest).find(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    pub fn short(&self, path: &str) -> String {
        match self.in_home(path) {
            Some(rest) => visible(&format!("~{rest}")),
            None => visible(path),
        }
    }

    pub fn location(&self, location: &Location) -> String {
        match location.line {
            Some(line) => format!("{}:{line}", self.short(&location.path)),
            None => self.short(&location.path),
        }
    }
}

pub fn commit(source: &ResolvedSource) -> String {
    let reference = source.reference.as_deref().filter(|name| *name != source.commit);
    let reference = reference.map(|name| format!(" ({})", visible(name))).unwrap_or_default();
    let folder = source.path.as_ref().map(|path| format!(", folder {}", visible(path))).unwrap_or_default();
    format!("{} at commit {}{reference}{folder}", visible(&source.url), source.commit.get(..12).unwrap_or_default())
}

pub fn count(number: usize, thing: &str) -> String {
    format!("{number} {thing}{}", if number == 1 { "" } else { "s" })
}

/// Lines of a patch, not longer than anyone would read in a window.
pub fn lines(text: &str, most: usize) -> (Vec<String>, usize) {
    let all = text.lines().count();
    (text.lines().take(most).map(visible).collect(), all.saturating_sub(most))
}

#[cfg(test)]
mod tests {
    use skillscanner_api::{ItemKind, Status};

    use super::*;

    fn item(id: &str, name: &str, agent: Agent, path: &str, linked_to: Option<&str>) -> Item {
        Item {
            id: id.into(),
            name: name.into(),
            kind: ItemKind::Skill,
            agent: Some(agent),
            status: Status::Active,
            reason: String::new(),
            path: path.into(),
            linked_to: linked_to.map(Into::into),
            origin: None,
            upstream: None,
        }
    }

    #[test]
    fn the_same_folder_is_one_line() {
        let items = [
            item("1", "a", Agent::Claude, "/h/.claude/skills/a", Some("/h/.agents/skills/a")),
            item("2", "a", Agent::Shared, "/h/.agents/skills/a", None),
            item("3", "a", Agent::Codex, "/h/.codex/skills/a", None),
            item("4", "x", Agent::Codex, "/h/.codex/hooks.json", None),
            item("5", "x", Agent::Codex, "/h/.codex/hooks.json", None),
        ];
        let rows = rows_of_items(&items, &HashMap::new(), &Paths::default());
        let found: Vec<_> = rows.iter().map(|row| (row.items.clone(), row.agents.as_str())).collect();
        assert_eq!(
            found,
            [(vec![0, 1], "Claude Code, .agents"), (vec![2], "Codex"), (vec![3], "Codex"), (vec![4], "Codex")]
        );
        // They are only the same as long as the scanner says so.
        let decisions = [("1".to_owned(), Decision::Review), ("2".to_owned(), Decision::Pass)].into();
        assert_eq!(rows_of_items(&items, &decisions, &Paths::default()).len(), 5);
        assert_eq!(summary(&items, &decisions), [(Decision::Pass, 1), (Decision::Review, 1)].into());
    }

    #[test]
    fn searching_and_sorting() {
        let items = [
            item("1", "beta", Agent::Claude, "/h/x", None),
            item("2", "Alpha\u{202e}", Agent::Codex, "/h/y", None),
            item("3", "gamma", Agent::Codex, "/h/z", None),
        ];
        let decisions = [("1".to_owned(), Decision::Pass), ("3".to_owned(), Decision::Block)].into();
        let mut rows = rows_of_items(&items, &decisions, &Paths::default());
        let names = |rows: &[Row]| rows.iter().map(|row| row.name.clone()).collect::<Vec<_>>();
        sort(&mut rows, Order::Decision, false);
        assert_eq!(names(&rows), ["gamma", "beta", "Alpha[U+202E]"]);
        sort(&mut rows, Order::Name, true);
        assert_eq!(names(&rows), ["gamma", "beta", "Alpha[U+202E]"]);
        let found = |search, decision| rows.iter().filter(|row| row.matches(search, decision)).count();
        assert_eq!((found("CODEX", None), found("codex gam", None), found("codex beta", None)), (2, 1, 0));
        assert_eq!((found("", Some(Decision::Block)), found("beta", Some(Decision::Block))), (1, 0));
    }

    #[test]
    fn short_paths() {
        let paths = Paths { homes: vec!["/h/me".into(), "/real/me".into()] };
        assert_eq!(paths.short("/h/me/a"), "~/a");
        assert_eq!(paths.short("/h/me"), "~");
        assert_eq!(paths.short("/h/melon"), "/h/melon");
        assert_eq!(paths.short("/real/me/a"), "~/a");
        assert_eq!(Paths::default().short("/a"), "/a");
        assert_eq!(paths.location(&Location { path: "a\u{1b}".into(), line: Some(3) }), "a[U+001B]:3");
    }

    #[test]
    fn long_texts_are_cut() {
        assert_eq!(lines("a\nb\nc", 2), (vec!["a".to_owned(), "b".to_owned()], 1));
        assert_eq!(lines("a", 2), (vec!["a".to_owned()], 0));
    }
}
