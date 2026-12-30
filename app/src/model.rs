//! What the lists show, without any drawing.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
};

use skillscanner_api::{
    AbilityKind, Agent, Decision, Item, ItemChange, ItemReport, Location, RemoteSource, Report, ResolvedSource,
    ScanRequest, Source, data_folder, visible,
};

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
        a.content_hash == b.content_hash
            && a.decision == b.decision
            && a.findings == b.findings
            && a.privacy == b.privacy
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

/// What to install an item from: the same commit, or the one folder or file that holds it.
pub fn source_of(scanned: &Source, report: &Report, item: &Item) -> Option<Source> {
    match (scanned, &report.commit) {
        (Source::Remote(source), Some(commit)) => Some(Source::Remote(RemoteSource {
            url: commit.url.clone(),
            reference: Some(commit.commit.clone()),
            path: source.path.clone(),
            git_auth_host: source.git_auth_host.clone(),
        })),
        (Source::Local { paths }, _) => {
            let holds = |path: &&String| {
                item.path.strip_prefix(path.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            };
            Some(Source::Local { paths: vec![paths.iter().find(holds)?.clone()] })
        }
        _ => None,
    }
}

/// What to ask for to look at these items again, without online checks. They are the same folder for
/// each of their agents.
pub fn request_for(scanned: &Source, report: &Report, items: &[&Item]) -> Option<ScanRequest> {
    let ids = items.iter().map(|item| item.id.clone()).collect();
    match scanned {
        Source::Installed(_) => Some(Source::Items { ids }.into()),
        _ => Some(ScanRequest { items: ids, ..source_of(scanned, report, items.first()?)?.into() }),
    }
}

/// The same for everything that was scanned.
pub fn request_for_all(scanned: &Source, report: &Report) -> ScanRequest {
    match (scanned, report.items.first()) {
        (Source::Remote(_), Some(first)) => source_of(scanned, report, &first.item),
        _ => None,
    }
    .unwrap_or_else(|| scanned.clone())
    .into()
}

/// A full refresh replaces the view. A targeted refresh only owns the requested IDs.
/// Older servers can omit missing IDs, so reconcile the request even on a successful reply.
pub fn updated(previous: &Report, mut new: Report, requested: &[String]) -> Report {
    if requested.is_empty() {
        let ids: Vec<_> = previous.items.iter().map(|row| row.item.id.clone()).collect();
        new.account_for(&ids);
        return new;
    }
    let mut report = previous.clone();
    new.account_for(requested);
    let mut changes: HashMap<_, _> = requested.iter().map(|id| (id, None)).collect();
    for row in new.items {
        if let Some(slot) = changes.get_mut(&row.item.id) {
            *slot = Some(row);
        }
    }
    report.items.retain_mut(|old| match changes.remove(&old.item.id) {
        None => true,
        Some(None) => false,
        Some(Some(row)) => {
            *old = row;
            true
        }
    });
    report.cancelled |= new.cancelled;
    let known: HashSet<_> = previous.problems.iter().map(|p| (&p.path, &p.message)).collect();
    report.problems.extend(new.problems.into_iter().filter(|p| !known.contains(&(&p.path, &p.message))));
    for pointer in new.elsewhere {
        if !report.elsewhere.contains(&pointer) {
            report.elsewhere.push(pointer);
        }
    }
    report.summary.clear();
    for item in &report.items {
        *report.summary.entry(item.decision).or_default() += 1;
    }
    report
}

/// Whether the report does not describe what is on the disk now.
pub fn is_outdated(report: &Report, change: &ItemChange) -> bool {
    let mut same = report.items.iter().filter(|report| report.item.id == change.item.id);
    match &change.content_hash {
        Some(hash) => same.all(|report| report.content_hash != *hash),
        None => same.any(|report| report.item.status.is_default()),
    }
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

    /// Where Skillscanner keeps its own files.
    pub fn data_folder(&self) -> String {
        self.short(&data_folder(&self.homes[0]).to_string_lossy())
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

    /// The same for paths in a sentence.
    pub fn in_text(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for home in &self.homes {
            text = text.replace(&format!(" {}/", home.display()), " ~/");
        }
        visible(&text)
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
    use skillscanner_api::{Coverage, InventoryQuery, ItemChangeKind, ItemKind, Status};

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
            actions: Vec::new(),
            install_for: Vec::new(),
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
        assert_eq!(paths.in_text("From /h/me/a to /real/me/b, not /h/melon/c."), "From ~/a to ~/b, not /h/melon/c.");
        assert_eq!(paths.location(&Location { path: "a\u{1b}".into(), line: Some(3) }), "a[U+001B]:3");
    }

    fn report(items: Vec<(Item, &str)>, commit: Option<ResolvedSource>) -> Report {
        let items = items.into_iter().map(|(item, hash)| ItemReport {
            item,
            decision: Decision::Pass,
            plugin_map: None,
            privacy: Default::default(),
            abilities: Vec::new(),
            findings: Vec::new(),
            content_hash: hash.into(),
            acceptance_expired: false,
            coverage: Coverage::default(),
            lookups: Vec::new(),
        });
        Report {
            api_version: 0,
            engine_version: String::new(),
            items: items.collect(),
            summary: BTreeMap::new(),
            left_out: BTreeMap::new(),
            problems: Vec::new(),
            moved: Vec::new(),
            not_searched: Vec::new(),
            commit,
            elsewhere: Vec::new(),
            policy: None,
            cancelled: false,
        }
    }

    #[test]
    fn an_installation_uses_what_was_scanned() {
        let at = |path| item("1", "a", Agent::Claude, path, None);
        let scanned = Source::Local { paths: vec!["/h/tools".into(), "/h/tools-2".into(), "/h/one.zip".into()] };
        let found = |path| source_of(&scanned, &report(Vec::new(), None), &at(path));
        let local = |path: &str| Some(Source::Local { paths: vec![path.into()] });
        assert_eq!(found("/h/tools-2/skills/a"), local("/h/tools-2"));
        assert_eq!(found("/h/one.zip"), local("/h/one.zip"));
        assert_eq!(found("/h/other"), None);

        // Not the branch, because it can move on.
        let source = RemoteSource {
            url: "https://a.example/b".into(),
            reference: Some("main".into()),
            path: Some("x".into()),
            git_auth_host: Some("a.example".into()),
        };
        let commit = ResolvedSource {
            url: source.url.clone(),
            reference: source.reference.clone(),
            commit: "abc".into(),
            path: source.path.clone(),
        };
        let pinned = RemoteSource { reference: Some("abc".into()), ..source.clone() };
        let found = source_of(&Source::Remote(source), &report(Vec::new(), Some(commit)), &at("x/a"));
        assert_eq!(found, Some(Source::Remote(pinned)));
        assert_eq!(
            source_of(&Source::Installed(InventoryQuery::default()), &report(Vec::new(), None), &at("/a")),
            None
        );
    }

    #[test]
    fn single_items_can_be_checked_again() {
        let (a, b) = (item("1", "a", Agent::Claude, "/h/x/a", None), item("2", "a", Agent::Codex, "/h/x/b", None));
        let whole = report(vec![(a.clone(), "x"), (b.clone(), "x")], None);
        let installed = Source::Installed(InventoryQuery::default());
        let ids = || vec!["1".to_owned(), "2".to_owned()];
        let found = request_for(&installed, &whole, &[&a, &b]);
        assert_eq!(found, Some(Source::Items { ids: ids() }.into()));
        assert_eq!(request_for_all(&installed, &whole), installed.into());
        let folder = Source::Local { paths: vec!["/h/x".into()] };
        let found = request_for(&folder, &whole, &[&a, &b]);
        assert_eq!(found, Some(ScanRequest { items: ids(), ..folder.into() }));

        let mut new = report(vec![(b, "x")], None);
        new.items[0].decision = Decision::Block;
        let whole = updated(&whole, new, &["2".into()]);
        let decisions: Vec<_> = whole.items.iter().map(|item| item.decision).collect();
        assert_eq!(decisions, [Decision::Pass, Decision::Block]);
        assert_eq!(whole.summary, [(Decision::Pass, 1), (Decision::Block, 1)].into());
    }

    #[test]
    fn refresh_accounts_for_partial_cancelled_and_older_replies() {
        let a = item("a", "a", Agent::Claude, "/a", None);
        let b = item("b", "b", Agent::Claude, "/b", None);
        let c = item("c", "c", Agent::Claude, "/c", None);
        let old = report(vec![(a.clone(), "old"), (b, "old"), (c.clone(), "unchanged")], None);
        let mut partial = report(vec![(a, "new"), (c, "unrequested")], None);
        partial.items[0].decision = Decision::Review;
        let ids = ["a".into(), "b".into(), "b".into()];
        let merged = updated(&old, partial.clone(), &ids);
        assert_eq!(merged.items, [partial.items[0].clone(), old.items[2].clone()]);
        assert_eq!(merged.summary, [(Decision::Review, 1), (Decision::Pass, 1)].into());
        assert_eq!(merged.problems.len(), 1);
        assert_eq!(merged.problems[0].path, "b");
        assert_eq!(merged.decision(), Decision::Review);

        let mut cancelled = report(vec![], None);
        cancelled.cancelled = true;
        cancelled.account_for(&ids);
        let merged = updated(&old, cancelled, &ids);
        assert!(merged.cancelled);
        assert_eq!(merged.items, [old.items[2].clone()]);
        assert_eq!(merged.problems.len(), 2);
        assert_eq!(merged.decision(), Decision::Incomplete);
        let cleared = updated(&old, report(vec![], None), &[]);
        assert!(cleared.items.is_empty() && cleared.summary.is_empty());
        assert_eq!(cleared.problems.len(), 3);
    }

    #[test]
    fn only_real_differences_make_a_report_old() {
        let known = item("1", "a", Agent::Claude, "/h/a", None);
        let change = |id: &str, hash: Option<&str>| ItemChange {
            kind: if hash.is_some() { ItemChangeKind::Changed } else { ItemChangeKind::Gone },
            item: item(id, "a", Agent::Claude, "/h/a", None),
            decision: None,
            before: None,
            content_hash: hash.map(Into::into),
        };
        let scanned = report(vec![(known.clone(), "x")], None);
        assert!(is_outdated(&scanned, &change("1", Some("y"))));
        assert!(!is_outdated(&scanned, &change("1", Some("x"))), "the scan was later than the change");
        assert!(is_outdated(&scanned, &change("2", Some("x"))));
        assert!(is_outdated(&scanned, &change("1", None)));
        assert!(!is_outdated(&scanned, &change("2", None)));
        let off = Item { status: Status::Disabled, ..known };
        assert!(!is_outdated(&report(vec![(off, "x")], None), &change("1", None)));
    }

    #[test]
    fn long_texts_are_cut() {
        assert_eq!(lines("a\nb\nc", 2), (vec!["a".to_owned(), "b".to_owned()], 1));
        assert_eq!(lines("a", 2), (vec!["a".to_owned()], 0));
    }
}
