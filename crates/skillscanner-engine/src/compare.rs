//! Compares an installed item with another version of it.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    hash::Hash,
    time::Duration,
};

use similar::{ChangeTag, TextDiff};
use skillscanner_api::{API_VERSION, ChangeKind, Comparison, FileChange, Gap, ItemReport, ResolvedSource};

use crate::{mask::mask, tree::Tree};

/// Limits for hostile files. Counting lines may be less exact beyond the time limit.
const MAX_TEXT_BYTES: usize = 1 << 20;
const MAX_TIME_PER_FILE: Duration = Duration::from_millis(200);
const MAX_PATCH_LINES: usize = 200;
const MAX_LINE_CHARS: usize = 300;
const MAX_PATCH_BYTES: usize = 1 << 20;

pub(crate) struct Side {
    pub report: ItemReport,
    pub tree: Tree,
}

#[derive(Clone, Copy, PartialEq)]
enum Content<'a> {
    File(&'a [u8], bool),
    Link(&'a str),
}

pub(crate) fn compare(installed: Side, other: Side, commit: ResolvedSource) -> Comparison {
    let not_compared = gaps(&installed.tree, "in your copy: ")
        .chain(gaps(&other.tree, "in the other version: "))
        .collect::<Vec<Gap>>();
    let files = changes(&installed.tree, &other.tree);
    let (old, new) = (installed.report, other.report);
    let ability = |ability: &skillscanner_api::Ability| (ability.kind, ability.detail.clone());
    let finding =
        |finding: &skillscanner_api::Finding| (finding.rule.clone(), finding.title.clone(), finding.evidence.clone());
    Comparison {
        api_version: API_VERSION,
        engine_version: env!("CARGO_PKG_VERSION").into(),
        new_abilities: only_in(&new.abilities, &old.abilities, ability),
        lost_abilities: only_in(&old.abilities, &new.abilities, ability),
        new_findings: only_in(&new.findings, &old.findings, finding),
        lost_findings: only_in(&old.findings, &new.findings, finding),
        installed: old,
        other: new,
        commit,
        files,
        not_compared,
    }
}

fn gaps<'a>(tree: &'a Tree, side: &'a str) -> impl Iterator<Item = Gap> + 'a {
    let gaps = tree.gaps.iter().chain(&tree.stopped);
    gaps.map(move |gap| Gap { reason: format!("{side}{}", gap.reason), ..gap.clone() })
}

/// The entries of `a` that have no equal in `b`.
fn only_in<T: Clone, K: Eq + Hash>(a: &[T], b: &[T], key: impl Fn(&T) -> K) -> Vec<T> {
    let known: HashSet<K> = b.iter().map(&key).collect();
    a.iter().filter(|entry| !known.contains(&key(entry))).cloned().collect()
}

fn contents(tree: &Tree) -> BTreeMap<&str, Content<'_>> {
    let files = tree.files.iter().map(|file| (file.path.as_str(), Content::File(&file.data, file.executable)));
    let links = tree.links.iter().map(|link| (link.path.as_str(), Content::Link(&link.target)));
    files.chain(links).collect()
}

fn changes(installed: &Tree, other: &Tree) -> Vec<FileChange> {
    let (old, new) = (contents(installed), contents(other));
    // If one side was not read, it is not known whether the file is there or different.
    let is_unread = |tree: &Tree, path: &str| {
        let is_inside = |gap: &Gap| {
            gap.path == path || path.strip_prefix(gap.path.as_str()).is_some_and(|rest| rest.starts_with('/'))
        };
        tree.stopped.is_some() || tree.gaps.iter().any(is_inside)
    };
    let mut room = MAX_PATCH_BYTES;
    let paths: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();
    let mut out = Vec::new();
    for path in paths {
        let (old, new) = (old.get(path).copied(), new.get(path).copied());
        let kind = match (old, new) {
            (None, _) if is_unread(installed, path) => continue,
            (_, None) if is_unread(other, path) => continue,
            (None, _) => ChangeKind::Added,
            (_, None) => ChangeKind::Removed,
            (Some(a), Some(b)) if a == b => continue,
            (Some(Content::File(a, _)), Some(Content::File(b, _))) if a == b => ChangeKind::Mode,
            _ => ChangeKind::Changed,
        };
        let (added, removed, patch) = match (text(old), text(new)) {
            (Some(old), Some(new)) if kind != ChangeKind::Mode => lines(&old, &new, room),
            _ => (0, 0, String::new()),
        };
        room -= patch.len().min(room);
        out.push(FileChange { path: path.to_owned(), kind, added, removed, patch });
    }
    out
}

/// `None` if it is not text.
fn text(content: Option<Content>) -> Option<String> {
    match content {
        None => Some(String::new()),
        Some(Content::Link(target)) => Some(format!("link to {target}\n")),
        Some(Content::File(data, _)) if data.len() > MAX_TEXT_BYTES || data.contains(&0) => None,
        Some(Content::File(data, _)) => std::str::from_utf8(data).ok().map(str::to_owned),
    }
}

/// The numbers of added and removed lines, and the lines themselves.
pub(crate) fn lines(old: &str, new: &str, room: usize) -> (usize, usize, String) {
    let diff = TextDiff::configure().timeout(MAX_TIME_PER_FILE).diff_lines(old, new);
    let count = |tag| diff.iter_all_changes().filter(|change| change.tag() == tag).count();
    let mut patch = String::new();
    let mut shown = 0;
    'all: for hunk in diff.unified_diff().context_radius(2).iter_hunks() {
        patch.push_str(&format!("{}\n", hunk.header()));
        for change in hunk.iter_changes() {
            if shown == MAX_PATCH_LINES || patch.len() > room {
                patch.push_str("…\n");
                break 'all;
            }
            shown += 1;
            let sign = match change.tag() {
                ChangeTag::Equal => ' ',
                ChangeTag::Insert => '+',
                ChangeTag::Delete => '-',
            };
            // Masked before it is cut, or part of a secret could be left.
            let line = mask(change.value().trim_end_matches(['\r', '\n']));
            let cut: String = line.chars().take(MAX_LINE_CHARS).collect();
            let more = if cut.len() < line.len() { "…" } else { "" };
            patch.push_str(&format!("{sign}{cut}{more}\n"));
        }
    }
    (count(ChangeTag::Insert), count(ChangeTag::Delete), patch)
}

/// Whether a line is gone in one place and back in another.
pub(crate) fn moves_lines(old: &str, new: &str) -> bool {
    let diff = TextDiff::configure().timeout(MAX_TIME_PER_FILE).diff_lines(old, new);
    let changed = |tag| {
        let lines = diff.iter_all_changes().filter(move |change| change.tag() == tag);
        lines.map(|change| change.value().trim()).filter(|line| !line.is_empty())
    };
    let gone: HashSet<_> = changed(ChangeTag::Delete).collect();
    changed(ChangeTag::Insert).any(|line| gone.contains(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::default();
        for (path, text) in files {
            tree.push((*path).into(), text.as_bytes().to_vec(), path.ends_with(".sh"));
        }
        tree.sorted()
    }

    fn kinds(changes: &[FileChange]) -> Vec<(&str, ChangeKind, usize, usize)> {
        changes.iter().map(|c| (c.path.as_str(), c.kind, c.added, c.removed)).collect()
    }

    #[test]
    fn files_are_added_removed_and_changed() {
        let mut old = tree(&[("a", "1\n2\n3\n"), ("b", "x"), ("same", "x"), ("run", "x"), ("bin", "\0a")]);
        let mut new = tree(&[("a", "1\n2b\n3\n4\n"), ("c", "x\n"), ("same", "x"), ("run", "x"), ("bin", "\0b")]);
        old.named_link("link".into(), "here".into());
        new.named_link("link".into(), "/etc".into());
        for file in &mut new.files {
            file.executable = file.path == "run";
        }
        let changes = changes(&old, &new);
        let expected = [
            ("a", ChangeKind::Changed, 2, 1),
            ("b", ChangeKind::Removed, 0, 1),
            ("bin", ChangeKind::Changed, 0, 0),
            ("c", ChangeKind::Added, 1, 0),
            ("link", ChangeKind::Changed, 1, 1),
            ("run", ChangeKind::Mode, 0, 0),
        ];
        assert_eq!(kinds(&changes), expected);
        assert_eq!(changes[0].patch, "@@ -1,3 +1,4 @@\n 1\n-2\n+2b\n 3\n+4\n");
        assert_eq!(changes[4].patch, "@@ -1 +1 @@\n-link to here\n+link to /etc\n");
    }

    #[test]
    fn unread_files_are_not_called_different() {
        let old = tree(&[("big", "x"), ("folder/x", "x"), ("gone", "x")]);
        let mut new = tree(&[]);
        new.gap("big", "too large".into(), 1);
        new.gap("folder", "could not be opened".into(), 0);
        assert_eq!(kinds(&changes(&old, &new)), [("gone", ChangeKind::Removed, 0, 1)]);
        new.stop("x", "too many files");
        assert!(changes(&old, &new).is_empty());
        assert_eq!(gaps(&new, "").count(), 3);
    }

    #[test]
    fn patches_hide_secrets_and_stay_short() {
        let secret = format!("token = \"{}\"\n", "s3cr3t".repeat(5));
        let long = "x".repeat(5000);
        let new = format!("{secret}{long}\n{}", "line\n".repeat(1000));
        let changes = changes(&tree(&[]), &tree(&[("a", &new)]));
        assert!(!changes[0].patch.contains("s3cr3t") && changes[0].patch.contains("token"));
        assert_eq!((changes[0].added, changes[0].patch.lines().count()), (1002, MAX_PATCH_LINES + 2));
        assert!(changes[0].patch.len() < 5000);
    }

    #[test]
    fn hostile_files_do_not_stall_the_comparison() {
        let text = |step: usize| (0..200_000).map(|n| format!("{}\n", n * step % 7919)).collect::<String>();
        let start = std::time::Instant::now();
        changes(&tree(&[("a", &text(3))]), &tree(&[("a", &text(5))]));
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }
}
