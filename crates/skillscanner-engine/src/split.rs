//! Splits a repository or folder into what a person would install one by one.
//!
//! Every file ends up in at least one part: a plugin, a skill, or the rest.

use std::collections::{BTreeMap, BTreeSet};

use skillscanner_api::{ItemKind, Pointer};

use crate::{
    components::{Components, MANIFEST_FOLDERS, MAX_MANIFEST_BYTES},
    evaluate::is_license,
    marketplace::{MARKETPLACES, Offer, Place, offers},
    parse,
    tree::Tree,
};

/// Folders whose contents are not offered as items. Their files belong to the item around them.
const NOISE: [&str; 3] = [".git", "node_modules", "site-packages"];

pub(crate) struct Part {
    pub name: String,
    pub kind: ItemKind,
    /// Empty or ends with `/`.
    pub folder: String,
    pub tree: Tree,
    pub components: Components,
}

#[derive(Default)]
pub(crate) struct Split {
    pub parts: Vec<Part>,
    pub elsewhere: Vec<Pointer>,
    /// License files anywhere in the tree.
    licenses: Vec<String>,
}

impl Split {
    /// A license in one of the folders around a part.
    pub fn license_around(&self, folder: &str) -> Option<&str> {
        let is_around = |path: &str| {
            let place = path.rfind('/').map_or("", |slash| &path[..=slash]);
            place.len() < folder.len() && folder.starts_with(place)
        };
        self.licenses.iter().map(String::as_str).filter(|path| is_around(path)).max_by_key(|path| path.len())
    }
}

/// `only`: leave out everything that is not below this folder, which is empty or ends with `/`.
pub(crate) fn split(tree: &Tree, name: &str, only: &str) -> Split {
    let licenses = tree.files.iter().map(|file| &file.path).filter(|path| is_license(path)).cloned().collect();
    let mut out = Split { licenses, ..Split::default() };
    let mut chosen: BTreeMap<String, (ItemKind, Vec<Offer>)> = BTreeMap::new();
    // What a marketplace adds to plugins that are not here belongs to the marketplace.
    let mut additions: BTreeMap<String, Components> = BTreeMap::new();
    for offer in tree_offers(tree) {
        let missing = match &offer.place {
            Place::Folder(folder) if !folder.starts_with(only) => continue,
            Place::Folder(folder) if tree.has_folder(folder) => {
                chosen.entry(folder.clone()).or_insert((ItemKind::Plugin, Vec::new())).1.push(offer);
                continue;
            }
            Place::Folder(folder) => {
                let why = if tree.stopped.is_some() { "not read" } else { "which does not exist" };
                Pointer { name: offer.name.clone(), location: format!("folder {folder}, {why}"), source: None }
            }
            Place::Elsewhere(..) if !only.is_empty() => continue,
            Place::Elsewhere(location, source) => {
                Pointer { name: offer.name.clone(), location: location.clone(), source: source.clone() }
            }
        };
        out.elsewhere.push(missing);
        let (file, text) = &*offer.file;
        additions.entry(file.clone()).or_default().merge(Components::of_offer(file, text, &offer.value));
    }
    for (kind, folders) in [(ItemKind::Plugin, plugin_folders(tree)), (ItemKind::Skill, skill_folders(tree))] {
        for folder in folders {
            // Sorted, so a folder comes before those inside it.
            if folder.starts_with(only) && owner(&chosen, &folder).is_none() {
                chosen.insert(folder, (kind, Vec::new()));
            }
        }
    }

    // A gap can stand for a whole folder.
    let is_chosen = |path: &str| owner(&chosen, path).is_some() || chosen.contains_key(&format!("{path}/"));
    let is_rest = |path: &str| path.starts_with(only) && !is_chosen(path);
    let mut rest = tree.part(only, is_rest);
    if !chosen.contains_key("") {
        rest.escaping_names.clone_from(&tree.escaping_names);
    }
    if !rest.is_empty() || chosen.is_empty() {
        let name = last_folder(only).unwrap_or(name).to_owned();
        let components = Components::of_tree(&rest, true, &[]);
        out.parts.push(Part { name, kind: ItemKind::Folder, folder: only.to_owned(), tree: rest, components });
    }
    for (folder, (kind, offers)) in &chosen {
        let mut part = part(tree, folder, *kind, offers, name, true);
        if folder.is_empty() {
            part.tree.escaping_names.clone_from(&tree.escaping_names);
        }
        out.parts.push(part);
    }
    for (file, components) in additions {
        let folder = owner(&chosen, &file).unwrap_or(only);
        if let Some(part) = out.parts.iter_mut().rev().find(|part| part.folder == folder) {
            part.components.merge(components);
        }
    }
    out
}

/// One plugin or skill. `project`: also read the settings that apply when its folder is opened.
pub(crate) fn part(tree: &Tree, folder: &str, kind: ItemKind, offers: &[Offer], whole: &str, project: bool) -> Part {
    let names: BTreeSet<_> = offers.iter().map(|offer| offer.name.as_str()).collect();
    let name = match names.first() {
        // Several plugins can share one folder and differ only in what they switch on.
        Some(name) if names.len() == 1 => name,
        _ => last_folder(folder).unwrap_or(whole),
    };
    let up = "../".repeat(folder.matches('/').count());
    let tree = tree.part(folder, |_| true);
    let mut components = Components::of_tree(&tree, project, offers);
    for start in &mut components.starts {
        // The marketplace file is not part of the plugin, so name it as seen from there.
        if !folder.is_empty() && offers.iter().any(|offer| offer.file.0 == start.location.path) {
            start.location.path.insert_str(0, &up);
        }
    }
    Part { name: name.to_owned(), kind, folder: folder.to_owned(), tree, components }
}

/// The offers of all marketplaces in a tree. Files that cannot be read are reported with the part
/// they are in, like any other manifest.
pub(crate) fn tree_offers(tree: &Tree) -> Vec<Offer> {
    let mut out = Vec::new();
    for file in &tree.files {
        let root = MARKETPLACES.iter().find_map(|name| file.path.strip_suffix(name));
        let Some(root) = root.filter(|root| root.is_empty() || root.ends_with('/')) else { continue };
        if !is_noise(root)
            && file.data.len() <= MAX_MANIFEST_BYTES
            && let Ok(text) = std::str::from_utf8(&file.data)
            && let Ok(value) = parse::json(text)
        {
            out.extend(offers(root, &file.path, text, &value));
        }
    }
    out
}

/// Whether the plugin in `folder` describes itself.
pub(crate) fn has_manifest(tree: &Tree, folder: &str) -> bool {
    let manifests = MANIFEST_FOLDERS.map(|name| format!("{folder}{name}plugin.json"));
    manifests.iter().chain([&format!("{folder}plugin.json")]).any(|path| tree.file(path).is_some())
}

fn plugin_folders(tree: &Tree) -> BTreeSet<String> {
    const FILES: [&str; 4] = ["plugin.yaml", "plugin.yml", "plugin.json", "gemini-extension.json"];
    folders_with(tree, |name| FILES.contains(&name), &MANIFEST_FOLDERS)
}

fn skill_folders(tree: &Tree) -> BTreeSet<String> {
    folders_with(tree, |name| name.eq_ignore_ascii_case("SKILL.md"), &[])
}

/// Folders that hold a matching file, directly or in one of the given subfolders.
fn folders_with(tree: &Tree, is_match: impl Fn(&str) -> bool, below: &[&str]) -> BTreeSet<String> {
    let names = tree.files.iter().map(|file| &file.path).chain(tree.links.iter().map(|link| &link.path));
    names
        .filter_map(|path| {
            let start = path.rfind('/').map_or(0, |slash| slash + 1);
            let (folder, name) = path.split_at(start);
            let folder = below.iter().find_map(|name| folder.strip_suffix(name)).unwrap_or(folder);
            let is_whole = folder.is_empty() || folder.ends_with('/');
            (is_match(name) && is_whole && !is_noise(folder)).then(|| folder.to_owned())
        })
        .collect()
}

fn is_noise(folder: &str) -> bool {
    folder.split('/').any(|part| NOISE.contains(&part))
}

/// The innermost chosen folder that holds `path`.
fn owner<'a, T>(chosen: &'a BTreeMap<String, T>, path: &str) -> Option<&'a str> {
    let ends = path.match_indices('/').map(|(slash, _)| slash + 1).rev().chain([0]);
    ends.into_iter().find_map(|end| Some(chosen.get_key_value(&path[..end])?.0.as_str()))
}

fn last_folder(folder: &str) -> Option<&str> {
    folder.trim_end_matches('/').rsplit('/').next().filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLUGIN: &str = ".claude-plugin/plugin.json";

    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::default();
        for (path, text) in files {
            tree.push((*path).into(), text.as_bytes().to_vec(), false);
        }
        tree.sorted()
    }

    fn names(split: &Split) -> Vec<String> {
        split.parts.iter().map(|p| format!("{} {} {}", p.kind.label(), p.name, p.tree.files.len())).collect()
    }

    #[test]
    fn every_file_belongs_to_a_part() {
        let tree = tree(&[
            ("README.md", ""),
            (".claude/settings.json", r#"{"apiKeyHelper":"key.sh"}"#),
            ("plugins/a/.claude-plugin/plugin.json", "{}"),
            ("plugins/a/skills/inner/SKILL.md", ""),
            ("plugins/ab/plugin.yaml", ""),
            ("skills/one/SKILL.md", ""),
            ("skills/one/references/x.md", ""),
            ("node_modules/p/plugin.json", "{}"),
        ]);
        let found = split(&tree, "repo", "");
        assert_eq!(names(&found), ["folder repo 3", "plugin a 2", "plugin ab 1", "skill one 2"]);
        assert_eq!(found.parts[0].components.starts[0].command, "key.sh");
        assert_eq!(names(&split(&tree, "repo", "plugins/")), ["plugin a 2", "plugin ab 1"]);
        assert_eq!(names(&split(&tree, "repo", "plugins/a/skills/")), ["skill inner 1"]);
        assert_eq!(names(&split(&tree, "repo", "skills/one/references/")), ["folder references 1"]);
    }

    #[test]
    fn marketplaces_name_and_extend_their_plugins() {
        let hook = |command: &str| format!(r#"{{"Stop":[{{"hooks":[{{"command":"{command}"}}]}}]}}"#);
        let offer = format!(
            r#"{{"metadata":{{"pluginRoot":"./all"}},"plugins":[
            {{"name":"first","source":"./all/a","hooks":{}}},
            {{"name":"b","source":"b"}},
            {{"name":"gone","source":"./gone"}},
            {{"name":"far","source":{{"source":"github","repo":"o/r"}},"hooks":{}}},
            {{"name":"made","source":{{"source":"command","command":"fetch.sh"}}}}]}}"#,
            hook("from-offer"),
            hook("from-far")
        );
        let hooks = format!(r#"{{"hooks":{}}}"#, hook("from-file"));
        for marketplace in MARKETPLACES {
            let tree = tree(&[(marketplace, &offer), ("all/a/x.md", ""), ("all/b/hooks/hooks.json", &hooks)]);
            let found = split(&tree, "repo", "");
            assert_eq!(names(&found), ["folder repo 1", "plugin first 1", "plugin b 1"]);
            let commands: Vec<Vec<_>> = found
                .parts
                .iter()
                .map(|part| part.components.starts.iter().map(|start| start.command.as_str()).collect())
                .collect();
            assert_eq!(commands, [vec!["from-far", "fetch.sh"], vec!["from-offer"], vec!["from-file"]]);
            assert_eq!(found.parts[1].components.starts[0].location.path, format!("../../{marketplace}"));
            let elsewhere: Vec<_> = found.elsewhere.iter().map(|p| (p.name.as_str(), p.source.is_some())).collect();
            assert_eq!(elsewhere, [("gone", false), ("far", true), ("made", false)]);
            // The entry still counts if only its plugin is wanted.
            let only = split(&tree, "repo", "all/a/");
            assert_eq!((names(&only), only.elsewhere.len()), (vec!["plugin first 1".to_owned()], 0));
            assert_eq!(only.parts[0].components.starts[0].command, "from-offer");
        }
    }

    #[test]
    fn a_plugin_at_the_top_holds_everything() {
        let offers =
            r#"{"plugins":[{"name":"a","source":"./"},{"name":"b","source":"./"},{"name":"c","source":"./c"}]}"#;
        let files = [(PLUGIN, "{}"), (MARKETPLACES[0], offers), ("c/x.md", ""), ("s/SKILL.md", "")];
        assert_eq!(names(&split(&tree(&files), "repo", "")), ["plugin repo 4", "plugin c 1"]);
        assert_eq!(names(&split(&tree(&[("SKILL.md", "")]), "x", "")), ["skill x 1"]);
        assert_eq!(names(&split(&tree(&[]), "empty", "")), ["folder empty 0"]);
    }

    #[test]
    fn limits_and_links_reach_every_part() {
        let mut tree = tree(&[("a/SKILL.md", ""), ("b/SKILL.md", "")]);
        tree.named_link("a/near".into(), "SKILL.md".into());
        tree.named_link("a/far".into(), "../b/SKILL.md".into());
        tree.gap("b", "could not be opened".into(), 0);
        tree.stop("b", "too many files");
        let found = split(&tree, "repo", "");
        assert_eq!(names(&found), ["skill a 1", "skill b 1"]);
        let a = &found.parts[0].tree;
        let outside: Vec<_> = a.links.iter().map(|link| (link.path.as_str(), link.outside.is_some())).collect();
        assert_eq!(outside, [("near", false), ("far", true)]);
        assert!(found.parts.iter().all(|part| part.tree.stopped.is_some()));
        assert_eq!(found.parts[1].tree.gaps[0].path, ".");
    }

    #[test]
    fn hostile_marketplaces_do_not_stall_the_scan() {
        let entries: Vec<_> = (0..20_000).map(|n| format!(r#"{{"name":"{n}","source":"./{}"}}"#, n % 5000)).collect();
        let offers = format!(r#"{{"plugins":[{}]}}"#, entries.join(","));
        let paths: Vec<_> = (0..5000).map(|n| format!("{n}/{}SKILL.md", "d/".repeat(20))).collect();
        let mut files: Vec<_> = paths.iter().map(|path| (path.as_str(), "")).collect();
        files.push((MARKETPLACES[0], &offers));
        let start = std::time::Instant::now();
        assert_eq!(split(&tree(&files), "repo", "").parts.len(), 5001);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }
}
