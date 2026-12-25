//! The packages of an item with their versions, for a list of known weaknesses.
//!
//! What is not looked up is written down as well. Otherwise an item could hide a package behind
//! something that nobody reads.

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    sync::LazyLock,
};

use regex::Regex;
use serde_json::Value;
use skillscanner_api::Location;

use super::code::{Manager, Package};
use crate::{finding::at, parse, tree::File};

/// How a public list of packages knows a package.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Need {
    /// The name that OSV uses, such as `npm`.
    pub ecosystem: &'static str,
    pub name: String,
    /// `None` if the item takes whatever fits at the moment.
    pub version: Option<String>,
}

/// How an item names a package.
#[derive(Clone, Debug)]
pub(crate) struct Named {
    /// The first place.
    pub place: Location,
    /// Only whoever develops or tests the item needs it.
    pub is_extra: bool,
    /// It has no version here, but the lock file next to it has one.
    pub is_locked: bool,
}

#[derive(Default)]
pub(crate) struct Needs {
    pub all: BTreeMap<Need, Named>,
    /// Packages from other places than the public lists. Their names may be private.
    pub elsewhere: BTreeSet<String>,
    /// Lists of packages that could not be read.
    pub unread: BTreeSet<String>,
    /// There were more than anyone would look up.
    pub is_cut: bool,
    /// Folder and name of each package in a lock file, for [`Named::is_locked`].
    locked: BTreeSet<(String, &'static str, String)>,
    /// Folders whose settings take npm packages from somewhere else: all, or only of a scope.
    other_registries: BTreeSet<(String, Option<String>)>,
}

/// Where a lock file gets a package from.
#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Public,
    Elsewhere,
    /// It is a part of the item, so everything else checks it.
    Local,
}

const MAX_NEEDS: usize = 5_000;
/// npm allows no longer ones.
const MAX_NAME: usize = 214;
const NPM: &str = "npm";
const PYPI: &str = "PyPI";
const CRATES: &str = "crates.io";
/// The public lists and their mirrors.
const PUBLIC: [&str; 14] = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npmmirror.com",
    "cdn.npmmirror.com",
    "registry.npm.taobao.org",
    "pypi.org",
    "pypi.python.org",
    "files.pythonhosted.org",
    "pypi.tuna.tsinghua.edu.cn",
    "mirrors.aliyun.com",
    "download.pytorch.org",
    "download-r2.pytorch.org",
    "index.crates.io",
    "static.crates.io",
];
const CRATES_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";

static PYTHON_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:\[[^\]]*\])?\s*(?:===?|@)\s*([0-9][\w.!+-]*)\s*$").expect("valid pattern"));
static NPM_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^=?v?(\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)$").expect("valid pattern"));
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:@[\w.~-]+/)?[A-Za-z0-9_][\w.~-]*$").expect("valid pattern"));
static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\w.!+~-]+$").expect("valid pattern"));
static PNPM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/?((?:@[^@/\s]+/)?[^@/\s]+)[@/](\d+\.\d+\.\d+[^_(\s]*)").expect("valid pattern"));

impl Needs {
    /// A package that a command names, or a file in `folder`.
    pub(super) fn add_package(&mut self, package: &Package, folder: Option<&str>, is_extra: bool, place: Location) {
        let whole = package.name.trim();
        let name = bare_name(package);
        let (ecosystem, rest) = match package.manager {
            Manager::Npm => (NPM, real_name(whole).strip_prefix(name)),
            Manager::PyPi => (PYPI, whole.strip_prefix(name)),
            Manager::Other(_) => return self.add_elsewhere(whole),
        };
        if is_elsewhere(whole) || folder.is_some_and(|folder| ecosystem == NPM && self.has_other_registry(folder, name))
        {
            return self.add_elsewhere(whole);
        }
        let rest = rest.unwrap_or_default();
        let version = match ecosystem {
            NPM => npm_version(rest.trim_start_matches('@')),
            _ => PYTHON_VERSION.captures(rest).map(|found| found[1].to_owned()),
        };
        let is_locked = version.is_none()
            && folder.is_some_and(|folder| self.locked.contains(&(folder.into(), ecosystem, usual(ecosystem, name))));
        // Other names, such as `$NAME`, are gaps in the report already.
        if is_name(name) {
            self.add(ecosystem, name, version, Named { place, is_extra, is_locked });
        }
    }

    pub(super) fn add_elsewhere(&mut self, name: &str) {
        if self.elsewhere.len() < MAX_NEEDS {
            self.elsewhere.insert(name.chars().take(200).collect());
        }
    }

    fn add(&mut self, ecosystem: &'static str, name: &str, version: Option<String>, named: Named) {
        if !is_name(name) || version.as_ref().is_some_and(|version| !is_version(version)) {
            return self.add_elsewhere(name);
        }
        let is_full = self.all.len() >= MAX_NEEDS;
        match self.all.entry(Need { ecosystem, name: usual(ecosystem, name), version }) {
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                known.is_extra &= named.is_extra;
                known.is_locked &= named.is_locked;
            }
            Entry::Vacant(_) if is_full => self.is_cut = true,
            Entry::Vacant(free) => {
                free.insert(named);
            }
        }
    }

    /// Settings, lock files, and packages that the item brings along. Has to come before
    /// [`add_package`](Self::add_package).
    pub(super) fn add_file(&mut self, file: &File, text: &str, is_test: bool) {
        let (folder, name) = file.path.rsplit_once('/').unwrap_or(("", &file.path));
        let mut lock = Lock { needs: self, path: &file.path, folder, is_test };
        let is_understood = match name {
            "package-lock.json" | "npm-shrinkwrap.json" => lock.npm(text),
            "bun.lock" => lock.bun(text),
            "yarn.lock" => lock.yarn(text),
            "pnpm-lock.yaml" => lock.pnpm(text),
            "uv.lock" | "poetry.lock" | "pdm.lock" => lock.toml(PYPI, text),
            "Cargo.lock" => lock.toml(CRATES, text),
            "package.json" if is_module(folder) => {
                if let Ok(value) = parse::json(text)
                    && let (Some(name), Some(version)) = (value["name"].as_str(), value["version"].as_str())
                    && folder.ends_with(&format!("node_modules/{name}"))
                {
                    lock.add(NPM, name, version, Origin::Public, false);
                }
                true
            }
            "METADATA" if folder.ends_with(".dist-info") => {
                let field = |key: &str| {
                    let mut lines = text.lines().take_while(|line| !line.is_empty());
                    lines.find_map(|line| line.strip_prefix(key)).map(str::trim)
                };
                if let (Some(name), Some(version)) = (field("Name:"), field("Version:")) {
                    lock.add(PYPI, name, version, Origin::Public, false);
                }
                true
            }
            ".npmrc" => {
                self.npm_settings(folder, text);
                true
            }
            // Bun's older format is not text.
            _ => true,
        };
        if !is_understood && self.unread.len() < MAX_NEEDS {
            self.unread.insert(file.path.clone());
        }
    }

    fn npm_settings(&mut self, folder: &str, text: &str) {
        for line in text.lines() {
            let Some((key, address)) = line.split_once('=') else { continue };
            let scope = match key.trim() {
                "registry" => None,
                key => match key.strip_suffix(":registry") {
                    Some(scope) => Some(scope.to_owned()),
                    None => continue,
                },
            };
            if origin(address.trim().trim_matches('"')) != Origin::Public && self.other_registries.len() < MAX_NEEDS {
                self.other_registries.insert((folder.to_owned(), scope));
            }
        }
    }

    fn has_other_registry(&self, folder: &str, name: &str) -> bool {
        let scope = name.split_once('/').map(|(scope, _)| scope.to_owned());
        self.other_registries.contains(&(folder.to_owned(), None))
            || scope.is_some_and(|scope| self.other_registries.contains(&(folder.to_owned(), Some(scope))))
    }
}

/// Reads one lock file. The methods return whether they understood it.
struct Lock<'a> {
    needs: &'a mut Needs,
    path: &'a str,
    folder: &'a str,
    /// It belongs to the tests of the item, so using the item does not need its packages.
    is_test: bool,
}

impl Lock<'_> {
    fn add(&mut self, ecosystem: &'static str, name: &str, version: &str, origin: Origin, is_extra: bool) {
        let version = if ecosystem == NPM { npm_version(version) } else { Some(version.to_owned()) };
        let is_public =
            origin == Origin::Public && !(ecosystem == NPM && self.needs.has_other_registry(self.folder, name));
        match version {
            _ if origin == Origin::Local => {}
            Some(version) if is_public => {
                if self.needs.locked.len() < 4 * MAX_NEEDS {
                    self.needs.locked.insert((self.folder.to_owned(), ecosystem, usual(ecosystem, name)));
                }
                let is_extra = is_extra || self.is_test;
                let named = Named { place: at(self.path, None), is_extra, is_locked: false };
                self.needs.add(ecosystem, name, Some(version), named);
            }
            _ => self.needs.add_elsewhere(name),
        }
    }

    fn npm(&mut self, text: &str) -> bool {
        let Ok(value) = parse::json(text) else { return false };
        let Some(packages) = value["packages"].as_object() else {
            self.old_npm(&value["dependencies"], 0);
            return true;
        };
        for (path, entry) in packages {
            let Some((_, name)) = path.rsplit_once("node_modules/") else { continue };
            if entry["link"] == true {
                continue;
            }
            // An alias keeps the real name in the entry.
            let name = entry["name"].as_str().unwrap_or(name);
            let origin = entry["resolved"].as_str().map_or(Origin::Public, origin);
            self.add(NPM, name, entry["version"].as_str().unwrap_or_default(), origin, is_extra(entry));
        }
        true
    }

    fn old_npm(&mut self, packages: &Value, depth: usize) {
        for (name, entry) in packages.as_object().into_iter().flatten() {
            let version = entry["version"].as_str().unwrap_or_default();
            let place = entry["resolved"].as_str().map_or(Origin::Public, origin);
            match version.strip_prefix("npm:").and_then(|alias| alias.rsplit_once('@')) {
                Some((name, version)) => self.add(NPM, name, version, place, is_extra(entry)),
                None if version.contains(':') => self.add(NPM, name, version, origin(version), is_extra(entry)),
                None => self.add(NPM, name, version, place, is_extra(entry)),
            }
            if depth < 50 {
                self.old_npm(&entry["dependencies"], depth + 1);
            }
        }
    }

    fn bun(&mut self, text: &str) -> bool {
        let Ok(value) = parse::json(text) else { return false };
        for (_, entry) in value["packages"].as_object().into_iter().flatten() {
            let whole = entry[0].as_str().unwrap_or_default();
            let (name, version) = split_npm(whole);
            // An empty address is the usual registry.
            let place = match entry[1].as_str() {
                _ if is_local(version) => Origin::Local,
                Some(address) if !address.is_empty() => origin(address),
                _ => Origin::Public,
            };
            self.add(NPM, name, version, place, false);
        }
        true
    }

    fn yarn(&mut self, text: &str) -> bool {
        let mut entry: Option<[&str; 4]> = None;
        for line in text.lines().chain(["end:"]) {
            let is_header = !line.is_empty() && !line.starts_with([' ', '\t', '#']);
            if is_header {
                if let Some([header, version, resolved, resolution]) = entry.take() {
                    self.yarn_entry(header, version, resolved, resolution);
                }
                entry =
                    line.trim_end().strip_suffix(':').filter(|key| *key != "__metadata").map(|key| [key, "", "", ""]);
                continue;
            }
            let Some(entry) = &mut entry else { continue };
            // Deeper lines are about other packages.
            let Some(field) = line.strip_prefix("  ").filter(|field| !field.starts_with(' ')) else { continue };
            let Some((key, value)) = field.split_once(' ') else { continue };
            let value = value.trim().trim_matches('"');
            match key.trim_end_matches(':') {
                "version" => entry[1] = value,
                "resolved" => entry[2] = value,
                "resolution" => entry[3] = value,
                _ => {}
            }
        }
        true
    }

    fn yarn_entry(&mut self, header: &str, version: &str, resolved: &str, resolution: &str) {
        if !resolution.is_empty() {
            // The newer format: `name@npm:1.0.0`, with an address if it is not the usual one.
            let (name, rest) = split_npm(resolution);
            let place = match rest.strip_prefix("npm:") {
                Some(rest) if !rest.contains("::") => Origin::Public,
                None if is_local(rest) || rest.starts_with("patch:") => Origin::Local,
                _ => Origin::Elsewhere,
            };
            return self.add(NPM, name, version, place, false);
        }
        let first = header.split(',').next().unwrap_or(header).trim().trim_matches('"');
        let (name, rest) = split_npm(real_name(first));
        let place = match resolved {
            _ if is_local(rest) => Origin::Local,
            "" => Origin::Public,
            resolved => origin(resolved),
        };
        self.add(NPM, name, version, place, false);
    }

    fn pnpm(&mut self, text: &str) -> bool {
        let mut is_inside = false;
        let mut entry: Option<(&str, Origin, bool)> = None;
        for line in text.lines().chain(["end:"]) {
            let indent = line.len() - line.trim_start().len();
            if line.trim().is_empty() || indent > 2 {
                if let Some((_, place, is_dev)) = &mut entry {
                    if let Some((_, address)) = line.split_once("tarball: ") {
                        *place = origin(address.trim_start_matches(['"', '\'']));
                    }
                    *is_dev |= line.trim() == "dev: true";
                }
                continue;
            }
            if let Some((key, place, is_dev)) = entry.take() {
                match PNPM.captures(key) {
                    Some(found) => self.add(NPM, &found[1], &found[2], place, is_dev),
                    None if is_local(split_npm(key).1) || is_local(key) => {}
                    None => self.needs.add_elsewhere(key),
                }
            }
            if indent == 0 {
                is_inside = line.starts_with("packages:");
            } else if is_inside {
                let key = line.trim();
                let key = match key.chars().next() {
                    Some(quote @ ('"' | '\'')) => key[1..].split(quote).next().unwrap_or_default(),
                    _ => key.split(": ").next().unwrap_or_default().trim_end_matches(':'),
                };
                entry = Some((key, Origin::Public, false));
            }
        }
        true
    }

    fn toml(&mut self, ecosystem: &'static str, text: &str) -> bool {
        let Ok(value) = parse::toml(text) else { return false };
        for entry in value["package"].as_array().into_iter().flatten() {
            let name = entry["name"].as_str().unwrap_or_default();
            self.add(
                ecosystem,
                name,
                entry["version"].as_str().unwrap_or_default(),
                toml_origin(entry, ecosystem),
                false,
            );
        }
        true
    }
}

fn is_extra(entry: &Value) -> bool {
    ["dev", "devOptional"].iter().any(|key| entry[key] == true)
}

/// The name without version, extras and address.
pub(super) fn bare_name(package: &Package) -> &str {
    let name = package.name.trim();
    match package.manager {
        _ if is_elsewhere(name) => name,
        Manager::Npm => split_npm(real_name(name)).0,
        Manager::Other(_) => name.split(['=', '@']).next().unwrap_or(name),
        Manager::PyPi => name.split(['=', '<', '>', '~', '!', '[', ';', ' ', '@']).next().unwrap_or(name),
    }
}

pub(super) fn is_elsewhere(name: &str) -> bool {
    name.contains("://") || name.starts_with("git@") || name.starts_with("github:") || name.starts_with("git+")
}

/// What `other-name@npm:name@1.0.0` really installs.
pub(super) fn real_name(whole: &str) -> &str {
    let spec = whole.split_once("@npm:").filter(|(alias, _)| !alias.is_empty()).map(|(_, spec)| spec);
    spec.filter(|spec| is_alias(spec)).unwrap_or(whole)
}

/// Whether the text after `npm:` names a package. It can also be only a version.
pub(super) fn is_alias(spec: &str) -> bool {
    let starts_like_name = spec.starts_with(|c: char| c == '@' || c.is_ascii_alphabetic());
    spec.chars().skip(1).any(|c| c == '@') || starts_like_name && !matches!(spec, "latest" | "next" | "beta" | "canary")
}

/// Name and version of `name@1.0.0` or `@scope/name@1.0.0`.
fn split_npm(whole: &str) -> (&str, &str) {
    match whole.char_indices().skip(1).find(|(_, c)| *c == '@') {
        Some((at, _)) => (&whole[..at], &whole[at + 1..]),
        None => (whole, ""),
    }
}

fn is_name(name: &str) -> bool {
    name.len() <= MAX_NAME && NAME.is_match(name)
}

/// The server refuses a question with a strange version, and all others that come with it.
fn is_version(version: &str) -> bool {
    version.len() <= MAX_NAME && VERSION.is_match(version)
}

/// Python does not care about upper case and separators.
fn usual(ecosystem: &str, name: &str) -> String {
    if ecosystem == PYPI { name.to_lowercase().replace(['_', '.'], "-") } else { name.to_owned() }
}

fn npm_version(text: &str) -> Option<String> {
    NPM_VERSION.captures(text.trim()).map(|found| found[1].to_owned())
}

/// `…/node_modules/name` or `…/node_modules/@scope/name`, not a folder deeper in a package.
fn is_module(folder: &str) -> bool {
    let rest = folder.rsplit_once("node_modules/").map_or("", |(_, rest)| rest);
    !rest.is_empty() && rest.matches('/').count() == usize::from(rest.starts_with('@'))
}

fn is_local(spec: &str) -> bool {
    ["file:", "link:", "portal:", "workspace:", "root:"].iter().any(|start| spec.starts_with(start))
}

/// Only for the start of an address.
pub(super) fn is_public_registry(address: &str) -> bool {
    origin(address) == Origin::Public
}

fn origin(address: &str) -> Origin {
    if is_local(address) {
        return Origin::Local;
    }
    let host = address.strip_prefix("https://").or_else(|| address.strip_prefix("http://"));
    let host = host.map(|rest| rest.split(['/', '?', '#', '\\']).next().unwrap_or_default());
    // A name and a password can come before the host.
    let host = host.map(|host| host.rsplit('@').next().unwrap_or_default().split(':').next().unwrap_or_default());
    if host.is_some_and(|host| PUBLIC.contains(&host)) { Origin::Public } else { Origin::Elsewhere }
}

fn toml_origin(entry: &Value, ecosystem: &str) -> Origin {
    let source = &entry["source"];
    let has = |key: &str| !source[key].is_null() || !entry[key].is_null();
    match source {
        // The project itself.
        Value::Null if ecosystem == CRATES => Origin::Local,
        Value::String(source) if source == CRATES_INDEX => Origin::Public,
        Value::String(source) => source.strip_prefix("sparse+").map_or(Origin::Elsewhere, origin),
        _ if ["virtual", "editable", "directory", "path"].iter().any(|key| has(key)) => Origin::Local,
        _ if has("git") => Origin::Elsewhere,
        // Poetry names the kind, and other tools use it as the key.
        _ => match source["type"].as_str() {
            Some("directory" | "file") => Origin::Local,
            _ => match source["registry"].as_str().or(source["url"].as_str()).or(entry["url"].as_str()) {
                Some(address) => origin(address),
                None if source.is_null() => Origin::Public,
                None => Origin::Elsewhere,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collected(files: &[(&str, &str)]) -> Needs {
        let mut needs = Needs::default();
        for (path, text) in files {
            let file = File { path: (*path).into(), data: Vec::new().into(), executable: false };
            needs.add_file(&file, text, false);
        }
        needs
    }

    fn lines(needs: &Needs) -> Vec<String> {
        let line = |(need, named): (&Need, &Named)| {
            let extra = if named.is_extra { " extra" } else { "" };
            format!("{} {} {}{extra}", need.ecosystem, need.name, need.version.as_deref().unwrap_or("?"))
        };
        needs.all.iter().map(line).collect()
    }

    fn read(path: &str, text: &str) -> Vec<String> {
        lines(&collected(&[(path, text)]))
    }

    fn elsewhere(path: &str, text: &str) -> Vec<String> {
        let needs = collected(&[(path, text)]);
        assert_eq!(lines(&needs), [""; 0], "{path}");
        needs.elsewhere.into_iter().collect()
    }

    #[test]
    fn lock_files() {
        let new = r#"{"packages":{"":{"version":"9.9.9"},"node_modules/a":{"version":"1.2.3"},
            "node_modules/a/node_modules/@s/b":{"version":"2.0.0-rc.1"},"node_modules/c":{"version":"1.0.0","dev":true},
            "node_modules/d":{"link":true},"node_modules/e":{"name":"real","version":"3.0.0"},"lib":{"version":"1.0.0"}}}"#;
        assert_eq!(
            read("x/package-lock.json", new),
            ["npm @s/b 2.0.0-rc.1", "npm a 1.2.3", "npm c 1.0.0 extra", "npm real 3.0.0"]
        );
        let old = r#"{"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"c":{"version":"1.0.0","dev":true}}}"#;
        assert_eq!(read("package-lock.json", old), ["npm a 1.0.0", "npm b 2.0.0", "npm c 1.0.0 extra"]);
        let bun = r#"{"packages":{"a":["a@1.0.0","",{},"sha"],"w":["w@workspace:lib"],"@s/b":["@s/b@2.1.0"],}}"#;
        assert_eq!(read("bun.lock", bun), ["npm @s/b 2.1.0", "npm a 1.0.0"]);
        let yarn = "# yarn lockfile v1\n\n\n\"@s/b@^2.0.0\", \"@s/b@~2.1.0\":\n  version \"2.1.0\"\n  resolved \"https://registry.yarnpkg.com/@s/b/-/b-2.1.0.tgz#0\"\n  dependencies:\n    a \"^1\"\n\na@^1:\n  version \"1.0.0\"\n";
        assert_eq!(read("yarn.lock", yarn), ["npm @s/b 2.1.0", "npm a 1.0.0"]);
        let berry = "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n";
        assert_eq!(read("yarn.lock", berry), ["npm a 1.0.0"]);
        let pnpm = "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: x}\n  '@s/b@2.1.0(a@1.0.0)':\n    x: y\n  /c/3.0.0:\n    x: y\n";
        assert_eq!(read("pnpm-lock.yaml", pnpm), ["npm @s/b 2.1.0", "npm a 1.0.0", "npm c 3.0.0"]);
        let uv = "[[package]]\nname = \"me\"\nversion = \"0.1\"\nsource = { virtual = \".\" }\n[[package]]\nname = \"Typing_Extensions\"\nversion = \"4.1\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(read("uv.lock", uv), ["PyPI typing-extensions 4.1"]);
        assert_eq!(read("poetry.lock", "[[package]]\nname = \"a\"\nversion = \"1\"\n"), ["PyPI a 1"]);
        let cargo = "[[package]]\nname = \"me\"\nversion = \"0.1.0\"\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(read("Cargo.lock", cargo), ["crates.io a 1.0.0"]);
    }

    #[test]
    fn packages_in_the_item() {
        let own = r#"{"name":"@s/b","version":"1.0.0"}"#;
        assert_eq!(read("node_modules/@s/b/package.json", own), ["npm @s/b 1.0.0"]);
        assert_eq!(read("node_modules/@s/b/dist/package.json", own), [""; 0]);
        assert_eq!(read("package.json", own), [""; 0]);
        let metadata = "Metadata-Version: 2.1\nName: A.b\nVersion: 1.0\n\nName: other\n";
        assert_eq!(read("lib/A.b-1.0.dist-info/METADATA", metadata), ["PyPI a-b 1.0"]);
    }

    #[test]
    fn aliases_in_lock_files() {
        let new = r#"{"packages":{"node_modules/left":{"name":"real","version":"1.0.0"}}}"#;
        let old = r#"{"dependencies":{"left":{"version":"npm:real@1.0.0"}}}"#;
        assert_eq!(read("package-lock.json", new), ["npm real 1.0.0"]);
        assert_eq!(read("package-lock.json", old), ["npm real 1.0.0"]);
        let yarn = "\"left@npm:real@1.0.0\":\n  version \"1.0.0\"\n";
        let berry = "\"left@npm:real@1.0.0\":\n  version: 1.0.0\n  resolution: \"real@npm:1.0.0\"\n";
        assert_eq!(read("yarn.lock", yarn), ["npm real 1.0.0"]);
        assert_eq!(read("yarn.lock", berry), ["npm real 1.0.0"]);
    }

    #[test]
    fn private_names_stay_here() {
        for (path, text) in [
            (
                "package-lock.json",
                r#"{"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://npm.acme.example/a.tgz"}}}"#,
            ),
            (
                "package-lock.json",
                r#"{"packages":{"node_modules/a":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/a.git#0"}}}"#,
            ),
            (
                "package-lock.json",
                r#"{"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org@acme.example/a"}}}"#,
            ),
            ("package-lock.json", r#"{"dependencies":{"a":{"version":"git+ssh://git@github.com/x/a.git#0"}}}"#),
            ("yarn.lock", "a@^1:\n  version \"1.0.0\"\n  resolved \"https://npm.acme.example/a.tgz\"\n"),
            (
                "yarn.lock",
                "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0::__archiveUrl=https%3A%2F%2Facme.example\"\n",
            ),
            ("bun.lock", r#"{"packages":{"a":["a@1.0.0","https://npm.acme.example/",{},"sha"]}}"#),
            ("bun.lock", r#"{"packages":{"a":["a@github:x/a#0",{},"sha"]}}"#),
            (
                "pnpm-lock.yaml",
                "packages:\n  a@1.0.0:\n    resolution: {integrity: x, tarball: https://npm.acme.example/a.tgz}\n",
            ),
            (
                "uv.lock",
                "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = { registry = \"https://pypi.acme.example/simple\" }\n",
            ),
            ("uv.lock", "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = { git = \"https://github.com/x/a\" }\n"),
            (
                "poetry.lock",
                "[[package]]\nname = \"a\"\nversion = \"1\"\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.acme.example\"\n",
            ),
            (
                "Cargo.lock",
                "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://acme.example/index\"\n",
            ),
            // A version that the server would refuse.
            ("uv.lock", "[[package]]\nname = \"a\"\nversion = \"1 or so\"\n"),
        ] {
            assert_eq!(elsewhere(path, text), ["a"], "{text}");
        }
        // Parts of the item are neither looked up nor missed.
        for (path, text) in [
            (
                "package-lock.json",
                r#"{"packages":{"node_modules/a":{"link":true},"node_modules/b":{"version":"1.0.0","resolved":"file:b"}}}"#,
            ),
            ("yarn.lock", "\"a@file:./a\":\n  version \"1.0.0\"\n"),
            ("yarn.lock", "\"a@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"a@workspace:.\"\n"),
            ("pnpm-lock.yaml", "packages:\n  file:a:\n    x: y\n  a@file:a:\n    x: y\n"),
            ("uv.lock", "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = { editable = \".\" }\n"),
            ("Cargo.lock", "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n"),
        ] {
            assert_eq!(elsewhere(path, text), [""; 0], "{text}");
        }
        // Settings next to the lock file count, others do not.
        let lock = r#"{"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/@acme/b":{"version":"1.0.0"}}}"#;
        let settings = "@acme:registry=https://npm.acme.example/\n";
        let needs = collected(&[(".npmrc", settings), ("package-lock.json", lock)]);
        assert_eq!((lines(&needs), needs.elsewhere.len()), (vec!["npm a 1.0.0".to_owned()], 1));
        let needs = collected(&[("docs/.npmrc", "registry=https://npm.acme.example/"), ("package-lock.json", lock)]);
        assert_eq!((needs.all.len(), needs.elsewhere.len()), (2, 0));
        assert_eq!(collected(&[("package-lock.json", "{")]).unread.len(), 1);
    }

    fn package(manager: Manager, whole: &str) -> Package {
        Package { manager, name: whole.into(), line: 1, runs: false }
    }

    #[test]
    fn versions() {
        for (manager, whole, expected) in [
            (Manager::Npm, "a@1.2.3", "npm a 1.2.3"),
            (Manager::Npm, "@s/a@1.2.3", "npm @s/a 1.2.3"),
            (Manager::Npm, "a@^1.2.3", "npm a ?"),
            (Manager::Npm, "a@1.2", "npm a ?"),
            (Manager::Npm, "a@latest", "npm a ?"),
            (Manager::Npm, "a", "npm a ?"),
            (Manager::Npm, "other@npm:a@1.2.3", "npm a 1.2.3"),
            (Manager::Npm, "other@npm:@s/a@1.2.3", "npm @s/a 1.2.3"),
            (Manager::Npm, "a@npm:^1.2.3", "npm a ?"),
            (Manager::PyPi, "a==2.0", "PyPI a 2.0"),
            (Manager::PyPi, "a[x] == 2.0", "PyPI a 2.0"),
            (Manager::PyPi, "a@2025.1.14", "PyPI a 2025.1.14"),
            (Manager::PyPi, "a>=2", "PyPI a ?"),
            (Manager::PyPi, "a==2.*", "PyPI a ?"),
        ] {
            let mut needs = Needs::default();
            needs.add_package(&package(manager, whole), None, false, at("x", None));
            assert_eq!(lines(&needs), [expected], "{whole}");
        }
        // No public list can know these.
        for (manager, whole, count) in [
            (Manager::PyPi, "git+https://x.example/r", 1),
            (Manager::PyPi, "a @ https://x.example/a.whl", 1),
            (Manager::Other("RubyGems"), "a", 1),
            (Manager::Npm, "$NAME", 0),
        ] {
            let mut needs = Needs::default();
            needs.add_package(&package(manager, whole), None, false, at("x", None));
            assert_eq!((needs.all.len(), needs.elsewhere.len()), (0, count), "{whole}");
        }
    }

    /// Otherwise an old lock file somewhere in the item could hide what a command really gets.
    #[test]
    fn a_lock_file_hides_nothing() {
        let lock = r#"{"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
        for (folder, is_locked) in [(Some("x"), true), (Some(""), false), (None, false)] {
            let mut needs = collected(&[("x/package-lock.json", lock)]);
            needs.add_package(&package(Manager::Npm, "a@^1"), folder, false, at("x", None));
            assert_eq!(lines(&needs), ["npm a ?", "npm a 1.0.0"]);
            assert_eq!(needs.all.values().next().map(|named| named.is_locked), Some(is_locked), "{folder:?}");
        }
    }

    #[test]
    fn hostile_lock_files_do_not_stall() {
        let start = std::time::Instant::now();
        let deep = "{\"dependencies\":{\"a\":".repeat(100) + "{}" + &"}}".repeat(100);
        for (path, text) in [
            ("yarn.lock", "a@1:\n".repeat(200_000) + &"  x\n".repeat(200_000)),
            ("yarn.lock", format!("a@1:\n{}", "  x\n".repeat(500_000))),
            ("pnpm-lock.yaml", "  a@1".repeat(300_000)),
            ("package-lock.json", deep),
        ] {
            read(path, &text);
        }
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }
}
