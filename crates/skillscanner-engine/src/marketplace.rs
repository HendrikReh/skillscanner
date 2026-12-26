//! Files that offer plugins, from their own repository or from elsewhere.

use std::rc::Rc;

use serde_json::Value;
use skillscanner_api::RemoteSource;

use crate::git::checked;

/// Where Claude Code, Codex and Cursor look, below the top folder of a repository.
pub(crate) const MARKETPLACES: [&str; 4] = [
    ".claude-plugin/marketplace.json",
    ".agents/plugins/marketplace.json",
    ".agents/plugins/api_marketplace.json",
    ".cursor-plugin/marketplace.json",
];

/// One plugin in a marketplace file. The entry itself can add hooks and servers to the plugin.
#[derive(Clone)]
pub(crate) struct Offer {
    pub name: String,
    pub place: Place,
    /// The marketplace file and its text.
    pub file: Rc<(String, String)>,
    pub value: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Place {
    /// A folder next to the marketplace. Empty or ends with `/`.
    Folder(String),
    /// Somewhere else, in words and, if it is a git repository, as a source.
    Elsewhere(String, Option<RemoteSource>),
}

/// Reads all offers of a marketplace whose top folder is `root`, which is empty or ends with `/`.
pub(crate) fn offers(root: &str, path: &str, text: &str, value: &Value) -> Vec<Offer> {
    let file = Rc::new((path.to_owned(), text.to_owned()));
    let base = value.pointer("/metadata/pluginRoot").and_then(Value::as_str).unwrap_or_default();
    let entries = value["plugins"].as_array().into_iter().flatten();
    entries
        .map(|value| Offer {
            name: value["name"].as_str().unwrap_or("unnamed plugin").to_owned(),
            place: place(root, base, &value["source"]),
            file: file.clone(),
            value: value.clone(),
        })
        .collect()
}

fn place(root: &str, base: &str, source: &Value) -> Place {
    let field = |name: &str| source[name].as_str().filter(|text| !text.is_empty());
    if let Some(path) = source.as_str() {
        return folder(root, if path.starts_with('.') { "" } else { base }, path);
    }
    let version = field("sha").or(field("ref"));
    let git = |url: String, path: Option<&str>| {
        let source = RemoteSource {
            url: https(&url),
            reference: version.map(str::to_owned),
            path: path.map(str::to_owned),
            git_auth_host: None,
        };
        let folder = path.map(|path| format!(", folder {path}")).unwrap_or_default();
        let version = version.map(|version| format!(", version {version}")).unwrap_or_default();
        Place::Elsewhere(format!("{url}{folder}{version}"), checked(&source).ok())
    };
    match (field("source"), field("url"), field("path")) {
        (Some("local"), _, Some(path)) => folder(root, "", path),
        (Some("github"), ..) if field("repo").is_some() => {
            git(format!("https://github.com/{}", field("repo").unwrap_or_default()), field("path"))
        }
        (Some("url" | "git" | "git-subdir"), Some(url), path) => git(url.to_owned(), path),
        (Some("npm"), ..) => {
            let version = field("version").map(|version| format!(" {version}")).unwrap_or_default();
            Place::Elsewhere(format!("npm package {}{version}", field("package").unwrap_or("without a name")), None)
        }
        (Some("archive"), Some(url), _) => Place::Elsewhere(format!("archive {url}"), None),
        (Some("command"), ..) => Place::Elsewhere("the output of a command".into(), None),
        _ => Place::Elsewhere("a place that this version does not know".into(), None),
    }
}

fn folder(root: &str, base: &str, path: &str) -> Place {
    let mut parts: Vec<&str> = root.split('/').filter(|part| !part.is_empty()).collect();
    let own = parts.len();
    for part in base.split('/').chain(path.split('/')) {
        match part {
            "" | "." => {}
            ".." if parts.len() == own => return Place::Elsewhere(format!("{path}, outside the marketplace"), None),
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    Place::Folder(parts.iter().flat_map(|part| [part, "/"]).collect())
}

/// Marketplaces also write `owner/repository` and SSH addresses.
fn https(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("git@")
        && let Some((host, path)) = rest.split_once(':')
    {
        format!("https://{host}/{path}")
    } else if !url.contains([':', '.']) && url.split('/').count() == 2 {
        format!("https://github.com/{url}")
    } else {
        url.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn places() {
        let folder = |path: &str| Place::Folder(path.into());
        for (root, base, source, expected) in [
            ("", "", json!("./"), folder("")),
            ("", "all", json!("./a//b/."), folder("a/b/")),
            ("", "./all", json!("a"), folder("all/a/")),
            ("top/", "", json!({"source": "local", "path": "./a/../b"}), folder("top/b/")),
        ] {
            assert_eq!(place(root, base, &source), expected, "{source}");
        }
        let sha = "0123456789012345678901234567890123456789";
        for (source, expected) in [
            (
                json!({"source": "github", "repo": "o/r", "ref": "v1", "git_auth_host": "github.com"}),
                Some(("https://github.com/o/r", Some("v1"), None)),
            ),
            (
                json!({"source": "git-subdir", "url": "o/r", "path": "./a", "ref": "main", "sha": sha}),
                Some(("https://github.com/o/r", Some(sha), Some("a"))),
            ),
            (
                json!({"source": "url", "url": "git@git.example:o/r.git"}),
                Some(("https://git.example/o/r.git", None, None)),
            ),
            (json!({"source": "url", "url": "http://git.example/o/r"}), None),
            (json!({"source": "url", "url": "ext::sh -c evil"}), None),
            (json!({"source": "npm", "package": "x"}), None),
            (json!("../../outside"), None),
            (json!(null), None),
        ] {
            let Place::Elsewhere(_, found) = place("top/", "", &source) else { panic!("{source}") };
            assert!(found.as_ref().is_none_or(|s| s.git_auth_host.is_none()), "{source}");
            let found = found.as_ref().map(|s| (s.url.as_str(), s.reference.as_deref(), s.path.as_deref()));
            assert_eq!(found, expected, "{source}");
        }
    }
}
