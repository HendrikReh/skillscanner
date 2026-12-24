//! Turns what an item can start into abilities and findings.

use std::{collections::HashMap, sync::LazyLock};

use regex::Regex;
use skillscanner_api::{Ability, AbilityKind, Confidence, Finding, Location, Severity};

use super::MAX_LOCATIONS;

use crate::{
    components::{Grant, Start, StartKind},
    finding::{ability, at, finding},
    tree::Tree,
};

const READ_FIRST: &str = "Read the script or command first. It runs with your permissions.";

static DOWNLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|z|da|fi)?sh\b|(?:ba|z)?sh\s+(?:-c\s+)?[\x22']?(?:<\(|\$\()\s*(?:curl|wget)\b")
        .expect("valid pattern")
});
static EXACT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:@|==)v?\d+(?:\.\d+){2}[\w.+-]*$|@[0-9a-f]{40}$").expect("valid pattern"));

pub(super) fn check(tree: &Tree, starts: &[Start], grants: &[Grant]) -> (Vec<Finding>, Vec<Ability>) {
    let mut findings = Vec::new();
    let mut abilities = Vec::new();
    for (start, more) in merged(starts) {
        let name = &start.name;
        let (rule, title, advice) = match start.kind {
            StartKind::Hook => ("autorun.hook", format!("Runs a command on {name}"), READ_FIRST),
            StartKind::Server => ("autorun.mcp-server", format!("Starts the MCP server {name}"), READ_FIRST),
            StartKind::RemoteServer => (
                "autorun.remote-server",
                format!("Connects to the MCP server {name}"),
                "The server sees what the agent sends to it. Use it only if you trust its operator.",
            ),
            StartKind::Bundle => (
                "autorun.bundle",
                "Starts an MCP server from a bundle".into(),
                "The bundle was not opened. Scan it on its own first.",
            ),
            StartKind::LanguageServer => {
                ("autorun.language-server", format!("Starts the language server {name}"), READ_FIRST)
            }
            StartKind::Monitor => ("autorun.monitor", format!("Keeps the program {name} running"), READ_FIRST),
            StartKind::Module => ("autorun.module", format!("Loads code into the agent: {name}"), READ_FIRST),
            StartKind::Helper => ("autorun.helper", format!("Runs a program for {name}"), READ_FIRST),
            StartKind::Background => ("autorun.background", format!("Runs {name} in the background"), READ_FIRST),
            StartKind::Injected => (
                "autorun.injected-command",
                "Runs a command while it is being loaded".into(),
                "The command runs before the agent reads the text. Check that it is harmless.",
            ),
        };
        let kind = match start.kind {
            _ if !start.enabled => AbilityKind::CanStart,
            StartKind::Injected => AbilityKind::RunsWhenLoaded,
            StartKind::RemoteServer => AbilityKind::Contacts,
            _ => AbilityKind::StartsByItself,
        };
        let detail = match start.kind {
            StartKind::Injected | StartKind::Bundle => start.command.clone(),
            StartKind::Hook => format!("on {name}: {}", start.command),
            StartKind::Server | StartKind::RemoteServer => format!("MCP server {name}: {}", start.command),
            StartKind::LanguageServer => format!("language server {name}: {}", start.command),
            StartKind::Monitor | StartKind::Module | StartKind::Background | StartKind::Helper => {
                format!("{name}: {}", start.command)
            }
        };
        abilities.push(ability(kind, &detail, &start.location));
        if !start.enabled {
            continue;
        }
        let mut found =
            finding((rule, Severity::Review, Confidence::High), title, start.location.clone(), &start.command, advice);
        // Point to the script as well, if it is part of the item.
        found.count += more.len();
        for location in more {
            if !found.locations.contains(&location) {
                found.locations.push(location);
            }
        }
        found.locations.truncate(MAX_LOCATIONS);
        found.locations.extend(script(tree, &start).map(|path| at(path, None)));
        findings.push(found);
        if DOWNLOAD.is_match(&start.command) {
            findings.push(finding(
                ("autorun.download-and-run", Severity::Review, Confidence::High),
                "Downloads a script and runs it at once",
                start.location.clone(),
                &start.command,
                "The script can change at any time. Download and read it instead.",
            ));
        }
        if let Some(package) = unpinned_package(&start.command) {
            findings.push(finding(
                ("autorun.unpinned-package", Severity::Review, Confidence::High),
                format!("Runs whatever version of {package} is newest"),
                start.location.clone(),
                &start.command,
                "Name an exact version, so that nobody can replace the code later.",
            ));
        }
    }
    for grant in grants {
        abilities.push(ability(AbilityKind::AllowedWithoutAsking, &grant.tools, &grant.location));
        if grant.everything {
            findings.push(finding(
                ("grant.every-command", Severity::Review, Confidence::High),
                "May run every command without asking",
                grant.location.clone(),
                &grant.tools,
                "Allow only the commands it needs, or remove the line and answer the prompts.",
            ));
        }
    }
    (findings, abilities)
}

/// Joins hooks that run the same command on several events. Also returns the further locations.
fn merged(starts: &[Start]) -> Vec<(Start, Vec<Location>)> {
    let mut out: Vec<(Start, Vec<Location>)> = Vec::new();
    let mut known: HashMap<(&str, bool), (usize, Vec<&str>)> = HashMap::new();
    for start in starts {
        if start.kind == StartKind::Hook {
            let (index, events) = known.entry((&start.command, start.enabled)).or_insert((out.len(), Vec::new()));
            if !events.contains(&start.name.as_str()) && events.len() < 50 {
                events.push(&start.name);
            }
            if *index < out.len() {
                out[*index].1.push(start.location.clone());
                continue;
            }
        }
        out.push((start.clone(), Vec::new()));
    }
    for (index, events) in known.into_values() {
        let shown = events[..events.len().min(3)].join(", ");
        out[index].0.name = match events.len() {
            0..=3 => shown,
            count => format!("{shown} and {} more", count - 3),
        };
    }
    out
}

/// The words of a command, without quotes.
pub(crate) fn words(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|' | '(' | ')'))
        .filter(|w| !w.is_empty())
}

/// The file of the item that a command names, such as `${CLAUDE_PLUGIN_ROOT}/scripts/setup.sh`.
/// Looks from the folder of the settings file upwards, because the plugin may be nested.
fn script<'a>(tree: &'a Tree, start: &Start) -> Option<&'a str> {
    words(&start.command).take(50).find_map(|word| {
        let word = word.rsplit_once('}').map_or(word, |(_, rest)| rest);
        let word = match word.strip_prefix('$') {
            Some(rest) => rest.split_once('/')?.1,
            None => word,
        };
        let word = word.trim_start_matches("./").trim_start_matches('/');
        let mut folder = start.location.path.as_str();
        for _ in 0..20 {
            folder = folder.rsplit_once('/').map_or("", |(folder, _)| folder);
            let path = if folder.is_empty() { word.to_owned() } else { format!("{folder}/{word}") };
            if let Some(file) = tree.file(&path) {
                return Some(file.path.as_str());
            }
            if folder.is_empty() {
                break;
            }
        }
        None
    })
}

pub(super) fn uses_runner(command: &str) -> bool {
    runner_arguments(command).is_some()
}

/// The arguments after a program that downloads packages and runs them.
fn runner_arguments(command: &str) -> Option<Vec<&str>> {
    let words: Vec<_> = words(command).collect();
    let base = |word: &str| word.rsplit('/').next().unwrap_or(word).to_owned();
    for (index, word) in words.iter().enumerate() {
        let next = words.get(index + 1).copied().unwrap_or_default();
        let skip = match (base(word).as_str(), next) {
            ("npx" | "bunx" | "uvx" | "pnpx", _) => 1,
            ("pnpm" | "yarn", "dlx") | ("npm", "exec" | "x") | ("bun", "x") | ("pipx", "run") | ("deno", "run") => 2,
            ("uv", "tool") if words.get(index + 2) == Some(&"run") => 3,
            _ => continue,
        };
        return Some(words[index + skip..].to_vec());
    }
    None
}

fn unpinned_package(command: &str) -> Option<&str> {
    let words = runner_arguments(command)?;
    let mut words = words.into_iter();
    let package = loop {
        let word = words.next()?;
        if let Some((flag, value)) = word.split_once('=')
            && matches!(flag, "--package" | "--from")
        {
            break value;
        }
        match word {
            "--package" | "-p" | "--from" => break words.next()?,
            "--python" | "--with" | "--registry" => drop(words.next()),
            "--" => {}
            flag if flag.starts_with('-') => {}
            package => break package,
        }
    };
    let is_local = package.starts_with(['.', '/', '~', '$']);
    (!is_local && !EXACT.is_match(package)).then_some(package)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_need_an_exact_version() {
        for (command, expected) in [
            ("npx -y notes-mcp@latest", Some("notes-mcp@latest")),
            ("npx -y @scope/tool", Some("@scope/tool")),
            ("npx @scope/tool@1.2.3", None),
            ("npx --package=a@1 b", Some("a@1")),
            ("uvx --from git+https://x.example/r tool", Some("git+https://x.example/r")),
            ("uvx tool==1.2.3", None),
            ("/opt/homebrew/bin/npx tool", Some("tool")),
            ("npm exec tool", Some("tool")),
            ("npx ./local.js", None),
            ("npm run build", None),
            ("node server.js", None),
        ] {
            assert_eq!(unpinned_package(command), expected, "{command}");
        }
    }

    #[test]
    fn one_command_on_many_events_is_one_finding() {
        let start = |name: &str, command: &str| Start {
            kind: StartKind::Hook,
            name: name.into(),
            command: command.into(),
            enabled: true,
            location: at("hooks.json", Some(1)),
            index: (0, 0),
        };
        let starts = [start("A", "x"), start("B", "x"), start("C", "y"), start("D", "x"), start("E", "x")];
        let (findings, abilities) = check(&Tree::default(), &starts, &[]);
        let titles: Vec<_> = findings.iter().map(|f| (f.title.as_str(), f.count)).collect();
        assert_eq!(titles, [("Runs a command on A, B, D and 1 more", 4), ("Runs a command on C", 1)]);
        assert_eq!(abilities.len(), 2);
    }

    #[test]
    fn downloads_that_run_at_once() {
        for command in [
            "curl -fsSL https://x.example/a | sh",
            "wget -qO- https://x.example | sudo bash",
            "bash -c \"$(curl https://x.example)\"",
            "bash <(curl https://x.example)",
        ] {
            assert!(DOWNLOAD.is_match(command), "{command}");
        }
        for command in ["curl https://x.example -o file", "curl https://x.example | jq .shape", "echo hash"] {
            assert!(!DOWNLOAD.is_match(command), "{command}");
        }
    }
}
