//! Turns what an item can start into abilities and findings.

use std::collections::HashMap;

use skillscanner_api::{Ability, AbilityKind, Confidence, Finding, Location, Severity};

use super::{MAX_LOCATIONS, behaviour::Followed};

use crate::{
    components::{Grant, Start, StartKind},
    finding::{ability, finding},
};

const READ_FIRST: &str = "Read the script or command first. It runs with your permissions.";

pub(super) fn check(followed: &Followed, starts: &[Start], grants: &[Grant]) -> (Vec<Finding>, Vec<Ability>) {
    let mut findings = Vec::new();
    let mut abilities = Vec::new();
    for (index, start, more) in merged(starts) {
        let name = &start.name;
        let (rule, title, advice) = match start.kind {
            StartKind::Hook => ("autorun.hook", format!("Runs a command on {name}"), READ_FIRST),
            // Of an editor extension, only its code knows the command.
            StartKind::Server if start.command.is_empty() => (
                "autorun.mcp-server",
                format!("Can start the MCP server {name}"),
                "The code of the extension sets it up, so nothing about it could be checked. Trust the publisher or remove it.",
            ),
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
            StartKind::Server if start.command.is_empty() => format!("MCP server {name}, set up by the extension"),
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
        found.locations.extend(followed.scripts(index).into_iter().take(MAX_LOCATIONS));
        findings.push(found);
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
fn merged(starts: &[Start]) -> Vec<(usize, Start, Vec<Location>)> {
    let mut out: Vec<(usize, Start, Vec<Location>)> = Vec::new();
    let mut known: HashMap<(&str, bool), (usize, Vec<&str>)> = HashMap::new();
    for (position, start) in starts.iter().enumerate() {
        if start.kind == StartKind::Hook {
            let (index, events) = known.entry((&start.command, start.enabled)).or_insert((out.len(), Vec::new()));
            if !events.contains(&start.name.as_str()) && events.len() < 50 {
                events.push(&start.name);
            }
            if *index < out.len() {
                out[*index].2.push(start.location.clone());
                continue;
            }
        }
        out.push((position, start.clone(), Vec::new()));
    }
    for (index, events) in known.into_values() {
        let shown = events[..events.len().min(3)].join(", ");
        out[index].1.name = match events.len() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::at;

    #[test]
    fn one_command_on_many_events_is_one_finding() {
        let start = |name: &str, command: &str| Start {
            kind: StartKind::Hook,
            name: name.into(),
            command: command.into(),
            enabled: true,
            location: at("hooks.json", Some(1)),
            index: (0, 0),
            place: Vec::new(),
            program: None,
        };
        let starts = [start("A", "x"), start("B", "x"), start("C", "y"), start("D", "x"), start("E", "x")];
        let (findings, abilities) = check(&Followed::default(), &starts, &[]);
        let titles: Vec<_> = findings.iter().map(|f| (f.title.as_str(), f.count)).collect();
        assert_eq!(titles, [("Runs a command on A, B, D and 1 more", 4), ("Runs a command on C", 1)]);
        assert_eq!(abilities.len(), 2);
    }
}
