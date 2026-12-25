//! Project settings encountered by the opt-in home walk. Only inspect regular
//! files the walk actually saw, without probing skipped directories or links.

use std::path::{Path, PathBuf};

use skillscanner_api::{Agent, Status};

use super::{Discovery, Locations, StartKind};
use crate::components::MAX_MANIFEST_BYTES;

const MAX_FILES: usize = 1_024;
const MAX_ENTRIES: usize = 1_000;
const REASON: &str = "in project settings; whether the agent loads them depends on the project";

pub(super) struct Projects {
    user_folders: Vec<PathBuf>,
    files: usize,
    entries: usize,
    stopped: bool,
}

impl Projects {
    pub fn new(locations: &Locations) -> Self {
        let mut user_folders: Vec<_> = [&locations.claude, &locations.codex, &locations.gemini]
            .into_iter()
            .filter_map(|path| path.canonicalize().ok())
            .collect();
        user_folders.extend(locations.editors.join(".cursor").canonicalize());
        Self { user_folders, files: 0, entries: 0, stopped: false }
    }

    pub fn check(&mut self, dir: &Path, has: impl Fn(&str) -> bool, out: &mut Discovery) {
        if self.stopped {
            return;
        }
        if has(".mcp.json") {
            self.file(&dir.join(".mcp.json"), Agent::Claude, out);
        }
        let (agent, names): (_, &[&str]) = match dir.file_name().and_then(|name| name.to_str()) {
            Some(".claude") => (Agent::Claude, &["settings.json", "settings.local.json"]),
            Some(".codex") => (Agent::Codex, &["config.toml", "hooks.json"]),
            Some(".gemini") => (Agent::Gemini, &["settings.json"]),
            Some(".cursor") => (Agent::Editor, &["mcp.json", "permissions.json"]),
            Some(".vscode") => (Agent::Editor, &["mcp.json"]),
            _ => return,
        };
        if self.user_folders.iter().any(|path| path == dir) {
            return;
        }
        for name in names {
            if has(name) {
                self.file(&dir.join(name), agent, out);
            }
        }
    }

    fn file(&mut self, path: &Path, agent: Agent, out: &mut Discovery) {
        if self.stopped {
            return;
        }
        if self.files == MAX_FILES || self.entries == MAX_ENTRIES {
            out.problem(path, "the project settings limit was reached; the rest were not checked");
            self.stopped = true;
            return;
        }
        self.files += 1;
        let Some(settings) = out.read_settings(path, path, MAX_MANIFEST_BYTES as u64) else { return };
        let mut components = match agent {
            Agent::Editor if path.ends_with("permissions.json") => settings.cursor_permissions(),
            Agent::Editor => settings.editor_servers(),
            _ => settings.components(),
        };
        for gap in &components.gaps {
            out.problem(path, &gap.reason);
        }
        let remaining = MAX_ENTRIES - self.entries;
        let count = components.starts.len() + usize::from(!components.findings.is_empty());
        if count > remaining {
            out.problem(path, "too many project settings; some entries and later files were not checked");
            self.stopped = true;
            components.starts.truncate(remaining - usize::from(!components.findings.is_empty()));
        }
        self.entries += count.min(remaining);
        let first = out.found.len();
        let hooks_off = agent == Agent::Claude && settings.flag("/disableAllHooks") == Some(true);
        out.list_settings(Some(agent), &settings, components, |start| {
            if hooks_off && start.kind == StartKind::Hook {
                (Status::Disabled, "hooks are switched off in this project".into())
            } else {
                (Status::Unknown, REASON.into())
            }
        });
        for found in &mut out.found[first..] {
            found.project_setting = true;
            if found.item.status == Status::Active {
                found.item.status = Status::Unknown;
                found.item.reason = REASON.into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reports_the_project_limit_once_and_keeps_earlier_entries() {
        let home = tempfile::tempdir().unwrap();
        let mut projects = Projects::new(&Locations::under(home.path()));
        projects.entries = MAX_ENTRIES - 1;
        let path = home.path().join(".mcp.json");
        fs::write(&path, r#"{"mcpServers":{"one":{"command":"a"},"two":{"command":"b"}}}"#).unwrap();
        let mut out = Discovery::default();
        for _ in 0..2 {
            projects.file(&path, Agent::Claude, &mut out);
        }
        assert_eq!(out.found.len(), 1);
        assert!(out.found[0].project_setting);
        assert_eq!(out.problems.len(), 1);
        assert!(out.problems[0].message.contains("too many project settings"));
    }
}
