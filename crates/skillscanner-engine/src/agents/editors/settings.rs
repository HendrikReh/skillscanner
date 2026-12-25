//! Read known user settings even when the editor has no extensions.
//! Profile selection and administrator overrides are not inferred from disk.

use sha2::{Digest as _, Sha256};
use skillscanner_api::{Confidence, Severity, Status};

use super::{AGENT, Discovery, Locations};
use crate::{
    agents::Settings,
    components::{Components, MAX_MANIFEST_BYTES},
    finding::{at, finding},
    parse::line_of,
    tree::hex,
};

const MAX_PROFILES: usize = 64;
const MAX_ENTRIES: usize = 1_000;
const MAX_BYTES: usize = 16 << 20;

enum Kind {
    Servers,
    Preferences,
    CursorPermissions,
}

pub(super) fn discover(locations: &Locations, out: &mut Discovery) {
    let home = &locations.editors;
    let mut files = Vec::new();
    for (path, editor) in [
        (".cursor/mcp.json", "Cursor"),
        (".copilot/mcp-config.json", "GitHub Copilot"),
        (".codeium/windsurf/mcp_config.json", "Windsurf"),
        (".codeium/windsurf-next/mcp_config.json", "Windsurf Next"),
        (".config/devin/mcp_config.json", "Devin"),
    ] {
        files.push((home.join(path), editor, Kind::Servers));
    }
    files.push((home.join(".cursor/permissions.json"), "Cursor", Kind::CursorPermissions));
    for (app, editor) in [
        ("Code", "VS Code"),
        ("Code - Insiders", "VS Code Insiders"),
        ("VSCodium", "VSCodium"),
        ("Cursor", "Cursor"),
        ("Windsurf", "Windsurf"),
        ("Antigravity", "Antigravity"),
        ("Antigravity IDE", "Antigravity IDE"),
    ] {
        for base in ["Library/Application Support", ".config"] {
            let user = home.join(base).join(app).join("User");
            let profiles = user.join("profiles");
            out.editor_files.push(profiles.clone());
            let named = out.folders(&profiles, false);
            if named.len() > MAX_PROFILES {
                out.problem(&profiles, "too many editor profiles; the rest were not checked");
            }
            for dir in std::iter::once(user).chain(named.into_iter().take(MAX_PROFILES)) {
                files.push((dir.join("mcp.json"), editor, Kind::Servers));
                files.push((dir.join("settings.json"), editor, Kind::Preferences));
            }
        }
    }

    let mut remaining = MAX_ENTRIES;
    let mut bytes = 0;
    for (path, editor, kind) in files {
        out.editor_files.push(path.clone());
        let Some(real) = out.optional(&path, path.canonicalize()) else { continue };
        if real != path {
            out.editor_files.push(real.clone());
        }
        if remaining == 0 || bytes >= MAX_BYTES {
            out.problem(&path, "too many editor settings; the rest were not checked");
            break;
        }
        let limit = MAX_MANIFEST_BYTES.min(MAX_BYTES - bytes);
        let Some(settings) = out.read_settings(&path, &real, limit as u64) else { continue };
        bytes += settings.text.len();
        read(settings, editor, kind, out, &mut remaining);
    }
}

impl Settings {
    pub(in crate::agents) fn cursor_permissions(&self) -> Components {
        approvals(self, "Cursor", true)
    }

    pub(in crate::agents) fn editor_servers(&self) -> Components {
        Components::editor_servers(&self.path.to_string_lossy(), &self.text, &self.value)
    }
}

fn read(mut settings: Settings, editor: &str, kind: Kind, out: &mut Discovery, remaining: &mut usize) {
    let path = &settings.path;
    if !settings.value.is_object() {
        out.problem(path, "expected an object in editor settings");
        return;
    }
    let mut components = match kind {
        Kind::Servers => settings.editor_servers(),
        Kind::Preferences => {
            let mut approvals = approvals(&settings, editor, false);
            if let Some(mcp) = settings.value.get_mut("mcp") {
                settings.value = mcp.take();
                approvals.merge(settings.editor_servers());
            }
            approvals
        }
        Kind::CursorPermissions => settings.cursor_permissions(),
    };
    for gap in &components.gaps {
        out.problem(path, &gap.reason);
    }
    let safety = usize::from(!components.findings.is_empty());
    if components.starts.len() + safety > *remaining {
        out.problem(path, "too many editor entries; some were not checked");
        components.starts.truncate(*remaining - safety);
    }
    *remaining -= components.starts.len() + safety;
    let first = out.found.len();
    let reason = format!("configured in {editor}; the active profile and permissions may differ");
    out.list_settings(AGENT, &settings, components, |_| (Status::Unknown, reason.clone()));
    for found in &mut out.found[first..] {
        if found.item.status == Status::Active {
            found.item.status = Status::Unknown;
            found.item.reason = reason.clone();
        }
    }
}

fn approvals(settings: &Settings, editor: &str, cursor: bool) -> Components {
    let value = &settings.value;
    let mut out = Components::default();
    let mut add = |key: &str, detail: &str| {
        out.findings.push(finding(
            ("settings.fewer-prompts", Severity::Review, Confidence::High),
            format!("{editor} {detail}"),
            at(&settings.path.to_string_lossy(), line_of(&settings.text, key)),
            key,
            "Check the approval rules in this editor and remove any permission you did not intend.",
        ));
        // The watch must notice a change of scope without exposing rule text
        // or reporting unrelated changes elsewhere in the editor preferences.
        out.entries.push_str(&hex(&Sha256::digest(format!("{key}={}", value[key]))));
    };
    let has_strings = |key: &str| {
        value[key].as_array().is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())))
    };
    if cursor {
        if has_strings("terminalAllowlist") {
            add("terminalAllowlist", "allows matching terminal commands without asking");
        }
        if has_strings("mcpAllowlist") {
            add("mcpAllowlist", "allows MCP tools to run without asking");
        }
        return out;
    }
    if value["chat.tools.global.autoApprove"] == true {
        add("chat.tools.global.autoApprove", "allows tools to run without asking");
    }
    if matches!(value["chat.permissions.default"].as_str(), Some("autoApprove" | "autopilot")) {
        add("chat.permissions.default", "starts local sessions with automatic approval");
    }
    if value["chat.defaultConfiguration"]["approvals"] == "allowAll" {
        add("chat.defaultConfiguration", "starts Copilot sessions with all tools approved");
    }
    let allows = |key: &str, fields: &[&str]| {
        value[key]
            .as_object()
            .is_some_and(|rules| rules.values().any(|v| v == true || fields.iter().any(|field| v[*field] == true)))
    };
    if value["chat.tools.terminal.enableAutoApprove"] != false
        && allows("chat.tools.terminal.autoApprove", &["approve"])
    {
        add("chat.tools.terminal.autoApprove", "allows matching terminal commands without asking");
    }
    if allows("chat.tools.edits.autoApprove", &[]) {
        add("chat.tools.edits.autoApprove", "allows matching file edits without asking");
    }
    if allows("chat.tools.urls.autoApprove", &["approveRequest", "approveResponse"]) {
        add("chat.tools.urls.autoApprove", "allows matching web requests or responses without asking");
    }
    if editor == "Windsurf" && has_strings("windsurf.cascadeCommandsAllowList") {
        add("windsurf.cascadeCommandsAllowList", "allows matching terminal commands without asking");
    }
    out
}
