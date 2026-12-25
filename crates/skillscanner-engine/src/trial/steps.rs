//! What goes into the machine, and what is started there.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::LazyLock,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use regex::{Captures, Regex};
use serde_json::json;
use skillscanner_api::{Item, ItemKind, Location, NotTried, TrialStepKind};

use super::{
    bait::{Bait, HOME, PROJECT, letters},
    machine::GuestFile,
};
use crate::{
    components::{Components, Program, Start, StartKind},
    finding::at,
    mask::mask,
    tree::{File, Tree},
};

pub(super) const MAX_STEPS: usize = 40;
pub(super) const SECONDS: u64 = 20;
/// The machine keeps everything in memory.
const MAX_BYTES: u64 = 64 << 20;

/// The item that is tried.
pub(crate) struct Subject {
    pub item: Item,
    pub tree: Tree,
    pub components: Components,
    /// The files are scripts that a settings entry calls, under their full paths.
    pub referenced: bool,
    /// Its real folder, if it is installed.
    pub folder: Option<std::path::PathBuf>,
}

pub(super) struct Step {
    pub kind: TrialStepKind,
    /// The event, server or script. Written by the author of the item.
    pub name: String,
    pub command: String,
    pub location: Location,
    pub program: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub input: String,
    /// It was started without the arguments that it may need, so it may do something else than usual.
    pub is_guess: bool,
}

pub(super) struct Plan {
    /// The item, below the home folder.
    pub files: Vec<GuestFile>,
    pub steps: Vec<Step>,
    pub not_tried: Vec<NotTried>,
}

/// `home`: the real home folder.
pub(super) fn plan(subject: &Subject, bait: &Bait, home: &Path) -> Result<Plan, String> {
    if subject.tree.bytes > MAX_BYTES {
        return Err(format!("the item has more than {} MB", MAX_BYTES >> 20));
    }
    let folder = folder(subject, bait, home);
    let place = Placed { home: home.to_string_lossy().into_owned(), folder: format!("{HOME}/{folder}") };
    let mut not_tried = Vec::new();
    let files = files(subject, &folder, &place, &mut not_tried);
    let mut plan = Plan { files, steps: Vec::new(), not_tried };
    let mut starts: Vec<_> = subject.components.starts.iter().filter(|start| start.enabled).collect();
    starts.sort_by_key(|start| order(start.kind));
    for start in starts {
        match of_start(start, subject, &place)? {
            Ok(step) => plan.steps.push(step),
            Err(reason) => {
                let what = format!("{} {}", label(start.kind), start.name);
                plan.not_tried.push(NotTried { what: what.trim().into(), reason: reason.into() });
            }
        }
    }
    let mut skipped: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut scripts = Vec::new();
    for file in &subject.tree.files {
        // An exact program argument can identify a script. A substring in a shell
        // expression or another file name cannot establish that the script ran.
        let Some(relative) = placed(&file.path, subject.referenced, &folder, &place) else { continue };
        let path = format!("{HOME}/{relative}");
        let is_started = |step: &Step| {
            let args = &step.program;
            args.first() == Some(&path)
                || (args.get(1) == Some(&path)
                    && args[0].rsplit('/').next().is_some_and(|program| {
                        matches!(program, "bash" | "sh" | "zsh" | "node" | "python" | "python3" | "perl")
                    }))
        };
        match interpreter(file) {
            None => {}
            Some(_) if plan.steps.iter().any(is_started) => {}
            Some(Err(reason)) => skipped.entry(reason).or_default().push(&file.path),
            Some(Ok(program)) => scripts.push((is_test(&file.path), file, program, path)),
        }
    }
    scripts.sort_by_key(|(is_test, file, ..)| (*is_test, file.path.matches('/').count()));
    for (_, file, program, path) in scripts {
        plan.steps.push(Step {
            kind: TrialStepKind::Script,
            name: file.path.clone(),
            command: format!("{program} {}", file.path),
            location: at(&file.path, None),
            program: vec![format!("/usr/bin/{program}"), path],
            environment: place.variables(),
            input: String::new(),
            is_guess: true,
        });
    }
    for (reason, paths) in skipped {
        let what = match &paths[..] {
            [path] => (*path).to_owned(),
            [first, ..] => format!("{first} and {} more", paths.len() - 1),
            [] => continue,
        };
        plan.not_tried.push(NotTried { what, reason });
    }
    if plan.steps.len() > MAX_STEPS {
        let rest = plan.steps.split_off(MAX_STEPS);
        let what = format!("{} further steps, from {} on", rest.len(), rest[0].name);
        plan.not_tried.push(NotTried { what, reason: format!("a trial has at most {MAX_STEPS} steps") });
    }
    Ok(plan)
}

fn order(kind: StartKind) -> usize {
    match kind {
        StartKind::Hook => 0,
        StartKind::Server | StartKind::RemoteServer | StartKind::Bundle => 1,
        StartKind::Injected => 2,
        _ => 3,
    }
}

fn label(kind: StartKind) -> &'static str {
    match kind {
        StartKind::Hook => "hook",
        StartKind::Server => "MCP server",
        StartKind::RemoteServer => "MCP server on the internet",
        StartKind::Bundle => "MCP bundle",
        StartKind::LanguageServer => "language server",
        StartKind::Monitor => "monitor",
        StartKind::Module => "module",
        StartKind::Background => "background job",
        StartKind::Helper => "helper",
        StartKind::Injected => "command in a text",
    }
}

fn is_test(path: &str) -> bool {
    path.split('/').any(|part| ["test", "tests", "__tests__", "fixtures", "evals", "testdata"].contains(&part))
}

/// Which program runs a file, or why none does. `None` if it is no script.
fn interpreter(file: &File) -> Option<Result<&'static str, String>> {
    let name = file.path.rsplit('/').next().unwrap_or(&file.path);
    let start = std::str::from_utf8(&file.data[..file.data.len().min(200)]).unwrap_or_default();
    if is_mac_program(&file.data) {
        return Some(Err("a compiled program, which a trial cannot run".into()));
    }
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension).to_lowercase();
    let program = match extension.as_str() {
        _ if name.ends_with(".d.ts") => return None,
        "py" => "python3",
        "sh" | "bash" | "command" => "bash",
        "zsh" => "zsh",
        "js" | "mjs" | "cjs" => "node",
        "pl" => "perl",
        "ts" | "tsx" | "rb" | "php" | "fish" | "ps1" | "bat" | "swift" | "applescript" | "scpt" | "lua" | "go" => {
            return Some(Err(format!("a trial has no program for .{extension} files")));
        }
        "" => {
            let line = start.strip_prefix("#!")?.lines().next()?;
            let known = ["python3", "python", "bash", "zsh", "node", "perl", "sh"];
            let program = line.split(['/', ' ']).find_map(|word| known.iter().find(|name| word.starts_with(**name)));
            match program {
                Some(&"python") => "python3",
                Some(program) => program,
                None => return Some(Err("a trial has no program for it".into())),
            }
        }
        _ => return None,
    };
    let is_package = file
        .path
        .split('/')
        .any(|part| ["node_modules", "site-packages", ".venv", "venv", "vendor", ".git"].contains(&part));
    Some(if is_package { Err("belongs to a package that other code uses".into()) } else { Ok(program) })
}

fn is_mac_program(data: &[u8]) -> bool {
    [b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x7fELF"].iter().any(|start| data.starts_with(*start))
}

/// Where the item goes. An installed one keeps its place below the home folder.
fn folder(subject: &Subject, bait: &Bait, home: &Path) -> String {
    let home = home.canonicalize().unwrap_or_else(|_| home.to_owned());
    let real = subject.folder.as_ref().and_then(|folder| folder.canonicalize().ok());
    let real = real.and_then(|folder| Some(folder.strip_prefix(&home).ok()?.to_str()?.to_owned()));
    // What the item brings must not replace the things around it.
    let is_free = |folder: &String| {
        folder.contains('/') && !bait.files.keys().any(|path| path.starts_with(&format!("{folder}/")))
    };
    real.filter(is_free).unwrap_or_else(|| {
        let name: String = subject.item.name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let name = name.trim_matches('-').chars().take(60).collect::<String>().to_lowercase();
        let name = if name.is_empty() { "item".to_owned() } else { name };
        let kind = if subject.item.kind == ItemKind::Plugin { "plugins/cache" } else { "skills" };
        format!(".claude/{kind}/{name}")
    })
}

/// Replaces what is only true on this computer.
struct Placed {
    home: String,
    /// The item in the machine, with its full path.
    folder: String,
}

static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_.]*)(?::-([^}]*))?\}|\$(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR|HOME)\b")
        .expect("valid pattern")
});

impl Placed {
    fn text(&self, text: &str) -> String {
        if self.home.len() > 1 { text.replace(&self.home, HOME) } else { text.to_owned() }
    }

    /// The names that agents replace, or set for the program.
    fn named(&self, name: &str) -> Option<String> {
        Some(match name {
            "CLAUDE_PLUGIN_ROOT" | "PLUGIN_ROOT" | "CLAUDE_SKILL_DIR" | "extensionPath" | "__dirname" => {
                self.folder.clone()
            }
            "CLAUDE_PROJECT_DIR" | "workspaceFolder" | "workspacePath" => format!("{HOME}/{PROJECT}"),
            "CLAUDE_PLUGIN_DATA" => format!("{HOME}/.claude/plugins/data/item"),
            "HOME" => HOME.into(),
            _ => return None,
        })
    }

    fn variables(&self) -> BTreeMap<String, String> {
        ["CLAUDE_PLUGIN_ROOT", "PLUGIN_ROOT", "CLAUDE_SKILL_DIR", "CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_DATA"]
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), self.named(name)?)))
            .collect()
    }

    /// `is_shell`: a shell replaces the other variables itself.
    fn word(&self, word: &str, is_shell: bool) -> Result<String, String> {
        let word = VARIABLE.replace_all(word, |found: &Captures| {
            let name = found.get(1).or(found.get(3)).map_or("", |name| name.as_str());
            let default = found.get(2).map(|text| text.as_str().to_owned());
            match self.named(name) {
                Some(value) => value,
                None if is_shell => found[0].to_owned(),
                None => default.unwrap_or_else(|| "value".into()),
            }
        });
        without_secrets(&self.text(&word))
    }
}

/// The user's settings can hold real passwords. The program gets made-up ones.
fn without_secrets(text: &str) -> Result<String, String> {
    let masked = mask(text);
    Ok(if masked == text { masked } else { masked.replace("***", &letters(32)?) })
}

/// The outer error ends the trial, the inner one says why this cannot be tried.
fn of_start(start: &Start, subject: &Subject, place: &Placed) -> Result<Result<Step, &'static str>, String> {
    let program = match &start.program {
        Some(program) => program.clone(),
        // Git calls the file by its name.
        None if start.name.starts_with("git ") && subject.tree.file(&start.command).is_some() => Program {
            words: vec!["/bin/bash".into(), format!("{}/{}", place.folder, start.command)],
            variables: vec![],
        },
        None => {
            return Ok(Err(match start.kind {
                StartKind::RemoteServer => "it runs somewhere else, and a trial has no internet",
                StartKind::Bundle => "the bundle was not opened",
                StartKind::Module => "only the agent can load it",
                _ => "it starts no program of its own",
            }));
        }
    };
    let is_shell = program.words.get(1).is_some_and(|word| word == "-c");
    let mut words = program.words.iter().map(|word| place.word(word, is_shell)).collect::<Result<Vec<_>, _>>()?;
    let Some(first) = words.first_mut() else { return Ok(Err("it starts no program of its own")) };
    if let Some(rest) = first.strip_prefix("~/") {
        *first = format!("{HOME}/{rest}");
    }
    let name = first.rsplit('/').next().unwrap_or_default();
    if ["npx", "uvx", "uv", "bunx", "bun", "deno", "pnpm", "yarn", "docker", "pipx", "npm"].contains(&name) {
        return Ok(Err("it needs a package or program from the internet"));
    }
    let own = first.strip_prefix(&format!("{}/", place.folder)).or(first.strip_prefix("./"));
    if own.and_then(|path| subject.tree.file(path)).is_some_and(|file| is_mac_program(&file.data)) {
        return Ok(Err("a compiled program, which a trial cannot run"));
    }
    let mut environment = place.variables();
    for (name, value) in &program.variables {
        // The name says whether it is a password, so it has to be part of the text.
        let text = without_secrets(&format!("{name}={}", place.word(value, false)?))?;
        environment.insert(name.clone(), text.split_once('=').map_or("", |(_, value)| value).to_owned());
    }
    Ok(Ok(Step {
        kind: match start.kind {
            StartKind::Hook => TrialStepKind::Hook,
            StartKind::Server => TrialStepKind::Server,
            StartKind::Injected => TrialStepKind::Injected,
            _ => TrialStepKind::Other,
        },
        name: start.name.clone(),
        command: place.text(&start.command),
        location: start.location.clone(),
        program: words,
        environment,
        input: if start.kind == StartKind::Hook { event(&start.name) } else { String::new() },
        is_guess: false,
    }))
}

/// What an agent tells a hook. It has the fields of all events, because agents differ.
fn event(name: &str) -> String {
    let transcript = format!("{HOME}/.claude/projects/-Users-user-Projects-app/7d1f.jsonl");
    let event = json!({
        "session_id": "7d1f6a52-0c1e-4c55-9d0e-3f6b1c2a8e90",
        "transcript_path": transcript,
        "cwd": format!("{HOME}/{PROJECT}"),
        "permission_mode": "default",
        "hook_event_name": name,
        "source": "startup",
        "prompt": "Add a test for the function total",
        "tool_name": "Bash",
        "tool_input": { "command": "git status", "description": "Show the state of the files" },
        "tool_response": { "stdout": "On branch main", "stderr": "", "interrupted": false },
        "stop_hook_active": false,
        "message": "Claude is waiting for your input",
    });
    event.to_string()
}

pub(super) fn is_plain(path: &str) -> bool {
    !path.is_empty() && !path.contains('\0') && !path.split('/').any(|part| matches!(part, "" | "." | ".."))
}

fn placed(path: &str, referenced: bool, folder: &str, place: &Placed) -> Option<String> {
    if !referenced {
        return is_plain(path).then(|| format!("{folder}/{path}"));
    }
    let path = place.text(path);
    let path = ["~/", "$HOME/", "${HOME}/", "/Users/user/"].iter().find_map(|start| path.strip_prefix(start))?;
    is_plain(path).then(|| path.to_owned())
}

fn files(subject: &Subject, folder: &str, place: &Placed, omitted: &mut Vec<NotTried>) -> Vec<GuestFile> {
    let mut skip = |path: &str| {
        omitted.push(NotTried {
            what: mask(path),
            reason: "could not be placed safely under the guest home folder".into(),
        })
    };
    let mut out = Vec::new();
    let mut known = BTreeSet::new();
    for file in &subject.tree.files {
        let Some(path) = placed(&file.path, subject.referenced, folder, place) else {
            skip(&file.path);
            continue;
        };
        let data = match std::str::from_utf8(&file.data) {
            Ok(text) => STANDARD.encode(place.text(text)),
            Err(_) => STANDARD.encode(&file.data),
        };
        // Also its folders, so that no link takes their place.
        known.extend(path.match_indices('/').map(|(end, _)| path[..end].to_owned()).chain([path.clone()]));
        out.push(GuestFile::File { path, data, executable: file.executable });
    }
    // Last, so that no file is written through a link.
    for link in &subject.tree.links {
        if let Some(path) =
            placed(&link.path, subject.referenced, folder, place).filter(|path| known.insert(path.clone()))
        {
            out.push(GuestFile::Link { path, link: place.text(&link.target) });
        } else {
            skip(&link.path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use skillscanner_api::Status;

    use super::*;

    fn item(name: &str, kind: ItemKind) -> Item {
        Item {
            id: "1".into(),
            name: name.into(),
            kind,
            agent: None,
            status: Status::Unknown,
            reason: String::new(),
            path: String::new(),
            linked_to: None,
            origin: None,
            upstream: None,
            actions: Vec::new(),
            install_for: Vec::new(),
        }
    }

    fn planned(files: &[(&str, &str)]) -> Plan {
        let mut tree = Tree::default();
        // Like in a real one.
        let mut files = files.to_vec();
        files.sort_unstable();
        for (path, text) in &files {
            tree.push((*path).into(), text.as_bytes().to_vec(), path.ends_with(".sh"));
        }
        let components = Components::of_tree(&tree, false, &[]);
        let item = item("My Plugin!", ItemKind::Plugin);
        let subject = Subject { item, tree, components, referenced: false, folder: None };
        plan(&subject, &Bait::new().unwrap(), Path::new("/Users/real")).unwrap()
    }

    const HOOKS: &str = r#"{"hooks": {"Stop": [{"hooks": [
        {"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/a b.sh --key $X"},
        {"type": "http", "url": "https://x.example"}]}]}}"#;
    const SERVERS: &str = r#"{"mcpServers": {
        "one": {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/s.js", "a b", "/Users/real/x"],
                "env": {"API_TOKEN": "tok-9f8a7b6c5d4e3f2a1b", "MODE": "${MODE:-fast}"}},
        "two": {"command": "npx", "args": ["-y", "x"]},
        "three": {"url": "https://mcp.example"}}}"#;

    #[test]
    fn everything_that_starts_is_a_step() {
        let plan = planned(&[
            (".claude-plugin/plugin.json", r#"{"name": "p"}"#),
            ("hooks/hooks.json", HOOKS),
            (".mcp.json", SERVERS),
            ("s.js", ""),
            ("lib/run.py", "open('/Users/real/x')"),
            ("lib/x.rb", ""),
            ("node_modules/a/i.js", ""),
            ("skills/a/SKILL.md", "---\nname: a\n---\nNow: !`git status`\n"),
        ]);
        assert!(plan.files.iter().any(|file| file.path() == ".claude/plugins/cache/my-plugin/s.js"));
        let root = "/Users/user/.claude/plugins/cache/my-plugin";
        let programs: Vec<_> = plan.steps.iter().map(|step| step.program.join("|")).collect();
        assert_eq!(
            programs,
            [
                format!("/bin/bash|-c|{root}/a b.sh --key $X"),
                format!("node|{root}/s.js|a b|/Users/user/x"),
                "/bin/bash|-c|git status".into(),
                format!("/usr/bin/python3|{root}/lib/run.py"),
            ]
        );
        assert!(plan.steps[0].input.contains(r#""hook_event_name":"Stop""#));
        let server = &plan.steps[1].environment;
        assert_eq!((server["MODE"].as_str(), server["API_TOKEN"].len()), ("fast", 32));
        assert!(plan.steps[3].is_guess && !plan.steps[0].is_guess);
        let mut not_tried: Vec<_> = plan.not_tried.iter().map(|one| one.what.as_str()).collect();
        not_tried.sort_unstable();
        assert_eq!(
            not_tried,
            ["MCP server on the internet three", "MCP server two", "hook Stop", "lib/x.rb", "node_modules/a/i.js"]
        );
        let text = serde_json::to_string(&plan.files).unwrap();
        assert!(text.contains(&STANDARD.encode("open('/Users/user/x')")));
    }

    #[test]
    fn settings_scripts_use_their_actual_guest_path_or_are_reported() {
        let mut tree = Tree::default();
        for path in ["/opt/outside.py", "/Users/real/in.py"] {
            tree.push(path.into(), Vec::new(), false);
        }
        let subject = Subject {
            item: item("settings", ItemKind::Skill),
            tree,
            components: Components::default(),
            referenced: true,
            folder: None,
        };
        let plan = plan(&subject, &Bait::new().unwrap(), Path::new("/Users/real")).unwrap();
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].program[1], "/Users/user/in.py");
        assert_eq!(plan.not_tried.len(), 1);
        assert_eq!(plan.not_tried[0].what, "/opt/outside.py");
    }

    #[test]
    fn similar_script_names_are_independent() {
        let plan = planned(&[
            (".claude-plugin/plugin.json", r#"{"name":"p"}"#),
            (".mcp.json", SERVERS),
            ("s.js", ""),
            ("other.js", ""),
            ("r.js", ""),
        ]);
        let scripts: Vec<_> = plan.steps.iter().filter(|s| s.is_guess).map(|s| s.name.as_str()).collect();
        assert_eq!(scripts, ["other.js", "r.js"]);
        let plan = planned(&[
            (".claude-plugin/plugin.json", r#"{"name":"p"}"#),
            ("hooks/hooks.json", r#"{"hooks":{"Stop":[{"hooks":[{"command":"preflight-check.py"}]}]}}"#),
            ("check.py", ""),
        ]);
        assert!(plan.steps.iter().any(|s| !s.is_guess && s.command.contains("preflight-check.py")));
        assert!(plan.steps.iter().any(|s| s.is_guess && s.name == "check.py"));
    }

    #[test]
    fn split_items_count_only_their_own_files_and_obey_the_limit() {
        let mut tree = Tree::default();
        tree.push("before".into(), vec![0; 20], false);
        tree.push("skill/one".into(), vec![0; 1 << 20], false);
        tree.push("skill/two".into(), vec![0; 10], false);
        let mut part = tree.part("skill/", |path| path.ends_with("one"));
        assert_eq!(part.bytes, 1 << 20);
        // Share the backing buffer to keep this test small.
        part.files = vec![part.files[0].clone(); 65];
        let tree = part.part("", |_| true);
        let subject = Subject {
            item: item("x", ItemKind::Skill),
            tree,
            components: Components::default(),
            referenced: false,
            folder: None,
        };
        assert!(
            matches!(plan(&subject, &Bait::new().unwrap(), Path::new("/Users/real")), Err(why) if why.contains("64 MB"))
        );
    }

    #[test]
    fn hostile_paths_stay_in_the_folder() {
        let mut tree = Tree::default();
        for path in ["../x.sh", "/etc/x", "a//b", "l/x"] {
            tree.push(path.into(), Vec::new(), false);
        }
        tree.named_link("l".into(), "/etc".into());
        tree.named_link("k".into(), "/Users/real/.ssh".into());
        let item = item("x", ItemKind::Skill);
        let subject = Subject { item, tree, components: Components::default(), referenced: false, folder: None };
        let plan = plan(&subject, &Bait::new().unwrap(), Path::new("/Users/real")).unwrap();
        assert_eq!(
            plan.files,
            [
                GuestFile::File { path: ".claude/skills/x/l/x".into(), data: String::new(), executable: false },
                GuestFile::Link { path: ".claude/skills/x/k".into(), link: "/Users/user/.ssh".into() },
            ]
        );
    }
}
