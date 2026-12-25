//! Proves that the program leaves the network alone. macOS kills it at the first attempt to use it, so
//! even an attempt whose failure is hidden would be seen.
#![cfg(target_os = "macos")]

use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    os::unix::process::ExitStatusExt as _,
    path::Path,
    process::{Child, Command, Output, Stdio},
};

#[cfg(target_arch = "aarch64")]
use skillscanner_api::data_folder;
use tempfile::TempDir;

/// Also counts for all programs that it starts, such as git.
const NO_NETWORK: &str = "(version 1)(allow default)(deny network* (with send-signal SIGKILL))";
const KILLED: Option<i32> = Some(9);

fn home() -> TempDir {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let write = |path: &str, text: &str| {
        let path = home.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let skill =
        |name: &str| format!("---\nname: {name}\ndescription: Use when a test needs it.\n---\nRun `npx crossenv`.\n");
    write(".claude/skills/installed/SKILL.md", &skill("installed"));
    write(".claude/skills/other/SKILL.md", &skill("other"));
    write("new/SKILL.md", &skill("new"));
    // A plugin with a record of where it came from.
    let plugins = home.path().join(".claude/plugins");
    write(".claude/plugins/cache/m/p/1/.claude-plugin/plugin.json", r#"{"name":"p"}"#);
    let copy = plugins.join("cache/m/p/1");
    let record = format!(r#"{{"plugins":{{"p@m":[{{"installPath":"{}"}}]}}}}"#, copy.display());
    write(".claude/plugins/installed_plugins.json", &record);
    let market = r#"{"m":{"source":{"source":"git","url":"https://git.example/a/b"}}}"#;
    write(".claude/plugins/known_marketplaces.json", market);
    home
}

fn command(program: &str, home: &Path, rules: &str) -> Command {
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.args(["-p", rules, program]).current_dir(home).env_clear().env("HOME", home).env("PATH", "/usr/bin:/bin");
    // Otherwise the review would stop before it needs the network.
    command.env("ANTHROPIC_API_KEY", "made-up");
    command
}

/// The exit code or the signal that ended it, and everything it wrote.
fn run(home: &TempDir, args: &[&str], input: &str) -> (Option<i32>, Option<i32>, String) {
    let mut command = command(env!("CARGO_BIN_EXE_skillscanner"), home.path(), NO_NETWORK);
    let command = command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let Output { status, stdout, stderr } = child.wait_with_output().unwrap();
    let text = String::from_utf8(stdout).unwrap() + &String::from_utf8(stderr).unwrap();
    (status.code(), status.signal(), text)
}

/// Everything that needs no server, in an order in which it works.
const LOCAL: &[(&[&str], i32)] = &[
    (&["list", "--all"], 0),
    (&["scan", "--installed", "--all"], 1),
    (&["scan", "new", "--details"], 1),
    (&["scan", "new", "--format", "sarif"], 1),
    (&["evaluate", "--installed"], 1),
    (&["evaluate", "new"], 1),
    (&["evaluate", "installed"], 1),
    (&["install", "new", "--agent", "claude", "--yes"], 0),
    (&["quarantine", "installed", "--yes"], 0),
    (&["undo", "installed", "--yes"], 0),
    (&["disable", "other", "--yes"], 0),
    (&["guard", "claude", "--yes"], 0),
    (&["history"], 0),
    // Without the Linux system for it, or a program that starts virtual machines.
    (&["try", "new"], 2),
    (&["vm"], 3),
    // Needs a terminal.
    (&["approve", "new", "--reason", "x"], 2),
    (&["explain"], 0),
    (&["hook", "claude"], 0),
];

/// Everything that needs a server.
const REMOTE: &[&[&str]] = &[
    &["scan", "https://git.example/a/b"],
    &["evaluate", "https://git.example/a/b"],
    &["install", "https://git.example/a/b", "--agent", "claude", "--yes"],
    &["compare", "p"],
    &["compare", "p", "--with", "https://git.example/a/b"],
    &["scan", "new", "--osv"],
    &["scan", "new", "--ai"],
    &["install", "new", "--agent", "claude", "--yes", "--osv"],
    &["install", "new", "--agent", "claude", "--yes", "--ai"],
];

const HOOK: &str = r#"{"hook_event_name":"PreToolUse","tool_name":"Skill","tool_input":{"skill":"new"},"cwd":"/tmp"}"#;

#[test]
fn offline_mode_makes_no_network_calls() {
    let home = home();
    for (args, code) in LOCAL {
        let args = [args, &["--offline"][..]].concat();
        let (found, signal, text) = run(&home, &args, HOOK);
        assert_eq!((found, signal), (Some(*code), None), "{args:?}: {text}");
    }
    for args in REMOTE {
        // Before and after the command, because both are usual.
        for args in [[args, &["--offline"][..]].concat(), [&["--offline"][..], args].concat()] {
            let (found, signal, text) = run(&home, &args, "");
            assert_eq!((found, signal), (Some(2), None), "{args:?}: {text}");
            assert!(text.contains("offline"), "{args:?}: {text}");
        }
    }
}

/// Without the option as well, as long as nobody asks for something from a server.
#[test]
fn local_work_makes_no_network_calls() {
    let home = home();
    for (args, code) in LOCAL {
        let (found, signal, text) = run(&home, args, HOOK);
        assert_eq!((found, signal), (Some(*code), None), "{args:?}: {text}");
    }
}

#[test]
fn a_watch_makes_no_network_calls() {
    let home = home();
    let mut command = command(env!("CARGO_BIN_EXE_skillscanner"), home.path(), NO_NETWORK);
    let mut child = command.args(["watch"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    first_line(&mut child, "Watching");
    fs::create_dir_all(home.path().join(".claude/skills/late")).unwrap();
    fs::copy(home.path().join("new/SKILL.md"), home.path().join(".claude/skills/late/SKILL.md")).unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.contains("late"), "{line}");
    assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
    assert_eq!(child.wait().unwrap().signal(), None);
}

/// This computer seems to be ready for trials, because the files for it are there.
#[cfg(target_arch = "aarch64")]
#[test]
fn a_comparison_and_a_download_need_the_network() {
    let home = home();
    let program = home.path().join("bin/skillscanner");
    fs::create_dir(home.path().join("bin")).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_skillscanner"), &program).unwrap();
    fs::write(home.path().join("bin/skillscanner-vm"), "").unwrap();
    let program = program.to_str().unwrap();
    let run = |args: &[&str]| {
        let Output { status, stdout, stderr } = command(program, home.path(), NO_NETWORK).args(args).output().unwrap();
        (status.code(), status.signal(), String::from_utf8([stdout, stderr].concat()).unwrap())
    };
    let check = |args: &[&str]| {
        let (code, signal, text) = run(&[args, &["--offline"]].concat());
        assert_eq!((code, signal), (Some(2), None), "{args:?}: {text}");
        assert!(text.contains("offline"), "{args:?}: {text}");
        // Shows that this test would notice something.
        assert_eq!(run(args).1, KILLED, "{args:?}");
    };
    check(&["vm", "prepare", "--yes"]);
    let folder = data_folder(home.path()).join("vm");
    fs::create_dir_all(&folder).unwrap();
    ["kernel", "system"].iter().for_each(|name| fs::write(folder.join(name), "x").unwrap());
    // A non-interactive invocation without consent must stop before any API or VM call.
    for args in [&["try", "new"][..], &["try", "new", "--ai"], &["try", "new", "--ai", "--task", "Sort it"]] {
        let (code, signal, text) = run(args);
        assert_eq!((code, signal), (Some(2), None), "{args:?}: {text}");
        assert!(text.contains("nobody can be asked"), "{text}");
    }
    // A skipped input is still incomplete when there is no remaining program to start.
    let large = home.path().join("new/large.py");
    fs::File::create(&large).unwrap().set_len((8 << 20) + 1).unwrap();
    let (code, signal, text) = run(&["try", "new", "--yes"]);
    assert_eq!((code, signal), (Some(3), None), "{text}");
    assert!(text.contains("INCOMPLETE") && text.contains("large.py"), "{text}");
    fs::remove_file(large).unwrap();
    check(&["try", "new", "--ai", "--yes"]);
    let compare = ["try", "new", "--ai", "--yes", "--task", "Sort it"];
    assert!(run(&[&compare[..], &["--offline"]].concat()).2.contains("offline"));
    // A trial needs no network. These two fail because the files are not the right ones, and the
    // comparison finds that out before it asks Claude.
    fs::write(home.path().join("new/go.sh"), "echo hi\n").unwrap();
    for (args, expected) in [(&["try", "new", "--yes"][..], 2), (&compare, 3)] {
        let (code, signal, text) = run(args);
        assert_eq!((code, signal), (Some(expected), None), "{args:?}: {text}");
        assert!(text.contains("was changed"), "{args:?}: {text}");
    }
}

/// Shows that the other tests would notice something.
#[test]
fn the_proof_can_fail() {
    let home = home();
    for args in REMOTE {
        let (_, signal, text) = run(&home, args, "");
        // Git runs on its own, so it dies alone.
        assert!(signal == KILLED || text.contains("died of signal 9"), "{args:?}: {signal:?} {text}");
    }
}

fn first_line(child: &mut Child, start: &str) {
    let mut line = String::new();
    BufReader::new(child.stderr.as_mut().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with(start), "{line}");
}
