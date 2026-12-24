//! Runs the program the way a person or script would.

use std::{
    fs,
    process::{Command, Output},
};

use tempfile::TempDir;

fn home() -> TempDir {
    let home = tempfile::tempdir().unwrap();
    let skill = home.path().join(".claude/skills/a\u{202e}b");
    fs::create_dir_all(&skill).unwrap();
    fs::write(skill.join("SKILL.md"), "Hello \u{1b}]0;title\u{7} there").unwrap();
    fs::create_dir(home.path().join("data")).unwrap();
    fs::write(home.path().join("data/a.json"), "{}").unwrap();
    home
}

fn run(home: &TempDir, args: &[&str]) -> (Option<i32>, String, String) {
    run_with(home, args, &[])
}

fn run_with(home: &TempDir, args: &[&str], variables: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let Output { status, stdout, stderr } = Command::new(env!("CARGO_BIN_EXE_skillscanner"))
        .args(args)
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .envs(variables.iter().copied())
        .output()
        .unwrap();
    (status.code(), String::from_utf8(stdout).unwrap(), String::from_utf8(stderr).unwrap())
}

#[test]
fn exit_codes() {
    let home = home();
    fs::write(home.path().join("notes.md"), "Hello").unwrap();
    for (args, code) in [
        (&["list"][..], 0),
        (&["scan", "data"], 0),
        (&["scan", "data", "data/a.json"], 0),
        (&["scan", "data", "missing"], 2),
        (&["scan", "--installed"], 1),
        (&["scan", "notes.md"], 3),
        (&["scan", "missing"], 2),
        (&["scan", "https://git.example/a/b", "--offline"], 2),
        (&["scan", "http://git.example/a/b"], 2),
        (&["scan", "https://git.example/a/b", "data"], 2),
        (&["scan", "data", "--ref", "v1"], 2),
        (&["compare", "missing"], 2),
        (&["compare", "a\u{202e}b"], 2),
        (&["compare", "a\u{202e}b", "--ref", "v1"], 2),
        (&["compare", "a\u{202e}b", "--with", "https://git.example/a/b", "--offline"], 2),
        (&["scan", "data", "--all"], 2),
        (&["scan"], 2),
        (&["scan", "data", "--installed"], 2),
        (&["list", "--agent", "nobody"], 2),
        (&["list", "--config", "missing.yaml"], 2),
    ] {
        let (found, stdout, stderr) = run(&home, args);
        assert_eq!(found, Some(code), "{args:?}: {stdout}{stderr}");
        assert_eq!(stderr.is_empty(), code != 2, "{args:?}: {stderr}");
    }
}

/// Names and contents of scanned files must not control the terminal.
#[test]
fn output_is_safe_to_show() {
    let home = home();
    for args in [
        &["list"][..],
        &["scan", "--installed", "--details"],
        &["list", "--format", "json"],
        &["scan", "--installed", "--format", "json"],
    ] {
        let (_, stdout, _) = run(&home, args);
        assert!(stdout.contains("202e") || stdout.contains("202E"), "{args:?}: {stdout}");
        assert!(!stdout.contains(['\u{202e}', '\u{1b}', '\u{7}']), "{args:?}: {stdout:?}");
    }
    let (_, stdout, _) = run(&home, &["list", "--format", "json"]);
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["items"][0]["name"], "a\u{202e}b");
}

#[test]
fn moved_folders_are_named() {
    let home = home();
    let file = home.path().join(".config/skillscanner/config.yaml");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, "locations: {codex: ~/data}\nextra_folders: [~/.claude/skills]\n").unwrap();
    fs::create_dir(home.path().join("from-variable")).unwrap();

    let (code, stdout, _) = run(&home, &["list"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("Codex: looked in ~/data instead of ~/.codex, set by ~/.config/"), "{stdout}");
    // Codex obeys its own variable, so the config file does not win. That is not silent either.
    let from_variable = home.path().join("from-variable");
    let (code, stdout, _) = run_with(&home, &["list"], &[("CODEX_HOME", &from_variable.to_string_lossy())]);
    assert_eq!(code, Some(3));
    assert!(stdout.contains("looked in ~/from-variable instead of ~/.codex, set by CODEX_HOME"), "{stdout}");
    assert!(stdout.contains("~/data: not checked"), "{stdout}");
}
