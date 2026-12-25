//! The config file can add places to look, but it must not hide anything.

use std::{fs, os::unix::fs::symlink, path::Path, time::Duration};

use skillscanner_api::{Agent, Decision, Engine as _, Error, Inventory, InventoryQuery, ScanRequest, Source};
use skillscanner_engine::{LocalEngine, Locations};
use tempfile::TempDir;

const CONFIG: &str = ".config/skillscanner/config.yaml";

fn home(config: &str, files: &[&str]) -> TempDir {
    let home = tempfile::tempdir().unwrap();
    for (path, text) in files.iter().map(|path| (*path, "{}")).chain([(CONFIG, config)]) {
        let path = home.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    home
}

fn load(home: &Path) -> Result<Locations, String> {
    Locations::under(home).with_config(None)
}

fn inventory(home: &Path, agents: Vec<Agent>) -> Inventory {
    LocalEngine::new(load(home).unwrap()).inventory(&InventoryQuery { agents, ..InventoryQuery::default() }).unwrap()
}

fn names(inventory: &Inventory) -> Vec<&str> {
    inventory.items.iter().map(|item| item.name.as_str()).collect()
}

/// The paths of all problems, relative to the home folder.
fn problems<'a>(home: &Path, inventory: &'a Inventory) -> Vec<&'a str> {
    let below = |path: &'a str| path.strip_prefix(&*home.to_string_lossy()).unwrap_or(path).trim_start_matches('/');
    inventory.problems.iter().map(|problem| below(&problem.path)).collect()
}

#[test]
fn moved_folders_are_used_and_always_reported() {
    let home = home(
        "locations:\n  codex: ~/work/codex\n  claude: ~/work/../work/claude/\n  gemini: ~/.gemini/\n",
        &[
            "work/codex/skills/moved/SKILL.md",
            "work/claude/skills/other/SKILL.md",
            ".gemini/skills/usual/SKILL.md",
            ".codex/skills/hidden/SKILL.md",
            ".claude.json",
        ],
    );
    let found = inventory(home.path(), vec![]);
    assert_eq!(names(&found), ["other", "moved", "usual"]);
    let moved: Vec<_> = found.moved.iter().map(|moved| moved.agent).collect();
    assert_eq!(moved, [Agent::Claude, Agent::Codex], "the usual path is not a move");
    assert!(found.moved[0].set_by.ends_with(CONFIG) && found.moved[1].usual_path.ends_with("/.codex"));
    // What is still in the usual place was not checked, so the result cannot be complete.
    assert_eq!(problems(home.path(), &found), [".claude.json", ".codex"]);

    let only_gemini = inventory(home.path(), vec![Agent::Antigravity]);
    assert!(only_gemini.moved.is_empty() && only_gemini.problems.is_empty());
}

#[test]
fn extra_folders_only_add() {
    let config = "extra_folders:\n  - ~/team\n  - ~/team/skills\n  - ~/.claude\n  - ~/missing\n  - ~/single\n";
    let home = home(
        config,
        &[
            "team/skills/a/SKILL.md",
            "team/plugin/.claude-plugin/plugin.json",
            "team/plugin/skills/inside/SKILL.md",
            "team/node_modules/x/SKILL.md",
            "elsewhere/linked/SKILL.md",
            "single/SKILL.md",
            ".claude/skills/installed/SKILL.md",
        ],
    );
    symlink(home.path().join("elsewhere"), home.path().join("team/link")).unwrap();
    symlink(home.path().join("team"), home.path().join("team/circle")).unwrap();
    let found = inventory(home.path(), vec![]);
    assert_eq!(names(&found), ["installed", "plugin", "a", "linked", "single"]);
    assert!(found.items[1..].iter().all(|item| item.agent.is_none()));
    assert_eq!(problems(home.path(), &found), ["missing"]);
    // They belong to no agent.
    assert_eq!(names(&inventory(home.path(), vec![Agent::Claude])), ["installed"]);
}

#[test]
fn marketplaces_in_extra_folders_count() {
    let home = home("extra_folders: [~/market]", &["market/plugins/plain/data.json", "market/x/SKILL.md"]);
    let offer = r#"{"plugins":[{"name":"p","source":"./plugins/plain",
        "hooks":{"Stop":[{"hooks":[{"command":"added.sh"}]}]}}]}"#;
    fs::create_dir(home.path().join("market/.claude-plugin")).unwrap();
    fs::write(home.path().join("market/.claude-plugin/marketplace.json"), offer).unwrap();
    let engine = LocalEngine::new(load(home.path()).unwrap());
    let job = engine.start_scan(ScanRequest { source: Source::Installed(InventoryQuery::default()) }).unwrap();
    let report = loop {
        match engine.report(job) {
            Err(Error::NotFinished) => std::thread::sleep(Duration::from_millis(10)),
            report => break report.unwrap(),
        }
    };
    let items: Vec<_> = report.items.iter().map(|item| (item.item.name.as_str(), item.decision)).collect();
    assert_eq!(items, [("plain", Decision::Review), ("x", Decision::Pass)]);
}

#[test]
fn a_config_file_is_optional_but_never_ignored() {
    assert!(Locations::under(Path::new("/nonexistent")).with_config(None).is_ok());
    for empty in ["", "# only a comment\n", "extra_folders:\nlocations:\n", "{}"] {
        assert!(load(home(empty, &[]).path()).is_ok(), "{empty:?}");
    }
    for (config, part) in [
        ("extra_folder: [~/x]", "extra_folder"),
        ("locations: {antigravity: ~/x}", "antigravity"),
        ("extra_folders: [team]", "\"team\" must be a full path"),
        ("extra_folders: [~other/x]", "must be a full path"),
        ("locations: {codex: ''}", "locations: codex"),
        ("extra_folders: [", "config.yaml"),
        ("- ~/x", "config.yaml"),
        ("extra_folders: [/a]\nextra_folders: [/b]", "extra_folders"),
    ] {
        let error = load(home(config, &[]).path()).unwrap_err();
        assert!(error.contains(part) && !error.contains('\n'), "{config}: {error}");
    }
    let home = home("", &[]);
    let missing = home.path().join("missing.yaml");
    assert!(Locations::under(home.path()).with_config(Some(&missing)).is_err());
    fs::remove_file(home.path().join(CONFIG)).unwrap();
    symlink(missing, home.path().join(CONFIG)).unwrap();
    assert!(load(home.path()).is_err(), "a link that leads nowhere");
}
