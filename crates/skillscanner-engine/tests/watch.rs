//! Changes a made-up home folder while it is being watched.

use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

use skillscanner_api::{Decision, Engine as _, EventKind, ItemChange, ItemChangeKind, JobId};
use skillscanner_engine::{LocalEngine, Locations};
use tempfile::TempDir;

const SKILL: &str = "---\nname: x\ndescription: y\n---\nText\n";
const BLOCKED: &str = "---\nname: x\ndescription: y\n---\n\u{e0041}\u{e0042}\u{e0043} hidden\n";

struct Watch<'a> {
    engine: &'a LocalEngine,
    job: JobId,
    seen: u64,
}

impl<'a> Watch<'a> {
    /// Waits until it knows the present state, and returns what it noticed until then.
    fn start(engine: &'a LocalEngine) -> (Self, Vec<String>) {
        let mut watch = Watch { engine, job: engine.start_watch().unwrap(), seen: 0 };
        let changes = watch.until(|kind| matches!(kind, EventKind::Watching { .. }));
        (watch, changes)
    }

    fn until(&mut self, is_last: impl Fn(&EventKind) -> bool) -> Vec<String> {
        let start = Instant::now();
        let mut out = Vec::new();
        while start.elapsed() < Duration::from_secs(30) {
            for event in self.engine.events(self.job, self.seen, Duration::from_millis(100)).unwrap() {
                self.seen = event.seq;
                if let EventKind::Changed(change) = &event.kind {
                    out.push(describe(change));
                }
                if is_last(&event.kind) {
                    return out;
                }
            }
        }
        panic!("nothing more happened after {out:?}");
    }

    fn next(&mut self) -> String {
        self.until(|kind| matches!(kind, EventKind::Changed(_))).remove(0)
    }

    /// Lets it write down what was received.
    fn stop(mut self) {
        self.engine.events(self.job, self.seen, Duration::from_millis(600)).unwrap();
        self.engine.cancel(self.job).unwrap();
        self.until(|kind| matches!(kind, EventKind::Finished));
    }
}

fn describe(ItemChange { kind, item, decision, before, .. }: &ItemChange) -> String {
    let short = |decision: &Option<Decision>| decision.map_or("-", Decision::label);
    format!("{} {}: {} {}", kind.label(), item.name, short(before), short(decision))
}

fn write(home: &TempDir, path: &str, text: &str) {
    let path = home.path().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn changes_are_noticed() {
    let home = tempfile::tempdir().unwrap();
    write(&home, ".claude/skills/old/SKILL.md", SKILL);
    write(&home, ".claude/projects/log.jsonl", "1");
    write(&home, ".claude.json", "{}");
    let engine = LocalEngine::new(Locations::under(home.path()));
    let (mut watch, changes) = Watch::start(&engine);
    assert!(changes.is_empty(), "the first time, everything is new: {changes:?}");
    assert!(!engine.is_busy(), "a watch must not keep a service alive");

    write(&home, ".claude/skills/new/SKILL.md", SKILL);
    assert_eq!(watch.next(), "new new: - pass");
    write(&home, ".claude/skills/old/SKILL.md", BLOCKED);
    assert_eq!(watch.next(), "changed old: pass block");
    // The same content again is no change, but the next one is.
    write(&home, ".claude/skills/new/SKILL.md", SKILL);
    fs::remove_dir_all(home.path().join(".claude/skills/old")).unwrap();
    assert_eq!(watch.next(), format!("{} old: block -", ItemChangeKind::Gone.label()));
    // This file is not in a folder that is watched.
    write(&home, ".claude.json", r#"{"mcpServers": {"server": {"command": "npx x"}}}"#);
    assert!(watch.next().starts_with("new server: - "));
    write(&home, ".claude/settings.json", r#"{"skillOverrides": {"new": "off"}}"#);
    assert_eq!(watch.next(), "gone new: pass -");
    watch.stop();

    // What happens in the meantime is noticed as well, and reported until someone has received it.
    write(&home, ".claude/skills/late/SKILL.md", SKILL);
    let lost = engine.start_watch().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    engine.cancel(lost).unwrap();
    let (watch, changes) = Watch::start(&engine);
    assert_eq!(changes, ["new late: - pass"]);
    watch.stop();
    let (watch, changes) = Watch::start(&engine);
    assert!(changes.is_empty(), "{changes:?}");
    watch.stop();
    assert!(Path::new(&skillscanner_api::data_folder(home.path())).join("watched.json").exists());
}

#[test]
fn an_update_is_a_change() {
    let home = tempfile::tempdir().unwrap();
    let install = |version: &str| {
        write(&home, &format!(".claude/plugins/cache/m/p/{version}/.claude-plugin/plugin.json"), "{}");
        write(&home, &format!(".claude/plugins/cache/m/p/{version}/README.md"), version);
        let path = home.path().join(format!(".claude/plugins/cache/m/p/{version}"));
        let list = format!(r#"{{"plugins": {{"p@m": [{{"scope": "user", "installPath": {path:?}}}]}}}}"#);
        write(&home, ".claude/plugins/installed_plugins.json", &list);
    };
    write(&home, ".claude/settings.json", r#"{"enabledPlugins": {"p@m": true}}"#);
    install("1");
    let engine = LocalEngine::new(Locations::under(home.path()));
    let (mut watch, _) = Watch::start(&engine);
    install("2");
    assert_eq!(watch.next(), "changed p: pass pass");
    watch.stop();
}

#[test]
fn the_first_editor_approval_and_a_change_to_its_scope_are_noticed() {
    let home = tempfile::tempdir().unwrap();
    let engine = LocalEngine::new(Locations::under(home.path()));
    let (mut watch, _) = Watch::start(&engine);
    write(&home, ".cursor/permissions.json", r#"{"mcpAllowlist":["one:tool"]}"#);
    assert_eq!(watch.next(), "new Safety settings: - review");
    write(&home, ".cursor/permissions.json", r#"{"mcpAllowlist":["*:*"]}"#);
    assert_eq!(watch.next(), "changed Safety settings: review review");
    watch.stop();
}
