//! Bounded, reproducible parser checks. The nightly job changes the seed
//! and case count. Each target replays its own saved regressions first.

use std::{
    env, fs,
    io::{Cursor, Write as _},
    sync::atomic::AtomicBool,
};

use proptest::{
    collection::vec,
    prelude::*,
    test_runner::{Config, FileFailurePersistence, RngSeed, TestCaseResult, TestRunner},
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

use crate::{analyse, components::Components, parse, tree::Tree};

pub(crate) fn check<S: Strategy>(
    regression_file: &'static str,
    inputs: S,
    property: impl Fn(S::Value) -> TestCaseResult,
) {
    let seed = env::var("SKILLSCANNER_FUZZ_SEED").map_or(20261225, |s| s.parse().expect("expected a numeric seed"));
    let cases = env::var("SKILLSCANNER_FUZZ_CASES").map_or(32, |s| s.parse().expect("expected a case count"));
    assert!((1..=4096).contains(&cases), "use 1 to 4096 cases per target");
    let config = Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        max_shrink_iters: 512,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(regression_file))),
        ..Config::default()
    };
    eprintln!("{regression_file}: seed {seed}, {cases} cases");
    if let Err(failure) = TestRunner::new(config).run(&inputs, property) {
        panic!("seed {seed}, {cases} cases: {failure}");
    }
}

const FILES: &[(&str, &str)] = &[
    (".claude/settings.json", "{//local\n\"hooks\":{\"Start\":[{\"command\":\"echo hi\"}]},}"),
    (".vscode/mcp.json", r#"{"servers":{"demo":{"command":"node","args":["main.js"]}}}"#),
    (".codex/config.toml", "[mcp_servers.demo]\ncommand = 'tool'\nargs = ['--help']"),
    ("plugin.yaml", "name: example\nversion: '1'\nsettings: [one, two]\n"),
    ("SKILL.md", "\u{feff}---\r\nname: café\r\ndescription: Hello\r\n---\r\nBody\n"),
    ("main.sh", "printf '%s' \"$name\"\n"),
    ("main.py", "def greet(name):\n    return f'hi {name}'\n"),
    ("main.js", "const greet = (name) => 'hi ' + name;"),
    ("main.ts", "function greet(name: string) { return name; }"),
];

fn file(path: &str, data: &[u8]) -> TestCaseResult {
    let mut tree = Tree::default();
    tree.push(path.into(), data.to_vec(), false);
    let components = Components::of_tree(&tree, true, &[]);
    let report = analyse::analyse(&tree, components, false, true, &AtomicBool::new(false));
    prop_assert!(report.coverage.files >= 1, "input missing from coverage");
    if let Ok(text) = std::str::from_utf8(data) {
        if path == "SKILL.md" {
            if let Some((header, body)) = parse::front_matter(text) {
                prop_assert!(text.is_char_boundary(body));
                prop_assert!(text[..body].contains(header));
                let _ = parse::yaml(header);
            }
        } else if [".json", ".yaml", ".toml"].iter().any(|ext| path.ends_with(ext))
            && let Ok(value) = parse::by_name(path, text)
        {
            let _ = Components::of_settings(path, text, &value);
            let canonical = serde_json::to_string(&value).unwrap();
            prop_assert!(parse::json(&canonical).is_ok());
        }
    }
    Ok(())
}

#[test]
fn files() {
    // Always visit every intact seed, even with a one-case replay.
    for &(path, text) in FILES {
        file(path, text.as_bytes()).unwrap();
    }
    // Keep most edits textual so they reach the format parser. Also exercise
    // file classification when an edit breaks a UTF-8 sequence.
    let insert = prop_oneof![
        3 => vec(0x20u8..=0x7e, 0..=16),
        2 => prop::sample::select(vec![b"\n".to_vec(), b"---".to_vec(), b"[]".to_vec(), b"{}".to_vec(), "é".as_bytes().to_vec()]),
        1 => vec(any::<u8>(), 0..=24),
    ];
    let edit = (0..FILES.len(), any::<u8>(), 0usize..=16, insert);
    check("proptest-regressions/files.txt", edit, |(index, offset, remove, insert)| {
        let (path, text) = FILES[index];
        let mut bytes = text.as_bytes().to_vec();
        let start = usize::from(offset) % (bytes.len() + 1);
        bytes.splice(start..(start + remove).min(bytes.len()), insert);
        file(path, &bytes)
    });
}

#[test]
fn settings() {
    // All three formats represent the same MCP entry. A parser accepting
    // the file but silently dropping the server is a failure too.
    let fields = ("[a-z][a-z0-9_-]{0,15}", "[a-z]{1,16}", any::<bool>());
    check("proptest-regressions/settings.txt", fields, |(name, command, enabled)| {
        let object = serde_json::json!({"mcp_servers": {&name: {"command": &command, "enabled": enabled}}});
        for (path, text) in [
            ("settings.json", format!("\u{feff}// example\n{object}\n")),
            ("config.toml", format!("[mcp_servers.{name}]\ncommand = '{command}'\nenabled = {enabled}\n")),
            ("plugin.yaml", format!("mcp_servers:\n  '{name}':\n    command: '{command}'\n    enabled: {enabled}\n")),
        ] {
            let value = parse::by_name(path, &text).unwrap();
            prop_assert_eq!(&value, &object);
            let parsed = Components::of_settings(path, &text, &value);
            prop_assert_eq!(parsed.starts.len(), 1);
            let start = &parsed.starts[0];
            prop_assert_eq!(&start.name, &name);
            prop_assert_eq!(&start.command, &command);
            prop_assert_eq!(start.enabled, enabled);
        }
        Ok(())
    });
}

#[test]
fn archives() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.zip");
    let entry = ("[a-z]{1,12}", vec(any::<u8>(), 0..=256), any::<bool>(), any::<u16>());
    check("proptest-regressions/archives.txt", entry, |(folder, payload, compress, cut)| {
        let method = if compress { CompressionMethod::Deflated } else { CompressionMethod::Stored };
        let options = SimpleFileOptions::default().compression_method(method);
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        let mut expected = Tree::default();
        for (name, data) in [(format!("{folder}/notes.txt"), payload), ("SKILL.md".into(), b"# Demo".to_vec())] {
            archive.start_file(&name, options).unwrap();
            archive.write_all(&data).unwrap();
            expected.push(name, data, false);
        }
        let bytes = archive.finish().unwrap().into_inner();
        fs::write(&path, &bytes).unwrap();
        let tree = Tree::from_zip(&path, &AtomicBool::new(false)).unwrap();
        prop_assert_eq!(tree.hash(), expected.sorted().hash());
        prop_assert!(tree.check().is_ok());

        // Remove the end record and a variable amount of the preceding data.
        const END_RECORD: usize = 22;
        let end = usize::from(cut) % (bytes.len() - END_RECORD + 1);
        fs::write(&path, &bytes[..end]).unwrap();
        prop_assert!(Tree::from_zip(&path, &AtomicBool::new(false)).is_err());
        Ok(())
    });
}
