use std::time::{Duration, Instant};

use skillscanner_api::{Agent, Aspect, Grade, OverlapKind, Status};

use super::*;

static GO: AtomicBool = AtomicBool::new(false);

const GOOD: &str = "---\nname: notes\ndescription: Writes release notes from the commits since the last tag. Use when a version is published.\n---\n# Notes\nRead the commits.\n";

fn tree(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::default();
    for (path, text) in files {
        tree.push((*path).into(), text.as_bytes().to_vec(), false);
    }
    tree.sorted()
}

fn item(name: &str, kind: ItemKind, agent: Option<Agent>) -> Item {
    Item {
        id: format!("{name} {agent:?}"),
        name: name.into(),
        kind,
        agent,
        status: Status::Unknown,
        reason: String::new(),
        path: format!("/made-up/{}/{name}", agent.map_or("new", Agent::label)),
        linked_to: None,
        origin: None,
        upstream: None,
        actions: Vec::new(),
        install_for: Vec::new(),
    }
}

/// The titles of all notes about a new item, as `aspect: title`.
fn notes_of(item: Item, files: &[(&str, &str)]) -> Vec<String> {
    let found = evaluate(item, &tree(files), None, &Installed::default(), &GO).unwrap();
    let notes = found.quality.iter().flat_map(|quality| {
        quality.notes.iter().map(|note| format!("{}: {} ({})", quality.aspect.label(), note.title, note.grade.label()))
    });
    notes.collect()
}

fn notes(files: &[(&str, &str)]) -> Vec<String> {
    let mut files = files.to_vec();
    files.push(("LICENSE", "MIT"));
    notes_of(item("notes", ItemKind::Skill, None), &files)
}

fn skill(header: &str, body: &str) -> String {
    format!("---\n{header}\n---\n{body}")
}

fn described(description: &str) -> Vec<String> {
    notes(&[("SKILL.md", &skill(&format!("name: notes\ndescription: {description}"), "Text"))])
}

#[test]
fn a_good_skill_has_no_notes() {
    let files = [("SKILL.md", GOOD), ("LICENSE", "MIT")];
    let found =
        evaluate(item("notes", ItemKind::Skill, None), &tree(&files), None, &Installed::default(), &GO).unwrap();
    assert_eq!(found.grade(), Grade::Good);
    let summaries: Vec<_> = found.quality.iter().map(|q| (q.aspect.label(), q.summary.as_str())).collect();
    let expected = [
        ("Structure", "can be read, and the names follow the rules"),
        ("Description", "says what it does and when to use it"),
        ("References", "no file is missing, as far as one can tell"),
        ("Size", "about 25 tokens in every session, and 7 in use"),
        ("License", "in LICENSE"),
        ("Secrets", "none found"),
    ];
    assert_eq!(summaries, expected);
}

#[test]
fn structure() {
    assert_eq!(notes(&[("SKILL.md", "# Just text")])[0], "Structure: There is no header (needs work)");
    let broken = skill("name: notes\ndescription: a: b: c", "");
    assert_eq!(notes(&[("SKILL.md", &broken)]), ["Structure: The header cannot be read (needs work)"]);
    for (name, note) in [
        ("other", "The name differs from the folder"),
        ("My Notes", "The name does not follow the rules"),
        ("a--b", "The name does not follow the rules"),
        ("", "The header has no name"),
    ] {
        let text = GOOD.replace("name: notes", &format!("name: {name}"));
        assert_eq!(notes(&[("SKILL.md", &text)]), [format!("Structure: {note} (could be better)")], "{name}");
    }
    // A repository can have any name.
    let mut whole = item("repo", ItemKind::Skill, None);
    whole.path = ".".into();
    assert_eq!(notes_of(whole, &[("SKILL.md", GOOD), ("LICENSE", "")]), [""; 0]);
}

#[test]
fn descriptions() {
    assert_eq!(
        notes(&[("SKILL.md", "---\nname: notes\n---\n")]),
        ["Description: There is no description (needs work)"]
    );
    let never = "Writes the release notes of a project and sorts the changes by their topic.";
    assert_eq!(described(never), ["Description: The description does not say when to use it (could be better)"]);
    assert_eq!(described("Writes notes."), ["Description: The description is very short (could be better)"]);
    let me = "I can write the release notes for you when a version of the project is published.";
    assert_eq!(described(me)[0], "Description: The description speaks as \"I\" or \"we\" (could be better)");
    let long = format!("Use when notes are needed. {}", "Many more words. ".repeat(70));
    assert_eq!(described(&long), ["Description: The description is too long (could be better)"]);
    assert_eq!(described("Use when writing a PR body."), [""; 0]);
    // The words that this looks for are English.
    assert_eq!(described("Schreibt die Versionshinweise eines Projekts und sortiert die Änderungen."), [""; 0]);
    // Only people start this one, so the agent need not know when.
    let manual = "name: notes\ndisable-model-invocation: true\ndescription: Writes the notes of a release for you.";
    assert_eq!(notes(&[("SKILL.md", &skill(manual, "Text"))]), [""; 0]);
}

#[test]
fn references() {
    let missing = |body: &str| {
        let text = format!("{GOOD}{body}");
        let files = [("SKILL.md", text.as_str()), ("scripts/there.py", ""), ("references/a b.md", "")];
        notes(&files).into_iter().map(|note| note.split("The file ").nth(1).unwrap().to_owned()).collect::<Vec<_>>()
    };
    for there in [
        "[a](references/a%20b.md#part) and [b](./scripts/there.py), [c](references/)",
        "[a](https://x.example/no.md), [b](#part), [c](/abs/no.md), [d](mailto:a@b.c)",
        "Run `python scripts/there.py --all` or ${CLAUDE_SKILL_DIR}/scripts/there.py",
        // The files of the user's project.
        "Look at `src/main.rs`, `package.json` and `config/no.yaml`",
        "```md\n[a](no.md)\nRun `scripts/no.py`\n```",
        "**Examples:** `scripts/rotate.py`, or files such as references/schema.md",
        // What may be there, or will.
        "A report may justify a `scripts/no.py` helper.\nCheck that the new folder contains `x.md` and `references/no.md`.",
        "```text\nskill/\n`-- references/\n    |-- no.md\n```\nThen read `references/no.md`.",
        "Write `[text](no.md)` like this, or [a](path/to/file.md), [b](YOUR_FILE.md), [c]({name}.md)",
    ] {
        assert_eq!(missing(there), [""; 0], "{there}");
    }
    assert_eq!(missing("[a](references/no.md)"), ["references/no.md is not there (needs work)"]);
    assert_eq!(missing("Run `scripts/no.py`"), ["scripts/no.py is not there (could be better)"]);
    assert_eq!(missing("```bash\npython scripts/no.py\n```"), ["scripts/no.py is not there (could be better)"]);
    assert_eq!(missing("It may help. See `references/no.md`."), ["references/no.md is not there (could be better)"]);
    assert_eq!(missing("${CLAUDE_SKILL_DIR}/lib/no.py"), ["lib/no.py is not there (needs work)"]);
    // Even without such a folder, which would be needed for others.
    let text = format!("{GOOD}See references/no.md. Run scripts/build.sh.");
    assert_eq!(notes(&[("SKILL.md", &text)]).len(), 1);
    // Once for each file.
    assert_eq!(missing("[a](scripts/no.py) and\n`scripts/no.py`").len(), 1);
    // It may be anywhere, but not in the item.
    assert_eq!(missing("[a](../other/no.md)"), ["../other/no.md is not there (needs work)"]);
}

/// The author of an item decides how much there is to do, but not how long it takes.
#[test]
fn hostile_items_take_no_time() {
    let many =
        |count: usize| (0..count).map(|n| format!("[a](references/{n}.md) `scripts/{n}.py`")).collect::<String>();
    let text = format!("{GOOD}{}", many(30_000));
    let other: Vec<_> = (0..20_000).map(|n| format!("references/other/{n}.md")).collect();
    let mut files: Vec<_> = other.iter().map(|path| (path.as_str(), "")).collect();
    files.push(("SKILL.md", &text));
    let (tree, item) = (tree(&files), item("notes", ItemKind::Skill, None));
    let start = Instant::now();
    let found = evaluate(item.clone(), &tree, None, &Installed::default(), &GO).unwrap();
    let references = found.quality.iter().find(|quality| quality.aspect == Aspect::References).unwrap();
    assert_eq!(references.notes.len(), 50);
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
    assert!(evaluate(item, &tree, None, &Installed::default(), &AtomicBool::new(true)).is_none());
}

#[test]
fn files_that_differ_only_in_case_are_named() {
    let text = format!("{GOOD}[a](Reference.md)");
    let files = [("SKILL.md", text.as_str()), ("reference.md", "")];
    let found =
        evaluate(item("notes", ItemKind::Skill, None), &tree(&files), None, &Installed::default(), &GO).unwrap();
    let note = &found.quality.iter().find(|quality| quality.aspect == Aspect::References).unwrap().notes[0];
    assert_eq!(note.evidence, "Reference.md, but there is reference.md");
    assert_eq!(note.locations[0].line, Some(7));
}

#[test]
fn size_and_secrets() {
    let long = format!("{GOOD}{}", "One more line.\n".repeat(600));
    assert_eq!(notes(&[("SKILL.md", &long)]), ["Size: SKILL.md is long (could be better)"]);
    let token = "ghp_9fQ2mZ7rT4kLw8XcV1bNs6HdJ3gYp0RtUaE5";
    let files = [("SKILL.md", GOOD), ("scripts/a.sh", &format!("\nexport GH={token}"))];
    let found =
        evaluate(item("notes", ItemKind::Skill, None), &tree(&files), None, &Installed::default(), &GO).unwrap();
    let secrets = found.quality.iter().find(|quality| quality.aspect == Aspect::Secrets).unwrap();
    assert_eq!((secrets.grade, secrets.notes[0].locations[0].line), (Grade::Poor, Some(2)));
    assert_eq!(secrets.notes[0].evidence, "export GH=***");
}

#[test]
fn licenses() {
    let license = |files: &[(&str, &str)], around: Option<&str>, agent: Option<Agent>| {
        let found = evaluate(item("notes", ItemKind::Skill, agent), &tree(files), around, &Installed::default(), &GO);
        let quality = found.unwrap().quality.into_iter().find(|quality| quality.aspect == Aspect::License).unwrap();
        quality.notes.first().map_or(quality.summary, |note| note.title.clone())
    };
    let with = |license: &str| GOOD.replace("name: notes", &format!("name: notes\nlicense: {license}"));
    assert_eq!(license(&[("SKILL.md", GOOD)], None, None), "There is no license");
    assert_eq!(license(&[("SKILL.md", GOOD)], Some("LICENSE.md"), None), "in LICENSE.md");
    assert_eq!(license(&[("SKILL.md", &with("MIT"))], None, None), "MIT");
    let named = with("Complete terms in LICENSE.txt");
    assert_eq!(license(&[("SKILL.md", &named)], None, None), "The license file is not there");
    assert_eq!(license(&[("SKILL.md", &named), ("LICENSE.txt", "")], None, None), "Complete terms in LICENSE.txt");
    // The user's own work.
    let own = license(&[("SKILL.md", GOOD)], None, Some(Agent::Claude));
    assert_eq!(own, "none, which matters only if you pass it on");
}

#[test]
fn plugins_have_several_parts() {
    let command = "---\ndescription: Writes the notes.\n---\nGo";
    let files = [
        (".claude-plugin/plugin.json", r#"{"name":"p","description":"Notes","license":"MIT"}"#),
        ("skills/notes/SKILL.md", GOOD),
        ("skills/bare/SKILL.md", "Text"),
        ("skills/empty/SKILL.md", "Text"),
        ("commands/go.md", command),
        ("commands/README.md", "No command"),
        ("agents/reader.md", &GOOD.replace("name: notes", "name: reader")),
        ("docs/page.md", "Text"),
        ("tests/fixtures/x/SKILL.md", "Text"),
    ];
    let plugin = item("p", ItemKind::Plugin, None);
    let names: Vec<_> = entries(&plugin, &tree(&files)).into_iter().map(|e| (e.kind.label(), e.name)).collect();
    let expected =
        [("subagent", "reader"), ("command", "go"), ("skill", "bare"), ("skill", "empty"), ("skill", "notes")];
    assert_eq!(names, expected.map(|(kind, name)| (kind, name.to_owned())));
    let found = evaluate(plugin, &tree(&files), None, &Installed::default(), &GO).unwrap();
    let header = &found.quality[0].notes[0];
    assert_eq!((header.count, header.locations.len()), (2, 2));
    assert_eq!(found.quality[0].summary, "2 things to look at");
    // Nothing that an agent chooses by its description.
    let hooks = item("h", ItemKind::Plugin, None);
    assert!(evaluate(hooks, &tree(&[("hooks/hooks.json", "{}")]), None, &Installed::default(), &GO).is_none());
}

fn installed(all: &[(&str, Agent, &str)]) -> Installed {
    let read = |(name, agent, text): &(&str, Agent, &str)| {
        Installed::read(&item(name, ItemKind::Skill, Some(*agent)), &tree(&[("SKILL.md", text)]))
    };
    Installed::new(all.iter().flat_map(read).collect())
}

fn overlaps(new: &Item, text: &str, all: &[(&str, Agent, &str)]) -> Vec<(OverlapKind, String, bool)> {
    let found = evaluate(new.clone(), &tree(&[("SKILL.md", text)]), None, &installed(all), &GO).unwrap();
    found.overlaps.into_iter().map(|o| (o.kind, o.with.name, o.same_agent)).collect()
}

const REVIEW: &str = "---\nname: review\ndescription: Reviews pull requests on GitHub for security problems and missing tests. Use before a merge.\n---\nRead the diff first, then every file around it, and write down what you find.\n";

#[test]
fn equal_and_similar_texts() {
    let new = Item { install_for: vec![Agent::Claude], ..item("notes", ItemKind::Skill, None) };
    let body: String = (0..60).map(|n| format!("Step {n} does the thing number {}.\n", n * 7)).collect();
    let (old, newer) = (format!("{GOOD}{body}"), format!("{GOOD}{body}One more step at the end.\n"));
    let all = [("notes", Agent::Claude, old.as_str()), ("review", Agent::Claude, REVIEW)];
    assert_eq!(overlaps(&new, &old, &all), [(OverlapKind::Copy, "notes".into(), true)]);
    assert_eq!(overlaps(&new, &newer, &all), [(OverlapKind::Version, "notes".into(), true)]);
    // Even a few words.
    let short = REVIEW.replace(" the diff first, then every file around it, and write down what you find", "");
    let brief = [("review", Agent::Claude, short.as_str()), ("empty", Agent::Claude, "---\nname: empty\n---\n")];
    assert_eq!(overlaps(&new, &short, &brief), [(OverlapKind::Copy, "review".into(), true)]);
    assert_eq!(overlaps(&new, "---\nname: none\n---\n", &brief), []);
    // The item itself is no overlap.
    let own = item("notes", ItemKind::Skill, Some(Agent::Claude));
    assert_eq!(overlaps(&own, &old, &all), []);
    // A copy for another agent is worth knowing, but no problem.
    let codex = item("notes", ItemKind::Skill, Some(Agent::Codex));
    assert_eq!(overlaps(&codex, &old, &all), [(OverlapKind::Copy, "notes".into(), false)]);
    // Codex also reads the shared folder.
    let shared = [("notes", Agent::Shared, old.as_str())];
    assert_eq!(overlaps(&codex, &old, &shared), [(OverlapKind::Copy, "notes".into(), true)]);
}

#[test]
fn names_and_purposes() {
    let new = Item { install_for: vec![Agent::Claude], ..item("x", ItemKind::Skill, None) };
    let all = [
        ("notes", Agent::Claude, GOOD),
        ("review", Agent::Claude, REVIEW),
        (
            "tables",
            Agent::Claude,
            "---\nname: tables\ndescription: Extracts tables from PDF files. Use for scanned documents.\n---\nOpen it.",
        ),
    ];
    let same_name =
        "---\nname: Review\ndescription: Checks the grammar of letters. Use when an email is ready.\n---\nOther";
    assert_eq!(overlaps(&new, same_name, &all), [(OverlapKind::Name, "review".into(), true)]);
    let same_purpose = "---\nname: guard\ndescription: Looks for security problems in GitHub pull requests before you merge them, and for tests that are missing.\n---\nOther";
    assert_eq!(overlaps(&new, same_purpose, &all), [(OverlapKind::Purpose, "review".into(), true)]);
    let unrelated =
        "---\nname: weather\ndescription: Tells the weather of a city. Use when someone plans a trip.\n---\nOther";
    assert_eq!(overlaps(&new, unrelated, &all), []);
    // The skills of a plugin have its name in front.
    let plugin = Item { kind: ItemKind::Plugin, ..new };
    assert_eq!(overlaps(&plugin, same_name, &all), []);
}

#[test]
fn hostile_items_do_not_stall() {
    let start = std::time::Instant::now();
    let words: String = (0..200_000).map(|n| format!("w{n} ")).collect();
    let links = "[a](no".repeat(100_000);
    let paths = "scripts/a/".repeat(100_000);
    let header = format!("---\nname: x\ndescription: {}\n---\n", "when ".repeat(200_000));
    let texts = [format!("{GOOD}{words}"), format!("{GOOD}{links}"), format!("{GOOD}`{paths}`"), header];
    let many: Vec<_> = texts.iter().map(|text| ("notes", Agent::Claude, text.as_str())).collect();
    for text in &texts {
        overlaps(&item("new", ItemKind::Skill, None), text, &many);
    }
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
}
