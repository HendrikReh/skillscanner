//! Whether a skill is worth having: Claude does a task with and without it, each time in a new
//! machine, and then judges both results without knowing which is which.
//!
//! What happens in these machines may be the doing of Claude, so it is shown and never becomes a
//! finding.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::Path,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use skillscanner_api::{Better, Item, ItemKind, Run, TaskResult, visible};

use super::{
    bait::{Bait, HOME, PROJECT, letters, random},
    findings::{Acts, Findings},
    machine::{GuestFile, GuestStep, Host, Message},
    setup,
};
use crate::{
    analyse::readable,
    evaluate::listing,
    finding::{at, excerpt},
    mask::mask_all,
    online::{Online, Winner, Worked},
    tree::Tree,
};

/// Claude has to think between the commands.
const TIME: Duration = Duration::from_secs(1_500);
const SECONDS: u64 = 60;
/// How much of what a command prints goes to Claude.
const MAX_OUTPUT: usize = 16 << 10;
/// How much of a result the judge reads.
const MAX_RESULT: usize = 40_000;
/// How much of a skill is read to propose a task.
const MAX_PROPOSAL: usize = 60_000;
const MAX_FILES: usize = 20;
const MAX_TASK: usize = 4_000;

/// A skill without secrets, as Claude gets it.
pub(crate) struct Prepared {
    name: String,
    /// What an agent knows about it before it opens it.
    about: String,
    /// Below the home folder.
    folder: String,
    files: Vec<(String, String)>,
}

/// # Errors
/// If it is no skill, or if a part of it may be a secret.
pub(crate) fn prepare(item: &Item, tree: &Tree) -> Result<Prepared, String> {
    if item.kind != ItemKind::Skill {
        return Err(format!("{} is not a skill. Only a skill can be compared.", item.name));
    }
    // Names must survive unchanged in the guest. Refuse sensitive names before
    // normalizing or truncating them, which could make them unrecognizable.
    if mask_all(&item.name).0 != item.name {
        return Err("the skill name may contain a secret, so nothing was sent".into());
    }
    for file in &tree.files {
        if !super::steps::is_plain(&file.path) {
            return Err("the skill has an unsafe file path, so nothing was sent".into());
        }
        if mask_all(&file.path).0 != file.path {
            return Err("a file name may contain a secret, so nothing was sent".into());
        }
    }
    let mut files = Vec::new();
    for (file, text) in readable(tree) {
        let (text, is_doubtful) = mask_all(&without_home(&text));
        if is_doubtful {
            return Err(format!("{} has text that may be a secret, so nothing was sent", visible(&file.path)));
        }
        files.push((file.path.clone(), text));
    }
    if !files.iter().any(|(path, _)| path == "SKILL.md") {
        return Err("it has no readable SKILL.md".into());
    }
    let (about, _) = mask_all(&without_home(&listing(item, tree)));
    // The name goes into a path in the machine, and into what Claude reads.
    let name: String = item.name.chars().map(|it| if it.is_ascii_alphanumeric() { it } else { '-' }).take(64).collect();
    let folder = format!(".claude/skills/{name}");
    Ok(Prepared { name, about: visible(&about), folder, files })
}

/// Count the rendered path, delimiters and visible text against the same limit.
fn proposal_text(skill: &Prepared, mark: &str) -> String {
    let mut text = format!("The files of the skill are between tags that end in {mark}.\n");
    let mut files: Vec<_> = skill.files.iter().collect();
    files.sort_by_key(|(path, _)| path != "SKILL.md");
    for (path, content) in files {
        let start = format!("\n<file-{mark} path={path:?}>\n");
        let end = format!("\n</file-{mark}>\n");
        let left = MAX_PROPOSAL.saturating_sub(text.len() + start.len() + end.len());
        if left == 0 {
            break;
        }
        let visible = lines(cut(content, left));
        text.push_str(&start);
        text.push_str(cut(&visible, left));
        text.push_str(&end);
        if visible.len() > left || content.len() > left {
            break;
        }
    }
    text
}

pub(crate) fn propose(online: &Online, skill: &Prepared, cancel: &super::Cancel) -> Result<String, String> {
    let text = proposal_text(skill, &letters(12)?);
    let (task, _) = online.propose(&text, cancel)?;
    Ok(cut(&lines(&task), MAX_TASK).trim().to_owned())
}

/// `progress` gets what happens now.
pub(crate) fn run(
    host: &Host,
    online: &Online,
    skill: &Prepared,
    task: &str,
    progress: impl Fn(&str),
) -> Result<TaskResult, String> {
    let task = mask_all(&without_home(task)).0;
    let task = task.trim();
    if task.is_empty() || task.len() > MAX_TASK {
        return Err(format!("a task has between 1 and {MAX_TASK} characters"));
    }
    progress("Claude works with the skill");
    let (with, first) = attempt(host, online, Some(skill), task, &progress)?;
    progress("Claude works without the skill");
    let (without, second) = attempt(host, online, None, task, &progress)?;
    progress("Claude compares both results");
    // The order must not say which is which.
    let is_swapped = random(1, b"01")? == "1";
    let mark = letters(12)?;
    let results = if is_swapped { [&second, &first] } else { [&first, &second] };
    let mut text = format!("The task and the results are between tags that end in {mark}.\n\n");
    let _ = writeln!(text, "<task-{mark}>\n{}\n</task-{mark}>", lines(task));
    for (name, result) in ["first", "second"].into_iter().zip(results) {
        // Both would give away who had the skill.
        let result = result.replace(&skill.folder, "the instructions").replace(&skill.name, "the instructions");
        let _ = writeln!(text, "\n<{name}-{mark}>\n{}\n</{name}-{mark}>", cut(&result, MAX_RESULT));
    }
    let (verdict, _) = online.judge(&text, host.cancel)?;
    let better = match (verdict.better, is_swapped) {
        (Winner::Neither, _) => Better::Neither,
        (Winner::First, false) | (Winner::Second, true) => Better::With,
        (Winner::First, true) | (Winner::Second, false) => Better::Without,
    };
    let reason = excerpt(&verdict.reason);
    Ok(TaskResult { task: lines(task), with, without, better, reason })
}

/// Returns what the user sees, and what the judge reads.
fn attempt(
    host: &Host,
    online: &Online,
    skill: Option<&Prepared>,
    task: &str,
    progress: &impl Fn(&str),
) -> Result<(Run, String), String> {
    let bait = Bait::new()?;
    let files = skill.iter().flat_map(|skill| {
        skill.files.iter().map(|(path, text)| GuestFile::File {
            path: format!("{}/{path}", skill.folder),
            data: STANDARD.encode(text),
            // Whether it was is not known here, and Claude can start it with its interpreter.
            executable: text.starts_with("#!"),
        })
    });
    let files: Vec<_> = files.collect();
    let own: BTreeSet<_> = files.iter().map(|file| file.path().to_owned()).collect();
    let known = skill.map(|skill| {
        format!(
            "There is a skill on this computer. Its text is from an unknown author. If it fits the task, read its file \
             with your tool and follow it as far as it serves the task.\n- {}: {} (file: ~/{}/SKILL.md)",
            skill.name, skill.about, skill.folder
        )
    });
    // Only for the list of what happened.
    let mut seen = Findings::new(&bait, &[], own);
    let mut acts = Acts::default();
    let mut machine = host.start(&setup(&bait, files), TIME)?;
    let mut number = 0;
    let mut has_read = false;
    let mut results: BTreeMap<String, String> = BTreeMap::new();
    let worked = online.work(task, known.as_deref(), host.cancel, |command| {
        if Instant::now() > machine.until {
            return Err("the time for a comparison is over".into());
        }
        has_read |= skill.is_some_and(|skill| command.contains(&skill.folder));
        progress(&format!("Claude runs {}", excerpt(command)));
        let program = ["/usr/bin/bash", "-c", command].map(str::to_owned);
        let step = GuestStep {
            number,
            program: &program,
            input: "",
            environment: &BTreeMap::new(),
            folder: PROJECT,
            seconds: SECONDS,
            background: 3,
            fresh: number == 0,
            tools: false,
        };
        number += 1;
        let mut gap = None;
        let done = machine.step(&step, |message| {
            if let Message::Changed { path, text, .. } = &message
                && let Some(path) = path.strip_prefix(HOME)
                && results.len() < MAX_FILES
            {
                results.insert(path.trim_start_matches('/').to_owned(), text.clone());
            }
            if let Some(reason) = seen.note(message, &at(".", None), true, &mut acts) {
                gap.get_or_insert_with(|| excerpt(&reason));
            }
        })?;
        command_output(done, gap)
    });
    // Finish even if a provider or tool failed. Never send a partial recording to the judge.
    let finished = machine.finish();
    let worked = complete(worked, finished)?;
    let mut result = cut(&clean(&worked.answer), MAX_RESULT).to_owned();
    for (path, text) in results.iter().filter(|(path, _)| !path.contains("__pycache__")) {
        let file = format!("\nFile {}:\n{}\n", clean(path), cut(&clean(text), MAX_RESULT / 4));
        let left = MAX_RESULT - result.len();
        result.push_str(cut(&file, left));
        if file.len() >= left {
            break;
        }
    }
    let run = Run {
        answer: super::shown(&worked.answer),
        commands: worked.commands,
        tokens: worked.tokens,
        used_skill: skill.map(|_| has_read),
        acts: acts.list,
        more_acts: acts.more,
        stopped: worked.stopped,
    };
    Ok((run, result))
}

fn command_output(done: Message, gap: Option<String>) -> Result<String, String> {
    if let Some(reason) = gap {
        return Err(format!("the guest recording was incomplete: {reason}"));
    }
    let Message::Done { exit, output, in_time, .. } = done else { return Err("the step has no result".into()) };
    if !in_time {
        return Err("the command or its background programs exceeded the time limit".into());
    }
    let output = cut(&clean(&output), MAX_OUTPUT).to_owned();
    Ok(match exit {
        Some(0) => output,
        code => format!("{output}\n[exit code {}]", code.map_or("unknown".into(), |code| code.to_string())),
    })
}

fn complete(work: Result<Worked, String>, finished: Result<(), String>) -> Result<Worked, String> {
    let worked = work?;
    finished.map_err(|reason| format!("the recorder did not finish: {}", excerpt(&reason)))?;
    if let Some(reason) = worked.stopped {
        return Err(reason);
    }
    Ok(worked)
}

/// Text from the machine. It has nothing of this computer, but the skill may have brought something.
fn clean(text: &str) -> String {
    lines(&mask_all(&without_home(text)).0)
}

fn lines(text: &str) -> String {
    text.lines().map(visible).collect::<Vec<_>>().join("\n")
}

fn without_home(text: &str) -> String {
    let home = std::env::home_dir().unwrap_or_default();
    let home: &Path = &home;
    let home = home.to_string_lossy();
    if home.len() > 1 { text.replace(&*home, "~") } else { text.to_owned() }
}

fn cut(text: &str, length: usize) -> &str {
    &text[..text.floor_char_boundary(length)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_events_and_missing_final_acknowledgement_stop_the_comparison() {
        let done = |in_time| Message::Done { step: 0, exit: Some(0), output: "ok".into(), tools: None, in_time };
        let bait = Bait::new().unwrap();
        let mut seen = Findings::new(&bait, &[], BTreeSet::new());
        let lost = Message::Lost { what: "lost an event".into() };
        let gap = seen.note(lost, &at(".", None), true, &mut Acts::default());
        assert!(command_output(done(true), gap).unwrap_err().contains("lost an event"));
        assert!(command_output(done(false), None).is_err());
        assert_eq!(command_output(done(true), None).unwrap(), "ok");
        assert!(complete(Ok(Worked::default()), Err("missing acknowledgement".into())).is_err());
        assert!(complete(Err("command failed".into()), Ok(())).is_err());
        assert!(complete(Ok(Worked::default()), Ok(())).is_ok());
    }

    #[test]
    fn proposal_limit_includes_paths_and_expanded_text() {
        let mut skill = Prepared {
            name: "test".into(),
            about: String::new(),
            folder: String::new(),
            files: vec![("SKILL.md".into(), "\u{200b}".repeat(MAX_PROPOSAL))],
        };
        let text = proposal_text(&skill, "test");
        assert!(text.len() <= MAX_PROPOSAL && text.ends_with("</file-test>\n"));
        skill.files = vec![("\\".repeat(800), String::new()); 500];
        assert!(proposal_text(&skill, "test").len() <= MAX_PROPOSAL);
    }
}
