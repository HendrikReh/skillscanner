//! What Skillscanner has done, and what it has taken away.
//!
//! Each action has a folder with a record, which is written before each step. After a crash, only
//! the last step that was begun is in doubt, and the files tell whether it was done. So an action can
//! be undone from any state. Only a separately confirmed purge deletes quarantined data.

use std::{
    collections::HashSet,
    fs::{self, DirBuilder, File, TryLockError},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime},
};

use rustix::{
    fs::{CWD, RenameFlags, renameat_with},
    io::Errno,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use skillscanner_api::{
    Action, ActionId, ActionKind, ActionState, Agent, Decision, History, Problem, Severity, Step as Shown, StepKind,
};

use crate::{
    compare::lines,
    edit::{Change, Undo, edit, take_back},
    policy::Accepted,
    tree::{Tree, WrittenTree, hex, read_file},
};

mod purge;
pub(crate) use purge::Purge;

const RECORD: &str = "action.json";
/// What was taken away, and what will be put in a new place.
const HELD: &str = "held";
pub(crate) const NEW: &str = "new";
const WATCHED: &str = "watched.json";
const MAX_RECORD_BYTES: u64 = 64 << 20;
const MAX_SETTINGS_BYTES: u64 = 64 << 20;
const MAX_PATCH_BYTES: usize = 64 << 10;
const SHOWN_ENTRIES: usize = 5;
/// Another program may be in the middle of an action.
const LOCK_TIME: Duration = Duration::from_secs(10);

pub(crate) struct Store {
    folder: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Record {
    pub id: u64,
    pub kind: ActionKind,
    pub name: String,
    pub agents: Vec<Agent>,
    pub time: u64,
    pub state: ActionState,
    pub decision: Option<Decision>,
    pub reason: Option<String>,
    pub steps: Vec<Step>,
    /// The number of steps that were begun.
    pub begun: usize,
}

/// Names below the folder of the action are relative, so that they stay right if it moves.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Step {
    /// Moves a file, folder or link into the folder of the action.
    TakeAway {
        path: PathBuf,
        held: PathBuf,
        inode: u64,
        what: String,
    },
    /// Moves a new folder from there to its place.
    Place {
        path: PathBuf,
        new: PathBuf,
        inode: Option<u64>,
        /// Earlier records have only the inode, which the filesystem can reuse.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        installed: Option<Installed>,
        what: String,
    },
    Edit {
        file: PathBuf,
        changes: Vec<Change>,
        patch: String,
        done: Option<Done>,
    },
    /// The findings of these rules are fine for exactly this content.
    Accept {
        content: String,
        rules: Vec<String>,
        /// See [`Accepted::entries`].
        #[serde(default)]
        entries: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        severity: Option<Severity>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Installed {
    /// Some filesystems do not report a creation time.
    created: Option<SystemTime>,
    tree: WrittenTree,
}

/// How to get the old text back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Done {
    undo: Vec<Undo>,
    /// `None` if there was no such file.
    before: Option<String>,
    after: String,
    /// The part of the text that is different. The rest is not kept, because settings can hold
    /// keys and passwords.
    start: usize,
    removed: String,
    added: usize,
}

impl Store {
    pub fn at(data: &Path) -> Self {
        Self { folder: data.join("actions") }
    }

    /// Every record, the oldest first.
    fn read(&self) -> Vec<Result<Record, String>> {
        self.ids().into_iter().filter_map(|id| self.record(id).transpose()).collect()
    }

    pub fn history(&self) -> History {
        let mut out = History::default();
        for id in self.ids().into_iter().rev() {
            match self.record(id) {
                Ok(record) => out.actions.extend(record.as_ref().map(Action::from)),
                Err(message) => {
                    let path = self.folder_of(id).to_string_lossy().into_owned();
                    out.problems.push(Problem { path, message });
                }
            }
        }
        out
    }

    fn ids(&self) -> Vec<u64> {
        let entries = fs::read_dir(&self.folder).into_iter().flatten().flatten();
        let mut ids: Vec<u64> = entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok()).collect();
        ids.sort_unstable();
        ids
    }

    /// `None` if there is no such action, or if it was interrupted before anything happened.
    pub fn record(&self, id: u64) -> Result<Option<Record>, String> {
        let file = self.folder_of(id).join(RECORD);
        let explain = |error: String| format!("The record of action {id} cannot be read: {error}.");
        let data = match read_file(&file, MAX_RECORD_BYTES) {
            Ok((data, _)) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if is_there(&self.folder_of(id).join(purge::PENDING))? {
                    return Err(purge::interrupted(id));
                }
                return Ok(None);
            }
            Err(error) => return Err(explain(error.to_string())),
        };
        serde_json::from_slice(&data).map(Some).map_err(|error| explain(error.to_string()))
    }

    /// What the user has accepted. A record that cannot be read accepts nothing.
    pub fn accepted(&self) -> Vec<Accepted> {
        let records = self.read().into_iter().flatten();
        let mut out = Vec::new();
        for Record { name, steps, reason, .. } in records.filter(|record| record.state == ActionState::Done) {
            for step in steps {
                if let Step::Accept { content, rules, entries, severity } = step {
                    let (item, reason) = (name.clone(), reason.clone().unwrap_or_default());
                    out.push(Accepted { item, content, rules, entries, severity, reason });
                }
            }
        }
        out
    }

    /// Things are only moved within one disk, because that happens at once or not at all.
    pub fn can_hold(&self, path: &Path) -> Result<(), String> {
        let disk = |path: &Path| fs::symlink_metadata(path).map(|found| found.dev()).ok();
        // The folder for a new item may not be there yet.
        if path.ancestors().find_map(disk) == self.folder.ancestors().find_map(disk) {
            return Ok(());
        }
        Err(format!("{} is on another disk, so nothing can be moved there or back at once.", path.display()))
    }

    /// What the last watch knew. `None` if there was none.
    pub fn watched<T: DeserializeOwned>(&self) -> Option<T> {
        let (data, _) = read_file(&self.folder.with_file_name(WATCHED), MAX_RECORD_BYTES).ok()?;
        serde_json::from_slice(&data).ok()
    }

    pub fn save_watched(&self, known: &impl Serialize) -> Result<(), String> {
        let folder = self.folder.parent().ok_or("there is no folder for it")?;
        private_folder(folder).map_err(|error| in_file(folder, &error))?;
        write_json(&folder.join(WATCHED), known)
    }

    fn folder_of(&self, id: u64) -> PathBuf {
        self.folder.join(id.to_string())
    }

    fn lock(&self) -> Result<File, String> {
        let explain = |error: io::Error| format!("{}: {error}", self.folder.display());
        self.folder.parent().map_or(Ok(()), private_folder).map_err(explain)?;
        private_folder(&self.folder).map_err(explain)?;
        let file = File::options().create(true).truncate(false).write(true).open(self.folder.join("lock"));
        let file = file.map_err(explain)?;
        let until = Instant::now() + LOCK_TIME;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::Error(error)) => return Err(explain(error)),
                Err(TryLockError::WouldBlock) if Instant::now() > until => {
                    return Err("Another action is still running. Try again.".into());
                }
                Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    fn save(&self, record: &Record) -> Result<(), String> {
        write_json(&self.folder_of(record.id).join(RECORD), record)
    }

    /// Does all steps, or none of them. `is_effective` has the last word.
    ///
    /// # Errors
    /// Says why nothing was changed, or what is left to undo.
    pub fn run(
        &self,
        mut record: Record,
        new: Option<&Tree>,
        is_effective: impl Fn() -> Result<(), String>,
    ) -> Result<Record, String> {
        let _lock = self.lock()?;
        check(&record.steps)?;
        record.id = self.ids().last().copied().unwrap_or(0).checked_add(1).ok_or("No more action numbers.")?;
        record.time = now();
        record.state = ActionState::Unfinished;
        record.begun = 0;
        let folder = self.folder_of(record.id);
        DirBuilder::new().mode(0o700).create(&folder).map_err(|error| format!("{}: {error}", folder.display()))?;
        let result = self.run_steps(&mut record, new).and_then(|()| is_effective()).and_then(|()| {
            record.state = ActionState::Done;
            self.save(&record)
        });
        let Err(error) = result else { return Ok(record) };
        record.state = ActionState::Unfinished;
        Err(match self.undo_steps(&mut record) {
            Ok(()) => {
                forget(&folder);
                format!("{error} Nothing was changed.")
            }
            Err(more) => {
                // The last record says that one more step was begun, which is no problem.
                let _ = self.save(&record);
                format!("{error} Action {} is unfinished: {more}", record.id)
            }
        })
    }

    /// On an error, `begun` counts exactly the steps that are in effect.
    fn run_steps(&self, record: &mut Record, new: Option<&Tree>) -> Result<(), String> {
        for index in 0..record.steps.len() {
            if let Err(error) = self.run_step(record, index, new) {
                record.begun = index;
                return Err(error);
            }
        }
        Ok(())
    }

    /// First everything that can fail without a trace, then the record, then the change, which
    /// happens at once or not at all.
    fn run_step(&self, record: &mut Record, index: usize, new: Option<&Tree>) -> Result<(), String> {
        let folder = self.folder_of(record.id);
        let mut text = None;
        match &mut record.steps[index] {
            Step::Place { new: name, inode, installed, .. } => {
                let target = folder.join(name);
                let tree = new.ok_or("there is nothing to install")?.write(&target)?;
                let found = fs::symlink_metadata(&target).map_err(|error| in_file(&target, &error))?;
                *inode = Some(found.ino());
                *installed = Some(Installed { created: found.created().ok(), tree });
            }
            Step::Edit { file, changes, done, .. } => {
                let (new, how) = changed(file, changes)?;
                *done = Some(how);
                text = Some(new);
            }
            Step::TakeAway { .. } | Step::Accept { .. } => {}
        }
        record.begun = index + 1;
        self.save(record)?;
        match &record.steps[index] {
            Step::TakeAway { path, held, .. } => rename(path, &folder.join(held)),
            Step::Place { path, new, .. } => rename(&folder.join(new), path),
            Step::Edit { file, done, .. } => {
                let before = done.as_ref().and_then(|done| done.before.as_deref());
                write_settings(file, before, text.as_deref())
            }
            Step::Accept { .. } => Ok(()),
        }
    }

    /// Takes an action back.
    pub fn undo(&self, id: u64) -> Result<Record, String> {
        let _lock = self.lock()?;
        let mut record = self.record(id)?.ok_or_else(|| format!("There is no action {id}."))?;
        self.undo_steps(&mut record)?;
        record.state = ActionState::Undone;
        self.save(&record)?;
        Ok(record)
    }

    /// Finds out whether an action can be taken back, without changing anything.
    pub fn check_undo(&self, record: &Record) -> Result<(), String> {
        if record.state == ActionState::Undone {
            return Err(format!("Action {} was undone already.", record.id));
        }
        let folder = self.folder_of(record.id);
        let mut free = HashSet::new();
        for step in record.begun() {
            match step {
                Step::Place { path, new, inode, installed, .. } => {
                    if is_there(&folder.join(new))? {
                        continue;
                    }
                    if is_there(path)? {
                        check_installed(path, *inode, installed.as_ref())?;
                    }
                    free.insert(path);
                }
                Step::TakeAway { path, held, .. } => match (is_there(&folder.join(held))?, is_there(path)?) {
                    (true, true) if !free.contains(path) => {
                        return Err(format!("There is something new at {}. Move it away first.", path.display()));
                    }
                    (false, false) => {
                        return Err(format!("{} is no longer in the folder {}.", path.display(), folder.display()));
                    }
                    _ => {}
                },
                Step::Edit { file, done: Some(done), .. } => drop(restored(file, done, record.is_unsure())?),
                Step::Edit { .. } | Step::Accept { .. } => {}
            }
        }
        Ok(())
    }

    /// Can be repeated if it was interrupted.
    fn undo_steps(&self, record: &mut Record) -> Result<(), String> {
        self.check_undo(record)?;
        if record.state == ActionState::Done {
            // Validate before marking an explicit undo in progress. A rejected undo changes nothing.
            record.state = ActionState::Unfinished;
            self.save(record)?;
        }
        let folder = self.folder_of(record.id);
        for (index, step) in record.steps.iter().enumerate().take(record.begun).rev() {
            match step {
                Step::Place { path, new, inode, installed, .. } => {
                    let new = folder.join(new);
                    if is_there(&new)? {
                        continue;
                    }
                    if is_there(path)? {
                        take_back_install(path, &new, *inode, installed.as_ref())?;
                    } else {
                        // The user moved it aside. There is no staged copy to tell a retry
                        // that Place is undone, so record that before restoring a backup.
                        record.begun = index;
                        self.save(record)?;
                    }
                }
                Step::TakeAway { path, held, .. } => {
                    let held = folder.join(held);
                    if is_there(&held)? {
                        rename(&held, path)?;
                    }
                }
                Step::Edit { file, done: Some(done), .. } => {
                    let _ = fs::remove_file(draft(file));
                    match restored(file, done, record.is_unsure())? {
                        Restored::Same => {}
                        Restored::Gone => remove_file(file)?,
                        Restored::Text(text, before) => write_settings(file, Some(&before), Some(&text))?,
                    }
                }
                Step::Edit { .. } | Step::Accept { .. } => {}
            }
        }
        Ok(())
    }

    /// The steps as the user sees them.
    pub fn shown(record: &Record) -> Vec<Shown> {
        let show = |step: &Step| {
            let (kind, path, detail) = match step {
                Step::TakeAway { path, what, .. } => (StepKind::TakeAway, path, what.clone()),
                Step::Place { path, what, .. } => (StepKind::Write, path, what.clone()),
                Step::Edit { file, patch, .. } => (StepKind::Edit, file, patch.clone()),
                Step::Accept { rules, entries, severity, .. } => {
                    let mut detail = rules.join(", ");
                    if let Some(level) = severity {
                        detail.push_str(&format!(" ({level:?})"));
                    }
                    if !entries.is_empty() {
                        let shown = entries.iter().take(SHOWN_ENTRIES).cloned().collect::<Vec<_>>().join(", ");
                        let more = entries.len().saturating_sub(SHOWN_ENTRIES);
                        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
                        detail = format!("{detail} (only {shown}{more})");
                    }
                    return Shown { kind: StepKind::Accept, path: record.name.clone(), detail };
                }
            };
            Shown { kind, path: path.to_string_lossy().into_owned(), detail }
        };
        record.steps.iter().map(show).collect()
    }

    /// The steps that take the action back.
    pub fn shown_undo(&self, record: &Record) -> Result<Vec<Shown>, String> {
        let folder = self.folder_of(record.id);
        let mut out = Vec::new();
        for (step, mut shown) in record.begun().zip(Self::shown(record).into_iter().take(record.begun).rev()) {
            shown.kind = match step {
                Step::TakeAway { held, .. } if !is_there(&folder.join(held))? => continue,
                Step::TakeAway { .. } => StepKind::PutBack,
                Step::Place { path, new, .. } if is_there(&folder.join(new))? || !is_there(path)? => continue,
                Step::Place { .. } => StepKind::TakeAway,
                Step::Edit { .. } => StepKind::Edit,
                Step::Accept { .. } => StepKind::Withdraw,
            };
            if let Step::Edit { file, done, .. } = step {
                let Some(done) = done else { continue };
                let now = read_settings(file)?.unwrap_or_default();
                shown.detail = match restored(file, done, record.is_unsure())? {
                    Restored::Same => continue,
                    Restored::Gone => "The file is removed. It did not exist before.".into(),
                    Restored::Text(text, _) => patch(&now, &text),
                };
            }
            out.push(shown);
        }
        Ok(out)
    }
}

impl Record {
    /// The steps that may be in effect, the last one first.
    fn begun(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().take(self.begun).rev()
    }

    /// Whether it is not known which of these steps are in effect.
    fn is_unsure(&self) -> bool {
        self.state == ActionState::Unfinished
    }
}

impl From<&Record> for Action {
    fn from(record: &Record) -> Self {
        Self {
            id: ActionId(record.id),
            kind: record.kind,
            name: record.name.clone(),
            agents: record.agents.clone(),
            time: record.time,
            state: record.state,
            decision: record.decision,
            reason: record.reason.clone(),
            steps: Store::shown(record),
        }
    }
}

impl Step {
    pub fn take_away(path: &Path, number: usize) -> Result<Self, String> {
        let found = fs::symlink_metadata(path).map_err(|error| in_file(path, &error))?;
        let name = path.file_name().ok_or("this folder has no name")?;
        let what = if found.is_symlink() {
            let target = fs::read_link(path).map_err(|error| in_file(path, &error))?;
            format!("a link to {}", target.display())
        } else if found.is_dir() {
            "the whole folder".into()
        } else {
            "one file".into()
        };
        let held = Path::new(HELD).join(number.to_string()).join(name);
        Ok(Self::TakeAway { path: path.to_owned(), held, inode: found.ino(), what })
    }

    /// Works out the change, but does not make it.
    pub fn edit(file: &Path, changes: Vec<Change>) -> Result<Self, String> {
        // Dotfile managers often link settings files. The link should stay.
        let file = file.canonicalize().unwrap_or_else(|_| file.to_owned());
        let old = read_settings(&file)?.unwrap_or_default();
        let (new, _) = changed(&file, &changes)?;
        Ok(Self::Edit { patch: patch(&old, &new), file, changes, done: None })
    }
}

/// Creates a folder that only its user can open.
///
/// # Errors
/// If it exists already and others can open it, or if it is a link.
pub fn private_folder(folder: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    let found = fs::symlink_metadata(folder)?;
    let is_mine = found.uid() == rustix::process::geteuid().as_raw();
    if !found.is_dir() || !is_mine || found.mode() & 0o077 != 0 {
        let advice = "must be a folder that only you can open. Run `chmod 700` on it, or name another one";
        return Err(io::Error::other(advice));
    }
    Ok(())
}

/// Time passes between the plan and the user's answer.
fn check(steps: &[Step]) -> Result<(), String> {
    let mut free = HashSet::new();
    for step in steps {
        match step {
            Step::TakeAway { path, inode, .. } => {
                if self::inode(path).ok() != Some(*inode) {
                    return Err(format!("{} has been replaced in the meantime. Try again.", path.display()));
                }
                free.insert(path);
            }
            Step::Place { path, .. } if is_there(path)? && !free.contains(path) => {
                return Err(format!("There is something at {} in the meantime. Try again.", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Only an intact installation may be moved back and discarded. A missing path is
/// handled by the caller so the user can always move an unverified folder aside.
fn check_installed(path: &Path, inode: Option<u64>, installed: Option<&Installed>) -> Result<(), String> {
    let Some(installed) = installed else {
        return Err(format!("This older record cannot verify {}. Move it away first.", path.display()));
    };
    let found = fs::symlink_metadata(path).map_err(|error| in_file(path, &error))?;
    if !found.is_dir()
        || Some(found.ino()) != inode
        || found.created().ok() != installed.created
        || Tree::written(path) != installed.tree
    {
        return Err(format!("There is something else at {} now. Move it away first.", path.display()));
    }
    Ok(())
}

/// Another program can change the path after check_undo. Verify what actually moved
/// before allowing forget to remove it. Never overwrite a new arrival when returning it.
fn take_back_install(path: &Path, new: &Path, inode: Option<u64>, installed: Option<&Installed>) -> Result<(), String> {
    rename(path, new)?;
    if check_installed(new, inode, installed).is_err() {
        rename(new, path).map_err(|error| format!("{error} The folder was kept at {}.", new.display()))?;
        return Err(format!("{} changed during undo. Move it away first.", path.display()));
    }
    Ok(())
}

/// Removes the folder of an action that was taken back at once: the record, and copies of what
/// would have been installed. Anything else stays, and keeps the folder.
fn forget(folder: &Path) {
    let _ = fs::remove_dir_all(folder.join(NEW));
    for held in fs::read_dir(folder.join(HELD)).into_iter().flatten().flatten() {
        let _ = fs::remove_dir(held.path());
    }
    let _ = fs::remove_dir(folder.join(HELD));
    let _ = fs::remove_file(folder.join(RECORD));
    let _ = fs::remove_dir(folder);
}

/// Never replaces anything.
fn rename(from: &Path, to: &Path) -> Result<(), String> {
    may_fail()?;
    if let Some(folder) = to.parent() {
        fs::create_dir_all(folder).map_err(|error| in_file(folder, &error))?;
    }
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(|error| match error {
        Errno::XDEV => format!("{} is on another disk, so it cannot be moved safely.", from.display()),
        Errno::EXIST => format!("There is something at {} already.", to.display()),
        error => format!("{} could not be moved: {error}.", from.display()),
    })
}

/// Replaces the file in one step.
pub(crate) fn write_json(file: &Path, value: &impl Serialize) -> Result<(), String> {
    may_fail()?;
    let folder = file.parent().unwrap_or(Path::new("/"));
    let write = || -> io::Result<()> {
        let mut new = tempfile::NamedTempFile::new_in(folder)?;
        let mut buffer = io::BufWriter::new(&mut new);
        serde_json::to_writer(&mut buffer, value)?;
        // Without this, an error in the last part of the text would go unnoticed.
        buffer.flush()?;
        drop(buffer);
        new.as_file().sync_all()?;
        new.persist(file)?;
        File::open(folder)?.sync_all()
    };
    write().map_err(|error| in_file(file, &error))
}

fn remove_file(file: &Path) -> Result<(), String> {
    may_fail()?;
    fs::remove_file(file).map_err(|error| in_file(file, &error))
}

/// Called before each change on the disk, so that tests can let any of them go wrong.
#[cfg(not(test))]
#[allow(clippy::unnecessary_wraps)]
const fn may_fail() -> Result<(), String> {
    Ok(())
}
#[cfg(test)]
use tests::may_fail;

/// Only a missing entry means a step can be skipped. In particular, a permissions
/// error must not be recorded as if the user moved an installation aside.
fn is_there(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(in_file(path, &error)),
    }
}

fn inode(path: &Path) -> io::Result<u64> {
    Ok(fs::symlink_metadata(path)?.ino())
}

// --- Settings files ----------------------------------------------------------------------------------

enum Restored {
    Same,
    /// The action had created the file.
    Gone,
    /// The new text, and the hash of the present one.
    Text(String, String),
}

/// `is_unsure`: it is not known whether the change is in effect.
fn restored(file: &Path, done: &Done, is_unsure: bool) -> Result<Restored, String> {
    let now = read_settings(file)?;
    let hash = now.as_deref().map(hash);
    if hash == done.before {
        return Ok(Restored::Same);
    }
    let (Some(mut text), Some(hash)) = (now, hash) else {
        return Err(format!("{} is gone.", file.display()));
    };
    if hash == done.after {
        if done.before.is_none() {
            return Ok(Restored::Gone);
        }
        text.replace_range(done.start..done.start + done.added, &done.removed);
        return Ok(Restored::Text(text, hash));
    }
    let new =
        take_back(&file.to_string_lossy(), &text, &done.undo, is_unsure).map_err(|error| in_file(file, &error))?;
    Ok(if new == text { Restored::Same } else { Restored::Text(new, hash) })
}

fn changed(file: &Path, changes: &[Change]) -> Result<(String, Done), String> {
    let old = read_settings(file)?;
    let before = old.as_deref().map(hash);
    let old = old.unwrap_or_default();
    let edited = edit(&file.to_string_lossy(), &old, changes).map_err(|error| in_file(file, &error))?;
    let new = edited.text;
    // Both ends must fall between characters in both texts, which are equal there.
    let start: usize = old.chars().zip(new.chars()).take_while(|(a, b)| a == b).map(|(c, _)| c.len_utf8()).sum();
    let rest = old[start..].chars().rev().zip(new[start..].chars().rev());
    let end: usize = rest.take_while(|(a, b)| a == b).map(|(c, _)| c.len_utf8()).sum();
    let done = Done {
        undo: edited.undo,
        before,
        after: hash(&new),
        start,
        removed: old[start..old.len() - end].to_owned(),
        added: new.len() - end - start,
    };
    Ok((new, done))
}

fn read_settings(file: &Path) -> Result<Option<String>, String> {
    match read_file(file, MAX_SETTINGS_BYTES) {
        Ok((data, _)) => {
            String::from_utf8(data).map(Some).map_err(|_| format!("{} is not valid UTF-8.", file.display()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(in_file(file, &error)),
    }
}

/// Replaces the file in one step, unless another program has changed it since `before`.
fn write_settings(file: &Path, before: Option<&str>, text: Option<&str>) -> Result<(), String> {
    may_fail()?;
    let text = text.ok_or("there is nothing to write")?;
    let draft = draft(file);
    let write = || -> io::Result<()> {
        let _ = fs::remove_file(&draft);
        let mut new = File::options().write(true).create_new(true).mode(0o600).open(&draft)?;
        if let Ok(old) = fs::metadata(file) {
            new.set_permissions(old.permissions())?;
        }
        new.write_all(text.as_bytes())?;
        new.sync_all()
    };
    let replace = || {
        if read_settings(file)?.as_deref().map(hash).as_deref() != before {
            return Err(format!("{} was changed by another program at the same time. Try again.", file.display()));
        }
        fs::rename(&draft, file).map_err(|error| in_file(file, &error))
    };
    let result = write().map_err(|error| in_file(file, &error)).and_then(|()| replace());
    if result.is_err() {
        let _ = fs::remove_file(&draft);
    }
    result
}

/// The new text of a settings file, until it takes the place of the old one. Only one action runs at a
/// time, so a file with this name is left over from a crash.
fn draft(file: &Path) -> PathBuf {
    file.with_file_name(format!(".{}.skillscanner", file.file_name().unwrap_or_default().to_string_lossy()))
}

fn patch(old: &str, new: &str) -> String {
    lines(old, new, MAX_PATCH_BYTES).2
}

fn hash(text: &str) -> String {
    hex(&Sha256::digest(text))
}

fn in_file(file: &Path, error: &dyn std::fmt::Display) -> String {
    format!("{}: {error}.", file.display())
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, collections::BTreeMap};

    use super::*;
    use crate::edit::Key;

    fn everything(folder: &Path) -> BTreeMap<PathBuf, String> {
        let mut out = BTreeMap::new();
        for entry in fs::read_dir(folder).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(everything(&path));
            } else {
                out.insert(path.clone(), fs::read_to_string(&path).unwrap());
            }
        }
        out
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Trouble {
        Error,
        /// The program ends.
        Crash,
    }

    thread_local! {
        /// The number of changes on the disk that still work, and what happens then, once.
        static TROUBLE: Cell<Option<(usize, Trouble)>> = const { Cell::new(None) };
    }

    pub(super) fn may_fail() -> Result<(), String> {
        match TROUBLE.get() {
            Some((0, trouble)) => {
                TROUBLE.set(None);
                match trouble {
                    Trouble::Error => Err("It broke.".into()),
                    Trouble::Crash => std::panic::resume_unwind(Box::new("crash")),
                }
            }
            Some((left, trouble)) => {
                TROUBLE.set(Some((left - 1, trouble)));
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// `None` if the program has "ended". The last value says whether anything went wrong at all.
    fn with<T>(trouble: Trouble, after: usize, work: impl FnOnce() -> T) -> (Option<T>, bool) {
        TROUBLE.set(Some((after, trouble)));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).ok();
        (result, TROUBLE.take().is_none())
    }

    struct Home {
        folder: tempfile::TempDir,
        store: Store,
        before: BTreeMap<PathBuf, String>,
        steps: Vec<Step>,
    }

    impl Home {
        fn new() -> Self {
            let folder = tempfile::tempdir().unwrap();
            let root = folder.path().join("agent");
            for (name, text) in [("old/SKILL.md", "old"), ("other/SKILL.md", "other"), ("s.json", SETTINGS)] {
                let path = root.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            let set = |name: &str| Change::Set { path: vec![Key::from(name)], value: false.into() };
            let hook = Change::Cut { path: vec!["hooks".into(), Key::Index(0)], value: "mine".into() };
            let steps = vec![
                Step::edit(&root.join("s.json"), vec![set("a"), hook]).unwrap(),
                Step::take_away(&root.join("other"), 0).unwrap(),
                Step::take_away(&root.join("old"), 1).unwrap(),
                Step::Place {
                    path: root.join("old"),
                    new: "new/old".into(),
                    inode: None,
                    installed: None,
                    what: String::new(),
                },
                Step::edit(&root.join("created.json"), vec![set("b")]).unwrap(),
            ];
            let store = Store::at(&folder.path().join("data"));
            Self { before: everything(&root), folder, store, steps }
        }

        fn run(&self) -> Result<Record, String> {
            self.run_with(|| Ok(()))
        }

        fn run_with(&self, verify: impl Fn() -> Result<(), String>) -> Result<Record, String> {
            let mut new = Tree::default();
            new.push("SKILL.md".into(), b"new".to_vec(), false);
            let record = Record {
                id: 0,
                kind: ActionKind::Install,
                name: "x".into(),
                agents: Vec::new(),
                time: 0,
                state: ActionState::Unfinished,
                decision: None,
                reason: None,
                steps: self.steps.clone(),
                begun: 0,
            };
            self.store.run(record, Some(&new), verify)
        }

        /// Spaces next to an entry that was put back may differ.
        fn now(&self) -> BTreeMap<PathBuf, String> {
            let mut out = everything(&self.folder.path().join("agent"));
            out.values_mut().for_each(|text| *text = text.replace(",  \"other", ", \"other"));
            out
        }

        /// Another program changes the settings.
        fn change_settings(&mut self, name: &str) {
            let file = self.folder.path().join("agent/s.json");
            let change = |text: &str| text.replacen('{', &format!("{{ \"{name}\": 1,"), 1);
            fs::write(&file, change(&fs::read_to_string(&file).unwrap())).unwrap();
            let before = self.before.get_mut(&file).unwrap();
            *before = change(before);
        }
    }

    const SETTINGS: &str = r#"{ "a":  true, "hooks": ["mine", "other"] }"#;

    #[test]
    fn after_an_error_everything_is_as_before() {
        for after in 0.. {
            let home = Home::new();
            let (result, went_wrong) = with(Trouble::Error, after, || home.run());
            if !went_wrong {
                assert!(after > 10 && result.unwrap().is_ok());
                break;
            }
            assert_eq!(result.unwrap().unwrap_err(), "It broke. Nothing was changed.");
            assert_eq!(home.now(), home.before, "after {after} changes");
            assert!(home.store.ids().is_empty(), "after {after} changes");
        }
    }

    #[test]
    fn undo_works_after_a_crash_at_any_moment() {
        for is_changed in [false, true] {
            for after in 0.. {
                let mut home = Home::new();
                let (result, went_wrong) = with(Trouble::Crash, after, || home.run());
                assert_eq!(result.is_none(), went_wrong);
                if is_changed {
                    home.change_settings("later");
                }
                if home.store.record(1).unwrap().is_some() {
                    fs::write(draft(&home.folder.path().join("agent/s.json")), "from the crash").unwrap();
                    assert_eq!(home.store.undo(1).unwrap().state, ActionState::Undone);
                    assert!(home.store.undo(1).unwrap_err().contains("undone already"));
                }
                assert_eq!(home.now(), home.before, "after {after} changes");
                if !went_wrong {
                    break;
                }
            }
        }
    }

    #[test]
    fn undo_can_go_on_after_any_trouble() {
        for trouble in [Trouble::Error, Trouble::Crash] {
            for after in 0.. {
                let mut home = Home::new();
                home.run().unwrap();
                assert_ne!(home.now(), home.before);
                home.change_settings("later");
                let (result, went_wrong) = with(trouble, after, || home.store.undo(1));
                if !went_wrong {
                    assert!(after > 5 && result.unwrap().is_ok());
                    break;
                }
                assert!(!matches!(result, Some(Ok(_))));
                let state = home.store.record(1).unwrap().unwrap().state;
                assert_eq!(state == ActionState::Done, after == 0);
                home.change_settings("even later");
                home.store.undo(1).unwrap();
                assert_eq!(home.now(), home.before, "{trouble:?} after {after} changes");
            }
        }
    }

    /// Something of the user's may be in the way when an action is taken back at once.
    #[test]
    fn a_failed_action_never_deletes_what_is_new() {
        let home = Home::new();
        let path = home.folder.path().join("agent/old");
        let mut record = home.run().unwrap();
        fs::remove_dir_all(&path).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("SKILL.md"), "newer").unwrap();
        record.state = ActionState::Unfinished;
        let error = home.store.undo_steps(&mut record).unwrap_err();
        assert!(error.contains("something else at"), "{error}");
        assert_eq!(fs::read_to_string(path.join("SKILL.md")).unwrap(), "newer");
        forget(&home.store.folder_of(1));
        assert!(home.store.folder_of(1).join("held/1/old/SKILL.md").exists());
    }

    #[test]
    fn undo_refuses_a_replacement_even_when_the_inode_is_reused() {
        let home = Home::new();
        let mut record = home.run().unwrap();
        let path = home.folder.path().join("agent/old");
        fs::remove_dir_all(&path).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("SKILL.md"), "replacement").unwrap();
        // Force the collision independently of how this filesystem allocates inodes.
        let Step::Place { inode: saved, .. } = &mut record.steps[3] else { panic!() };
        *saved = Some(inode(&path).unwrap());
        home.store.save(&record).unwrap();
        let before = home.now();
        assert!(home.store.undo(1).unwrap_err().contains("something else at"));
        assert_eq!(home.now(), before);
        assert_eq!(home.store.record(1).unwrap().unwrap().state, ActionState::Done);
        fs::rename(&path, home.folder.path().join("kept")).unwrap();
        home.store.undo(1).unwrap();
        assert_eq!(home.now(), home.before);
    }

    #[test]
    fn rollback_keeps_edits_and_the_backup_until_the_user_moves_the_folder() {
        let home = Home::new();
        let path = home.folder.path().join("agent/old");
        let error = home
            .run_with(|| {
                fs::write(path.join("SKILL.md"), "edited").unwrap();
                Err("Verification failed.".into())
            })
            .unwrap_err();
        assert!(error.contains("unfinished"), "{error}");
        assert_eq!(fs::read_to_string(path.join("SKILL.md")).unwrap(), "edited");
        assert_eq!(fs::read_to_string(home.store.folder_of(1).join("held/1/old/SKILL.md")).unwrap(), "old");
        assert_eq!(home.store.record(1).unwrap().unwrap().state, ActionState::Unfinished);
        fs::rename(path, home.folder.path().join("kept")).unwrap();
        home.store.undo(1).unwrap();
        assert_eq!(home.now(), home.before);
    }

    #[test]
    fn undo_keeps_new_empty_directories() {
        let home = Home::new();
        home.run().unwrap();
        let added = home.folder.path().join("agent/old/empty");
        fs::create_dir(&added).unwrap();
        assert!(home.store.undo(1).is_err());
        assert!(added.is_dir());
        fs::remove_dir(added).unwrap();
        home.store.undo(1).unwrap();
        assert_eq!(home.now(), home.before);
    }

    #[test]
    fn a_swap_after_the_undo_check_is_returned_to_the_user() {
        let home = Home::new();
        let record = home.run().unwrap();
        home.store.check_undo(&record).unwrap();
        let Step::Place { path, new, inode, installed, .. } = &record.steps[3] else { panic!() };
        let staged = home.store.folder_of(1).join(new);
        let moved = home.folder.path().join("moved");
        fs::rename(path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, path).unwrap();
        assert!(take_back_install(path, &staged, *inode, installed.as_ref()).is_err());
        assert_eq!(fs::read_link(path).unwrap(), moved);
        assert!(!is_there(&staged).unwrap());
        assert!(home.store.folder_of(1).join("held/1/old/SKILL.md").exists());
    }

    #[test]
    fn older_installations_can_be_recovered_after_moving_the_folder_aside() {
        for after in 0.. {
            let home = Home::new();
            let mut record = home.run().unwrap();
            let Step::Place { installed, .. } = &mut record.steps[3] else { panic!() };
            // Serialize exactly the old form, with no installation evidence.
            *installed = None;
            home.store.save(&record).unwrap();
            let before = home.now();
            assert!(home.store.undo(1).unwrap_err().contains("Move it away first"));
            assert_eq!(home.now(), before);
            let kept = home.folder.path().join("kept");
            fs::rename(home.folder.path().join("agent/old"), &kept).unwrap();
            let (result, crashed) = with(Trouble::Crash, after, || home.store.undo(1));
            if crashed {
                home.store.undo(1).unwrap();
            } else {
                result.unwrap().unwrap();
            }
            assert_eq!(home.now(), home.before, "after {after} changes");
            assert_eq!(fs::read_to_string(kept.join("SKILL.md")).unwrap(), "new");
            if !crashed {
                break;
            }
        }
    }

    #[test]
    fn an_inaccessible_install_path_is_not_treated_as_missing() {
        let home = Home::new();
        let mut record = home.run().unwrap();
        let Step::Place { path, .. } = &mut record.steps[3] else { panic!() };
        // A regular file in place of a parent yields NotADirectory, even as root.
        *path = home.folder.path().join("agent/old/SKILL.md/child");
        home.store.save(&record).unwrap();
        let before = home.now();
        assert!(home.store.undo(1).unwrap_err().contains("SKILL.md/child"));
        assert_eq!(home.now(), before);
        assert_eq!(home.store.record(1).unwrap().unwrap().state, ActionState::Done);
    }

    #[test]
    fn a_folder_that_others_can_open_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir().unwrap();
        let data = home.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::at(&data).lock().unwrap_err().contains("only you can open"));
    }
}
