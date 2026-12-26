//! Permanent deletion is separate from undo. Only a completed quarantine can be
//! retired, and no path from its record is ever passed to a deletion syscall.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read as _},
    os::unix::ffi::OsStringExt as _,
    path::Path,
};

use rustix::{
    fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, fstat, openat, renameat_with, statat, unlinkat},
    io::Errno,
};
use sha2::{Digest as _, Sha256};
use skillscanner_api::{Action, ActionId, ActionKind, ActionPlan, ActionState, Step as Shown, StepKind};

use super::{HELD, MAX_RECORD_BYTES, RECORD, Record, Step, Store, now};

pub(super) const PENDING: &str = "deleting.json";
const CHANGED: &str = "The quarantine changed. Review it again before deleting it.";
const INVALID: &str = "The quarantine does not match its record. Nothing was deleted.";
const DIRECTORY: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW);

pub(super) fn interrupted(id: u64) -> String {
    format!("Deletion of quarantine {id} was interrupted. Run skillscanner purge {id} to review and finish it.")
}

/// The record and directory listing reviewed by the user. No quarantined file is read.
#[derive(PartialEq, Eq)]
pub(crate) struct Purge {
    id: ActionId,
    directory: u64,
    record: [u8; 32],
    pending: bool,
    held: Option<Entry>,
}

#[derive(PartialEq, Eq)]
struct Entry {
    name: OsString,
    inode: u64,
    mode: u32,
    size: i64,
    modified: (i64, i64),
    changed: (i64, i64),
    children: Vec<Entry>,
}

impl Entry {
    fn read(parent: &File, name: OsString, budget: &mut usize, depth: usize) -> io::Result<Self> {
        if *budget == 0 || depth > 128 {
            return Err(io::Error::other("Too many entries or levels to review safely."));
        }
        *budget -= 1;
        let stat = statat(parent, &name, AtFlags::SYMLINK_NOFOLLOW)?;
        if stat.st_dev != fstat(parent)?.st_dev {
            return Err(io::Error::other("Cannot delete across filesystems."));
        }
        let mut children = Vec::new();
        if FileType::from_raw_mode(stat.st_mode).is_dir() {
            let dir = File::from(openat(parent, &name, DIRECTORY, Mode::empty())?);
            if fstat(&dir)?.st_ino != stat.st_ino {
                return Err(io::Error::other(CHANGED));
            }
            for entry in Dir::read_from(&dir)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if name != b"." && name != b".." {
                    children.push(Self::read(&dir, OsString::from_vec(name.to_vec()), budget, depth + 1)?);
                }
            }
            children.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(Self {
            name,
            inode: stat.st_ino,
            mode: stat.st_mode as u32,
            size: stat.st_size,
            modified: (stat.st_mtime as i64, stat.st_mtime_nsec as i64),
            changed: (stat.st_ctime as i64, stat.st_ctime_nsec as i64),
            children,
        })
    }

    fn is_dir(&self) -> bool {
        FileType::from_raw_mode(self.mode as _).is_dir()
    }

    fn descendants(&self) -> usize {
        self.children.iter().map(|child| 1 + child.descendants()).sum()
    }

    fn detail(&self, original: &Path) -> String {
        let what = match FileType::from_raw_mode(self.mode as _) {
            FileType::Directory => format!("Folder and all contents ({} entries)", self.descendants()),
            FileType::Symlink => "Link only".to_owned(),
            _ => "File".to_owned(),
        };
        format!("{what}, originally at {}", skillscanner_api::visible(&original.to_string_lossy()))
    }

    fn retained_bytes(&self) -> u64 {
        (size_of::<Self>() + self.name.len()) as u64 + self.children.iter().map(Self::retained_bytes).sum::<u64>()
    }

    /// Descend only into reviewed directories, relative to already open parents.
    /// New entries make rmdir fail. Links are unlinked, including dangling links.
    fn remove(&self, parent: &File) -> io::Result<()> {
        let stat = statat(parent, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if stat.st_ino != self.inode
            || stat.st_mode as u32 != self.mode
            || stat.st_dev != fstat(parent)?.st_dev
            || stat.st_size != self.size
            || (stat.st_mtime as i64, stat.st_mtime_nsec as i64) != self.modified
        {
            return Err(io::Error::other(CHANGED));
        }
        let flags = if self.is_dir() {
            let dir = File::from(openat(parent, &self.name, DIRECTORY, Mode::empty())?);
            if fstat(&dir)?.st_ino != self.inode {
                return Err(io::Error::other(CHANGED));
            }
            for child in &self.children {
                child.remove(&dir)?;
            }
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        unlinkat(parent, &self.name, flags)?;
        Ok(())
    }
}

impl Purge {
    pub fn retained_bytes(&self) -> u64 {
        self.held.as_ref().map_or(0, Entry::retained_bytes)
    }

    fn read(dir: &File, id: ActionId) -> io::Result<(Self, Record)> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let pending = match statat(dir, PENDING, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => true,
            Err(Errno::NOENT) => false,
            Err(error) => return Err(error.into()),
        };
        if pending && !matches!(statat(dir, RECORD, AtFlags::SYMLINK_NOFOLLOW), Err(Errno::NOENT)) {
            return Err(io::Error::other(INVALID));
        }
        let file = File::from(openat(dir, if pending { PENDING } else { RECORD }, flags, Mode::empty())?);
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(INVALID));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(io::Error::other(INVALID));
        }
        let record: Record = serde_json::from_slice(&bytes)?;
        if id.0 != record.id
            || record.kind != ActionKind::Quarantine
            || record.state != ActionState::Done
            || record.steps.is_empty()
            || record.begun != record.steps.len()
        {
            return Err(io::Error::other("Only a completed quarantine can be permanently deleted."));
        }
        let mut budget = 100_000;
        let held = match Entry::read(dir, HELD.into(), &mut budget, 0) {
            Ok(held) if held.is_dir() => Some(held),
            Ok(_) => return Err(io::Error::other(INVALID)),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && matches!(statat(dir, HELD, AtFlags::SYMLINK_NOFOLLOW), Err(Errno::NOENT)) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let purge = Self { id, directory: fstat(dir)?.st_ino, record: Sha256::digest(&bytes).into(), pending, held };
        Ok((purge, record))
    }

    fn plan(&self, record: &Record) -> Result<ActionPlan, String> {
        let id = self.id.0;
        let mut steps = Vec::new();
        let mut slots: BTreeMap<_, _> =
            self.held.iter().flat_map(|held| &held.children).map(|slot| (slot.name.as_os_str(), slot)).collect();
        let mut number = 0usize;
        let mut notes =
            vec![format!("Permanently delete quarantine {id} and its recovery record. This cannot be undone.")];
        if self.pending {
            notes.push("A previous deletion stopped early. Only the remaining copies are listed.".into());
        }
        for step in &record.steps {
            match step {
                Step::Edit { file, done: Some(_), .. } => {
                    notes
                        .push(format!("This removes the saved information for undoing changes to {}.", file.display()));
                }
                Step::TakeAway { path, held, inode, .. } => {
                    let name = path.file_name().ok_or(INVALID)?;
                    let key = number.to_string();
                    number += 1;
                    if *held != Path::new(HELD).join(&key).join(name) {
                        return Err(INVALID.into());
                    }
                    let Some(slot) = slots.remove(OsStr::new(&key)) else {
                        if self.pending {
                            continue;
                        }
                        return Err(INVALID.into());
                    };
                    if !slot.is_dir() {
                        return Err(INVALID.into());
                    }
                    if self.pending && slot.children.is_empty() {
                        continue;
                    }
                    let [item] = &slot.children[..] else { return Err(INVALID.into()) };
                    if item.name != name || item.inode != *inode {
                        return Err(INVALID.into());
                    }
                    steps.push(Shown {
                        kind: StepKind::Delete,
                        path: held.to_string_lossy().into_owned(),
                        detail: item.detail(path),
                    });
                }
                _ => return Err(INVALID.into()),
            }
        }
        if !slots.is_empty() {
            return Err(INVALID.into());
        }
        steps.push(Shown {
            kind: StepKind::Delete,
            path: format!("Quarantine {id}"),
            detail: "The recovery record, including any saved settings.".into(),
        });
        notes.push("Current settings and installed items stay as they are. Links are never followed.".into());
        Ok(ActionPlan { kind: ActionKind::Purge, name: record.name.clone(), steps, notes, refusal: None, report: None })
    }
}

impl Store {
    fn quarantine_dir(&self, id: ActionId) -> Result<File, String> {
        let open = || -> io::Result<File> {
            let data = openat(CWD, self.folder.parent().unwrap(), DIRECTORY, Mode::empty())?;
            let actions = openat(data, "actions", DIRECTORY, Mode::empty())?;
            Ok(File::from(openat(actions, id.0.to_string(), DIRECTORY, Mode::empty())?))
        };
        open().map_err(|error| format!("Cannot open quarantine {}. {error}", id.0))
    }

    pub fn plan_purge(&self, id: ActionId) -> Result<(ActionPlan, Purge), String> {
        let dir = self.quarantine_dir(id)?;
        let (purge, record) = Purge::read(&dir, id).map_err(|e| e.to_string())?;
        Ok((purge.plan(&record)?, purge))
    }

    pub fn purge(&self, expected: &Purge, plan: &ActionPlan) -> Result<Action, String> {
        let _lock = self.lock()?;
        let id = expected.id;
        let dir = self.quarantine_dir(id)?;
        let (current, record) = Purge::read(&dir, id).map_err(|e| e.to_string())?;
        if &current != expected {
            return Err(CHANGED.into());
        }
        // Retire undo before the first unlink. After interruption only another
        // explicitly confirmed purge may finish removing these files.
        if !current.pending {
            renameat_with(&dir, RECORD, &dir, PENDING, RenameFlags::NOREPLACE).map_err(|e| e.to_string())?;
        }
        let finish = || -> io::Result<()> {
            dir.sync_all()?;
            if let Some(held) = &current.held {
                held.remove(&dir)?;
            }
            unlinkat(&dir, PENDING, AtFlags::empty())?;
            Ok(())
        };
        finish().map_err(|e| format!("{} {e}", interrupted(id.0)))?;
        // Reserve the action number even for older clients. A stale undo must
        // never refer to a different action. No record or held data remains.
        Ok(Action {
            id,
            kind: ActionKind::Purge,
            name: record.name,
            agents: record.agents,
            time: now(),
            state: ActionState::Done,
            decision: None,
            reason: None,
            steps: plan.steps.clone(),
        })
    }
}
