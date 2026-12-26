//! Reads untrusted folders and archives into memory.
//!
//! Links are recorded, never followed. Only regular files are opened. Whatever is not read becomes
//! a [`Gap`], so nothing goes missing without a trace.

use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{self, Cursor, Read, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use skillscanner_api::Gap;

pub(crate) const MAX_FILE_BYTES: u64 = 8 << 20;
pub(crate) const MAX_TOTAL_BYTES: u64 = 256 << 20;
pub(crate) const MAX_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 32;

/// Evidence from the verification read of a staged installation. The regular scan hash
/// covers files and links. Counting directory entries also detects new empty folders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WrittenTree {
    hash: String,
    entries: usize,
}

#[derive(Default)]
pub(crate) struct Tree {
    pub files: Vec<File>,
    pub links: Vec<Link>,
    pub gaps: Vec<Gap>,
    /// Set if a limit ended the reading. Then anything may be missing from any part of the tree.
    pub stopped: Option<Gap>,
    /// Names in an archive or repository that point outside of it.
    pub escaping_names: Vec<String>,
    pub bytes: u64,
    entries: usize,
    /// Names in lower case, to find those that would overwrite each other.
    names: HashSet<String>,
}

#[derive(Clone)]
pub(crate) struct File {
    /// Relative to the item, separated by `/`.
    pub path: String,
    /// Shared, because an item can hold other items.
    pub data: Arc<[u8]>,
    pub executable: bool,
}

#[derive(Clone)]
pub(crate) struct Link {
    pub path: String,
    pub target: String,
    /// Set if the link leaves the item.
    pub outside: Option<PathBuf>,
}

impl Tree {
    pub fn from_dir(root: &Path, cancel: &AtomicBool) -> Self {
        let mut tree = Self::default();
        match root.canonicalize() {
            Ok(root) => tree.walk(&root, &root, 0, cancel),
            Err(error) => tree.gap(".", format!("the folder could not be opened: {error}"), 1),
        }
        tree.sorted()
    }

    /// Reads only some files and folders below `root`.
    pub fn from_parts(root: &Path, parts: &[String], cancel: &AtomicBool) -> Self {
        let mut tree = Self::default();
        let Ok(root) = root.canonicalize() else {
            tree.gap(".", "the folder could not be opened".into(), 1);
            return tree;
        };
        for part in parts {
            match root.join(part).canonicalize() {
                Ok(path) if !path.starts_with(&root) => tree.gap(part, "leads to another folder; not read".into(), 1),
                Ok(path) if path.is_dir() => tree.walk(&root, &path, 0, cancel),
                Ok(path) => tree.add(relative(&root, &path), &path),
                Err(error) => tree.gap(part, format!("could not be opened: {error}"), 1),
            }
        }
        tree.sorted()
    }

    /// Reads single files under the names given.
    pub fn from_files(files: impl IntoIterator<Item = (PathBuf, String)>) -> Self {
        let mut tree = Self::default();
        for (path, name) in files {
            tree.add(name, &path);
        }
        tree.sorted()
    }

    pub fn from_zip(path: &Path, cancel: &AtomicBool) -> Result<Self, String> {
        let (data, _) = read_file(path, MAX_TOTAL_BYTES).map_err(|error| error.to_string())?;
        let mut archive = zip::ZipArchive::new(Cursor::new(data)).map_err(|e| e.to_string())?;
        let mut tree = Self::default();
        for index in 0..archive.len() {
            if tree.is_full(".", cancel) {
                break;
            }
            let mut entry = match archive.by_index(index) {
                Ok(entry) => entry,
                Err(error) => {
                    tree.gap(&format!("entry {index}"), format!("could not be read: {error}"), 1);
                    continue;
                }
            };
            let name = String::from_utf8_lossy(entry.name_raw()).replace('\\', "/");
            if entry.is_dir() {
                if entry.enclosed_name().is_none() {
                    tree.escaping_names.push(name);
                }
                continue;
            }
            // Programs disagree about which of two equal names wins.
            if !tree.name(&name) {
                tree.gap(&name, "the archive holds this name more than once".into(), 0);
            }
            let limit = MAX_FILE_BYTES.min(MAX_TOTAL_BYTES - tree.bytes);
            let mut data = Vec::new();
            let is_link = entry.is_symlink();
            let executable = entry.unix_mode().is_some_and(|mode| mode & 0o111 != 0);
            match entry.by_ref().take(limit + 1).read_to_end(&mut data) {
                Ok(_) if is_link => tree.named_link(name, String::from_utf8_lossy(&data).into_owned()),
                Ok(_) if data.len() as u64 > limit => tree.gap(&name, "too large".into(), 1),
                Ok(_) => tree.push(name, data, executable),
                Err(error) => tree.gap(&name, format!("could not be unpacked: {error}"), 1),
            }
        }
        Ok(tree.sorted())
    }

    /// Lookups rely on the order, and equal contents must have equal hashes.
    pub fn sorted(mut self) -> Self {
        self.files.sort_by(|a, b| a.path.cmp(&b.path));
        self.links.sort_by(|a, b| a.path.cmp(&b.path));
        self
    }

    /// All files whose path starts with `prefix`.
    pub fn below(&self, prefix: &str) -> &[File] {
        let rest = &self.files[self.files.partition_point(|file| file.path.as_str() < prefix)..];
        &rest[..rest.partition_point(|file| file.path.starts_with(prefix))]
    }

    fn walk(&mut self, root: &Path, dir: &Path, depth: usize, cancel: &AtomicBool) {
        let name = relative(root, dir);
        if depth > MAX_DEPTH {
            return self.gap(&name, "folders are nested too deeply".into(), 1);
        }
        let mut entries = match fs::read_dir(dir).and_then(|dir| dir.collect::<Result<Vec<_>, _>>()) {
            Ok(entries) => entries,
            Err(error) => return self.gap(&name, format!("could not be opened: {error}"), 1),
        };
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            if self.is_full(&name, cancel) {
                return;
            }
            let path = entry.path();
            let name = relative(root, &path);
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => self.walk(root, &path, depth + 1, cancel),
                Ok(kind) if kind.is_symlink() => self.link(root, name, &path),
                Ok(_) => self.add(name, &path),
                Err(error) => self.gap(&name, error.to_string(), 1),
            }
        }
    }

    pub fn is_full(&mut self, name: &str, cancel: &AtomicBool) -> bool {
        self.entries += 1;
        let reason = if cancel.load(Ordering::Relaxed) {
            "the scan was stopped here"
        } else if self.entries > MAX_ENTRIES {
            "too many files; the rest was not read"
        } else if self.bytes >= MAX_TOTAL_BYTES {
            "too much data; the rest was not read"
        } else {
            return false;
        };
        self.stop(name, reason);
        true
    }

    /// Records why the reading ended early. Only the first reason counts.
    pub fn stop(&mut self, name: &str, reason: &str) {
        self.stopped.get_or_insert_with(|| Gap { path: name.to_owned(), reason: reason.to_owned(), files: 1 });
    }

    /// Checks a name from an archive or repository. Returns false if it is already taken.
    pub fn name(&mut self, name: &str) -> bool {
        if name.starts_with('/') || name.contains('\0') || name.split('/').any(|part| part == "..") {
            self.escaping_names.push(name.to_owned());
        }
        // On a Mac, names that differ only in case are the same.
        self.names.insert(name.to_lowercase())
    }

    /// Adds a link of which only the name of the target is known.
    pub fn named_link(&mut self, path: String, target: String) {
        let outside = leaves(&path, &target).then(|| PathBuf::from(&target));
        self.links.push(Link { path, target, outside });
    }

    /// The part of the tree below `folder`, which is empty or ends with `/`, with the names
    /// relative to it. `keep` receives the full name.
    pub fn part(&self, folder: &str, keep: impl Fn(&str) -> bool) -> Self {
        let inside = |path: &str| path.strip_prefix(folder).filter(|_| keep(path)).map(str::to_owned);
        let mut out = Self { stopped: self.stopped.clone(), ..Self::default() };
        for file in self.below(folder) {
            if let Some(path) = inside(&file.path) {
                out.bytes += file.data.len() as u64;
                out.files.push(File { path, ..file.clone() });
            }
        }
        for link in &self.links {
            let Some(path) = inside(&link.path) else { continue };
            // A link to a neighbour leads nowhere once the part is installed on its own.
            let leaves = link.outside.is_none() && !folder.is_empty() && leaves(&path, &link.target);
            let outside = if leaves { Some(PathBuf::from(&link.target)) } else { link.outside.clone() };
            out.links.push(Link { path, target: link.target.clone(), outside });
        }
        for gap in &self.gaps {
            let is_folder = !folder.is_empty() && gap.path == folder[..folder.len() - 1] && keep(&gap.path);
            let path = if is_folder { Some(".".to_owned()) } else { inside(&gap.path) };
            out.gaps.extend(path.map(|path| Gap { path, ..gap.clone() }));
        }
        out
    }

    /// Whether anything below `folder` is known. It is empty or ends with `/`.
    pub fn has_folder(&self, folder: &str) -> bool {
        folder.is_empty()
            || !self.below(folder).is_empty()
            || self.links.iter().any(|link| link.path.starts_with(folder))
            || self.gaps.iter().any(|gap| gap.path.starts_with(folder) || gap.path == folder[..folder.len() - 1])
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.links.is_empty() && self.gaps.is_empty() && self.escaping_names.is_empty()
    }

    fn link(&mut self, root: &Path, name: String, path: &Path) {
        let target = match fs::read_link(path) {
            Ok(target) => target,
            Err(error) => return self.gap(&name, format!("link could not be read: {error}"), 0),
        };
        let full = path.parent().unwrap_or(root).join(&target);
        let resolved = full.canonicalize().unwrap_or_else(|_| normalise(&full));
        let outside = (!resolved.starts_with(root)).then_some(resolved);
        self.links.push(Link { path: name, target: target.to_string_lossy().into_owned(), outside });
    }

    fn add(&mut self, name: String, path: &Path) {
        match read_file(path, MAX_FILE_BYTES) {
            Ok((data, executable)) => self.push(name, data, executable),
            Err(error) => self.gap(&name, format!("not read: {error}"), 1),
        }
    }

    pub fn push(&mut self, path: String, data: Vec<u8>, executable: bool) {
        self.bytes += data.len() as u64;
        self.files.push(File { path, data: data.into(), executable });
    }

    pub fn gap(&mut self, path: &str, reason: String, files: usize) {
        self.gaps.push(Gap { path: path.to_owned(), reason, files });
    }

    pub fn file(&self, path: &str) -> Option<&File> {
        self.below(path).first().filter(|file| file.path == path)
    }

    /// Whether all of it can be written to a folder.
    ///
    /// # Errors
    /// If anything is missing, or would end up outside the folder.
    pub fn check(&self) -> Result<(), String> {
        if let Some(gap) = self.gaps.iter().chain(&self.stopped).next() {
            return Err(format!("{} was not read: {}.", gap.path, gap.reason));
        }
        // Links are written as they are, so one with a full path would still lead to the source.
        let outside = self.links.iter().find(|link| link.outside.is_some() || leaves(&link.path, &link.target));
        let outside = outside.map(|link| &link.path);
        if let Some(path) = outside.or(self.escaping_names.first()) {
            return Err(format!("{path} leads outside the folder."));
        }
        Ok(())
    }

    /// Writes everything into a new folder, and reads it again to be sure.
    pub fn write(&self, root: &Path) -> Result<WrittenTree, String> {
        self.check()?;
        fs::create_dir_all(root).map_err(|error| format!("{}: {error}.", root.display()))?;
        // An archive can hold a link and also files behind it.
        let place = |path: &str| {
            let mut full = root.to_owned();
            for part in Path::new(path).components() {
                if full != root && fs::symlink_metadata(&full).map_or(true, |found| !found.is_dir()) {
                    fs::create_dir(&full)?;
                }
                let Component::Normal(name) = part else { return Err(io::Error::other("not a valid name")) };
                full.push(name);
            }
            if full == root { Err(io::Error::other("not a valid name")) } else { Ok(full) }
        };
        for File { path, data, executable } in &self.files {
            let write = || -> io::Result<()> {
                let mode = if *executable { 0o755 } else { 0o644 };
                let file = OpenOptions::new().write(true).create_new(true).mode(mode).open(place(path)?);
                file?.write_all(data)
            };
            write().map_err(|error| format!("{path} could not be written: {error}."))?;
        }
        for Link { path, target, .. } in &self.links {
            let link = || std::os::unix::fs::symlink(target, place(path)?);
            link().map_err(|error| format!("{path} could not be written: {error}."))?;
        }
        let written = Self::written(root);
        if written.hash != self.hash() {
            return Err("What was written is not what was checked.".into());
        }
        Ok(written)
    }

    pub fn written(root: &Path) -> WrittenTree {
        let tree = Self::from_dir(root, &AtomicBool::new(false));
        WrittenTree { hash: tree.hash(), entries: tree.entries }
    }

    pub fn hash(&self) -> String {
        let mut hash = Sha256::new();
        let mut field = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        for file in &self.files {
            field(if file.executable { b"program" } else { b"file" });
            field(file.path.as_bytes());
            field(&file.data);
        }
        for link in &self.links {
            field(b"link");
            field(link.path.as_bytes());
            field(link.target.as_bytes());
        }
        for gap in self.gaps.iter().chain(&self.stopped) {
            field(b"gap");
            field(gap.path.as_bytes());
            field(gap.reason.as_bytes());
        }
        hex(&hash.finalize())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Reads a regular file. Refuses links, devices and pipes, and never waits for one.
pub(crate) fn read_file(path: &Path, limit: u64) -> io::Result<(Vec<u8>, bool)> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut data = Vec::new();
    // Not `metadata.len()`: the file may grow while it is read.
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other(format!("larger than {} MB", limit >> 20)));
    }
    Ok((data, metadata.mode() & 0o111 != 0))
}

fn relative(root: &Path, path: &Path) -> String {
    let path = path.strip_prefix(root).unwrap_or(path).to_string_lossy();
    if path.is_empty() { ".".into() } else { path.into_owned() }
}

/// Resolves `..` by name only, for paths that do not exist.
pub(crate) fn normalise(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => drop(out.pop()),
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}

/// Whether a link leaves the root, judged by names alone.
fn leaves(path: &str, target: &str) -> bool {
    let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
    target.starts_with('/') || turns_back(target) || depth_below_root(&Path::new(folder).join(target)) < 0
}

/// `a/..` is only the present folder if `a` is not a link itself.
fn turns_back(target: &str) -> bool {
    target.split('/').skip_while(|part| ["..", ".", ""].contains(part)).any(|part| part == "..")
}

/// Negative if the path climbs above its root on the way.
fn depth_below_root(path: &Path) -> i32 {
    let mut depth = 0;
    for part in path.components() {
        match part {
            Component::ParentDir => depth -= 1,
            Component::Normal(_) => depth += 1,
            _ => {}
        }
        if depth < 0 {
            return depth;
        }
    }
    depth
}
