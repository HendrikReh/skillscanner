//! Reads untrusted folders and archives into memory.
//!
//! Links are recorded, never followed. Only regular files are opened. Whatever is not read becomes
//! a [`Gap`], so nothing goes missing without a trace.

use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{self, Cursor, Read},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use sha2::{Digest as _, Sha256};
use skillscanner_api::Gap;

const MAX_FILE_BYTES: u64 = 8 << 20;
const MAX_TOTAL_BYTES: u64 = 256 << 20;
const MAX_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 32;

#[derive(Default)]
pub(crate) struct Tree {
    pub files: Vec<File>,
    pub links: Vec<Link>,
    pub gaps: Vec<Gap>,
    /// Archive entries whose names point outside the archive.
    pub escaping_names: Vec<String>,
    pub bytes: u64,
    pub entries: usize,
}

pub(crate) struct File {
    /// Relative to the item, separated by `/`.
    pub path: String,
    pub data: Vec<u8>,
    pub executable: bool,
}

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
            Err(error) => tree.gap(".", format!("the folder could not be opened: {error}"), 0),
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
        let mut seen = HashSet::new();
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
            if entry.enclosed_name().is_none() {
                tree.escaping_names.push(name.clone());
            }
            if entry.is_dir() {
                continue;
            }
            // Programs disagree about which of two equal names wins.
            if !seen.insert(name.to_lowercase()) {
                tree.gap(&name, "the archive holds this name more than once".into(), 0);
            }
            let limit = MAX_FILE_BYTES.min(MAX_TOTAL_BYTES - tree.bytes);
            let mut data = Vec::new();
            let is_link = entry.is_symlink();
            let executable = entry.unix_mode().is_some_and(|mode| mode & 0o111 != 0);
            match entry.by_ref().take(limit + 1).read_to_end(&mut data) {
                Ok(_) if is_link => {
                    let target = String::from_utf8_lossy(&data).into_owned();
                    let parent = Path::new("/").join(&name).parent().map(Path::to_path_buf);
                    let outside =
                        target.starts_with('/') || depth_below_root(&parent.unwrap_or_default().join(&target)) < 0;
                    let outside = outside.then(|| PathBuf::from(&target));
                    tree.links.push(Link { path: name, target, outside });
                }
                Ok(_) if data.len() as u64 > limit => tree.gap(&name, "too large".into(), 1),
                Ok(_) => tree.push(name, data, executable),
                Err(error) => tree.gap(&name, format!("could not be unpacked: {error}"), 1),
            }
        }
        Ok(tree.sorted())
    }

    /// Lookups rely on the order.
    pub fn sorted(mut self) -> Self {
        self.files.sort_by(|a, b| a.path.cmp(&b.path));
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
            return self.gap(&name, "folders are nested too deeply".into(), 0);
        }
        let mut entries = match fs::read_dir(dir).and_then(|dir| dir.collect::<Result<Vec<_>, _>>()) {
            Ok(entries) => entries,
            Err(error) => return self.gap(&name, format!("could not be opened: {error}"), 0),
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

    fn is_full(&mut self, name: &str, cancel: &AtomicBool) -> bool {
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
        // Every open folder on the way up ends here as well, so report it once.
        if !self.gaps.iter().any(|gap| gap.reason == reason) {
            self.gap(name, reason.into(), 0);
        }
        true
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

    fn push(&mut self, path: String, data: Vec<u8>, executable: bool) {
        self.bytes += data.len() as u64;
        self.files.push(File { path, data, executable });
    }

    pub fn gap(&mut self, path: &str, reason: String, files: usize) {
        self.gaps.push(Gap { path: path.to_owned(), reason, files });
    }

    pub fn file(&self, path: &str) -> Option<&File> {
        self.below(path).first().filter(|file| file.path == path)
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
        for gap in &self.gaps {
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
