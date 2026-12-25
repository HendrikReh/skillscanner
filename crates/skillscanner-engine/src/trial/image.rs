//! The guest system: a Linux kernel and a file system, made from a fixed list of Debian packages.
//!
//! A package is only opened after its sum was right. None of its scripts ever runs, and nothing is
//! written to separate files: the result is one archive that the kernel unpacks into memory.

use std::{
    collections::BTreeMap,
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use liblzma::read::XzDecoder;
use sha2::{Digest as _, Sha256};
use skillscanner_api::Machine;

use crate::{online::Online, store::private_folder, tree::hex};

/// Written by `guest/pin.py`.
const PACKAGES: &str = include_str!("../../guest/packages.txt");
/// The same packages always give the same files. After a change of the list or of this file, the test
/// `the_system_is_the_expected_one` shows the new sums.
const KERNEL_SUM: &str = "be89d978265aed1d56dc97edb5b42d3a452e6bb3a474ec386b0e3eb76ea4a448";
const SYSTEM_SUM: &str = "bbd114fc34ce280f493008d86cae4aed87215b0464767bda2b204083d3f2338a";
/// The second one keeps every version, but is slow.
const MIRRORS: [&str; 2] =
    ["https://deb.debian.org/debian/", "https://snapshot.debian.org/archive/debian/20261121T120000Z/"];
/// To tell the user where the files come from.
pub(crate) const SOURCE: &str = "deb.debian.org and snapshot.debian.org";
const KERNEL: &str = "kernel";
const SYSTEM: &str = "system";

/// Drivers that the trial needs. The kernel has 3,000 others.
const MODULES: [&str; 14] = [
    "vsock",
    "vmw_vsock_virtio_transport_common",
    "vmw_vsock_virtio_transport",
    "virtio-rng",
    "nfnetlink",
    "libcrc32c",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nf_nat",
    "nf_tables",
    "nft_chain_nat",
    "nft_redir",
    "nft_nat",
];

/// Nobody reads these in a trial.
const LEFT_OUT: [&str; 11] = [
    "boot/",
    "etc/",
    "usr/lib/linux-image-",
    "usr/share/bash-completion/",
    "usr/share/bug/",
    "usr/share/doc/",
    "usr/share/info/",
    "usr/share/lintian/",
    "usr/share/locale/",
    "usr/share/man/",
    "var/",
];

pub(crate) struct Package {
    sum: &'static str,
    size: usize,
    path: &'static str,
}

fn packages() -> impl Iterator<Item = Package> {
    PACKAGES.lines().filter(|line| !line.starts_with('#')).map(|line| {
        let mut fields = line.split(' ');
        let mut next = || fields.next().expect("a sum, a size and a path");
        let (sum, size, path) = (next(), next(), next());
        Package { sum, size: size.parse().expect("a number"), path }
    })
}

/// Where the guest system is kept.
pub(crate) struct Image {
    folder: PathBuf,
}

impl Image {
    /// `data`: Skillscanner's own folder.
    pub fn at(data: &Path) -> Self {
        Self { folder: data.join("vm") }
    }

    /// For the lock and for the copies of a running trial.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    pub fn state(&self) -> Machine {
        if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            return Machine::Unsupported { reason: "Trials need a Mac with an Apple processor.".into() };
        }
        if [KERNEL, SYSTEM].iter().all(|name| self.folder.join(name).is_file()) {
            return Machine::Ready;
        }
        let (files, bytes) =
            packages().fold((0, 0), |(files, bytes), package| (files + 1, bytes + package.size as u64));
        Machine::Missing { files, bytes, from: SOURCE.into() }
    }

    /// So that only one trial runs, and nobody removes the system under it.
    pub fn lock(&self) -> Result<File, String> {
        let text = |error: io::Error| error.to_string();
        private_folder(&self.folder).map_err(|error| format!("{} {error}", self.folder.display()))?;
        let file = File::options().create(true).truncate(false).write(true).open(self.folder.join("lock"));
        let file = file.map_err(text)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => {
                Err("Another trial or download is running. Only one can run at a time.".into())
            }
            Err(TryLockError::Error(error)) => Err(text(error)),
        }
    }

    pub fn remove(&self) -> Result<(), String> {
        if !self.folder.exists() {
            return Ok(());
        }
        let _lock = self.lock()?;
        match fs::remove_dir_all(&self.folder) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.to_string()),
            _ => Ok(()),
        }
    }

    /// Downloads what is missing and builds the system. `online` is the permission to do so.
    pub fn prepare(&self, online: &Online, progress: impl Fn(u64), cancel: &AtomicBool) -> Result<(), String> {
        let text = |error: io::Error| error.to_string();
        let _lock = self.lock()?;
        // An interrupted download goes on where it stopped.
        let folder = self.folder.join("packages");
        private_folder(&folder).map_err(text)?;
        let mut done = 0;
        for package in packages() {
            let file = folder.join(package.sum);
            if !fs::read(&file).is_ok_and(|data| is(&data, package.sum)) {
                let data = package.fetch(online, cancel)?;
                fs::write(&file, data).map_err(text)?;
            }
            done += package.size as u64;
            progress(done);
        }
        let read = |package: &Package| fs::read(folder.join(package.sum)).map_err(text);
        let (kernel, system) = build(read, cancel)?;
        let sums = [&kernel, &system].map(|data| hex(&Sha256::digest(data)));
        if sums != [KERNEL_SUM, SYSTEM_SUM] {
            return Err("the system is not the expected one, so this version of Skillscanner has an error".into());
        }
        for (name, data) in [(KERNEL, kernel), (SYSTEM, system)] {
            let part = self.folder.join(format!("{name}.part"));
            fs::write(&part, data).and_then(|()| fs::rename(&part, self.folder.join(name))).map_err(text)?;
        }
        fs::remove_dir_all(&folder).map_err(text)
    }

    /// Copies both files into `folder` and checks the copies. `more` is added to the system.
    pub fn copy_to(&self, folder: &Path, more: &Files) -> Result<(PathBuf, PathBuf), String> {
        for (name, sum) in [(KERNEL, KERNEL_SUM), (SYSTEM, SYSTEM_SUM)] {
            let copy = folder.join(name);
            // On a Mac, this shares the blocks and takes no time.
            fs::copy(self.folder.join(name), &copy).map_err(|error| error.to_string())?;
            if sum_of(&copy).map_err(|error| error.to_string())? != sum {
                return Err("the Linux system on the disk was changed. Remove it with `skillscanner vm remove`".into());
            }
        }
        let system = folder.join(SYSTEM);
        let mut archive = Vec::new();
        more.write(&mut archive);
        let add = || fs::OpenOptions::new().append(true).open(&system)?.write_all(&archive);
        add().map_err(|error| error.to_string())?;
        Ok((folder.join(KERNEL), system))
    }
}

fn sum_of(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let (mut hash, mut buffer) = (Sha256::new(), vec![0; 1 << 20]);
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hex(&hash.finalize())),
            size => hash.update(&buffer[..size]),
        }
    }
}

fn is(data: &[u8], sum: &str) -> bool {
    hex(&Sha256::digest(data)) == sum
}

impl Package {
    fn fetch(&self, online: &Online, cancel: &AtomicBool) -> Result<Vec<u8>, String> {
        let mut problem = String::new();
        for mirror in MIRRORS {
            if cancel.load(Ordering::Relaxed) {
                return Err("it was stopped".into());
            }
            match online.download(&format!("{mirror}{}", self.path), self.size, cancel) {
                Ok(data) if is(&data, self.sum) => return Ok(data),
                Ok(_) => problem = format!("{mirror} sent another file than expected"),
                Err(error) => problem = error,
            }
        }
        let name = self.path.rsplit('/').next().unwrap_or_default();
        Err(format!("{name} could not be downloaded: {problem}"))
    }
}

/// Returns the kernel and the archive with all files.
fn build(
    read: impl Fn(&Package) -> Result<Vec<u8>, String>,
    cancel: &AtomicBool,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut files = Files::default();
    let mut kernel = Vec::new();
    for package in packages() {
        if cancel.load(Ordering::Relaxed) {
            return Err("it was stopped".into());
        }
        let explain = |error: io::Error| format!("{} cannot be read: {error}", package.path);
        let package = read(&package)?;
        let data = member(&package, "data.tar.xz").ok_or("a package has an unknown format")?;
        let mut archive = tar::Archive::new(XzDecoder::new(data));
        for entry in archive.entries().map_err(explain)? {
            let mut entry = entry.map_err(explain)?;
            let path = String::from_utf8_lossy(&entry.path_bytes()).trim_start_matches("./").to_owned();
            let kind = entry.header().entry_type();
            if path.starts_with("boot/vmlinuz-") {
                entry.read_to_end(&mut kernel).map_err(explain)?;
            }
            let Some(path) = place(&path).filter(|_| !kind.is_dir()) else { continue };
            let target = entry.link_name_bytes().map(|target| String::from_utf8_lossy(&target).into_owned());
            let node = match target {
                Some(target) if kind.is_symlink() => Node::Link(target),
                // Another name for a file that came before.
                Some(target) => match place(target.trim_start_matches("./")).and_then(|path| files.0.get(&path)) {
                    Some(node) => node.clone(),
                    None => continue,
                },
                None => {
                    let mut data = Vec::new();
                    entry.read_to_end(&mut data).map_err(explain)?;
                    // The kernel can only unpack drivers itself if it was told to.
                    let is_driver = path.ends_with(".ko.xz");
                    if is_driver {
                        let packed = std::mem::take(&mut data);
                        XzDecoder::new(&packed[..]).read_to_end(&mut data).map_err(explain)?;
                    }
                    // Without the bits that let a program become another user.
                    Node::File(data, entry.header().mode().map_err(explain)? & 0o755)
                }
            };
            files.0.insert(path.trim_end_matches(".xz").to_owned(), node);
        }
    }
    for (link, target) in [("bin", "usr/bin"), ("sbin", "usr/sbin"), ("lib", "usr/lib")] {
        files.0.insert(link.into(), Node::Link(target.into()));
    }
    let mut system = Vec::new();
    files.write(&mut system);
    Ok((kernel, system))
}

/// Where a file of a package goes, or `None` if it is left out.
fn place(path: &str) -> Option<String> {
    let first = path.split('/').next().unwrap_or_default();
    let path = if ["bin", "sbin", "lib"].contains(&first) { format!("usr/{path}") } else { path.to_owned() };
    if LEFT_OUT.iter().any(|folder| path.starts_with(folder)) || path.split('/').any(|part| part == "..") {
        return None;
    }
    if path.starts_with("usr/lib/modules/") {
        let name = path.rsplit('/').next()?.strip_suffix(".ko.xz")?;
        // Without the version, so that nobody has to know it.
        return MODULES.contains(&name).then(|| format!("usr/lib/drivers/{name}.ko.xz"));
    }
    Some(path)
}

/// A file in an `ar` archive, which is what a Debian package is.
fn member<'a>(archive: &'a [u8], wanted: &str) -> Option<&'a [u8]> {
    let mut rest = archive.strip_prefix(b"!<arch>\n")?;
    while rest.len() > 60 {
        let (header, data) = rest.split_at(60);
        let field = |range: std::ops::Range<usize>| std::str::from_utf8(&header[range]).ok().map(str::trim);
        let size: usize = field(48..58)?.parse().ok()?;
        if field(0..16)?.trim_end_matches('/') == wanted {
            return data.get(..size);
        }
        rest = data.get(size + size % 2..)?;
    }
    None
}

#[derive(Clone)]
pub(crate) enum Node {
    /// Content and rights.
    File(Vec<u8>, u32),
    Link(String),
}

/// Files of the guest, by their path without a leading `/`. They all belong to root.
#[derive(Default)]
pub(crate) struct Files(pub BTreeMap<String, Node>);

impl Files {
    pub fn add(&mut self, path: &str, data: impl Into<Vec<u8>>, rights: u32) {
        self.0.insert(path.into(), Node::File(data.into(), rights));
    }

    /// Writes the archive that a Linux kernel understands ("newc").
    fn write(&self, out: &mut Vec<u8>) {
        let mut number = 0;
        let mut known = std::collections::BTreeSet::new();
        let mut entry = |out: &mut Vec<u8>, path: &str, mode: u32, data: &[u8]| {
            number += 1;
            let (size, name) = (data.len(), path.len() + 1);
            // Number, rights, owner, group, links, time, size, four device numbers, name, sum.
            let fields = [number, mode as usize, 0, 0, 1, 0, size, 0, 0, 0, 0, name, 0];
            out.extend(b"070701");
            fields.iter().for_each(|field| out.extend(format!("{field:08x}").bytes()));
            out.extend(path.bytes().chain([0]));
            out.resize(out.len().next_multiple_of(4), 0);
            out.extend(data);
            out.resize(out.len().next_multiple_of(4), 0);
        };
        for (path, node) in &self.0 {
            for (end, _) in path.match_indices('/') {
                if known.insert(&path[..end]) {
                    entry(out, &path[..end], 0o040_755, &[]);
                }
            }
            match node {
                Node::File(data, rights) => entry(out, path, 0o100_000 | rights, data),
                Node::Link(target) => entry(out, path, 0o120_777, target.as_bytes()),
            }
        }
        entry(out, "TRAILER!!!", 0, &[]);
        // Archives that follow must begin at such a place.
        out.resize(out.len().next_multiple_of(512), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_complete() {
        let all: Vec<_> = packages().collect();
        assert!(all.len() > 100 && all.iter().all(|package| package.sum.len() == 64 && package.size > 0));
        assert!(all.iter().all(|package| package.path.starts_with("pool/main/")));
    }

    #[test]
    fn files_go_where_the_guest_expects_them() {
        assert_eq!(place("lib/x.so").as_deref(), Some("usr/lib/x.so"));
        assert_eq!(place("usr/share/doc/x"), None);
        assert_eq!(place("usr/../../x"), None);
        assert_eq!(
            place("usr/lib/modules/6.1/kernel/net/vmw_vsock/vsock.ko.xz").as_deref(),
            Some("usr/lib/drivers/vsock.ko.xz")
        );
        assert_eq!(place("usr/lib/modules/6.1/kernel/net/other.ko.xz"), None);
    }

    #[test]
    fn packages_are_archives() {
        let mut archive = b"!<arch>\n".to_vec();
        for (name, data) in [("debian-binary", "2.0"), ("data.tar.xz", "abc")] {
            archive.extend(format!("{name:<16}{:<32}{:<10}`\n{data}\n", "", data.len()).bytes());
        }
        assert_eq!(member(&archive, "data.tar.xz"), Some(&b"abc"[..]));
        assert_eq!(member(&archive, "control.tar.xz"), None);
        assert_eq!(member(&archive[..70], "data.tar.xz"), None);
        assert_eq!(member(b"something else", "data.tar.xz"), None);
    }

    /// Needs a folder with the packages, each under its sum:
    /// `SKILLSCANNER_PACKAGES=folder cargo test -p skillscanner-engine the_system_is -- --ignored`
    #[test]
    #[ignore = "needs 105 MB of packages"]
    fn the_system_is_the_expected_one() {
        let folder = PathBuf::from(std::env::var_os("SKILLSCANNER_PACKAGES").unwrap());
        let read = |package: &Package| {
            let data = fs::read(folder.join(package.sum)).unwrap();
            assert!(is(&data, package.sum));
            Ok(data)
        };
        let (kernel, system) = build(read, &AtomicBool::new(false)).unwrap();
        if let Some(out) = std::env::var_os("SKILLSCANNER_IMAGE") {
            fs::write(Path::new(&out).join(KERNEL), &kernel).unwrap();
            fs::write(Path::new(&out).join(SYSTEM), &system).unwrap();
        }
        let sums = [&kernel, &system].map(|data| hex(&Sha256::digest(data)));
        assert_eq!(sums, [KERNEL_SUM, SYSTEM_SUM]);
    }
}
