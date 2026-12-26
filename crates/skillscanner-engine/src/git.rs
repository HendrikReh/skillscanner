//! Reads git repositories without checking them out.
//!
//! The commit is fetched into an empty repository in a private temporary folder, and files are read
//! from git's own storage. So no name, link or filter from the repository ever takes effect on the
//! disk. Git speaks only HTTPS. Only a separate, explicitly authorised credential lookup
//! can read the user's Git settings. The transport always runs with isolated configuration.

use std::{
    env,
    ffi::OsStr,
    fs::{self, File},
    io::{self, BufRead as _, BufReader, Read, Write as _},
    ops::ControlFlow::{self, Break, Continue},
    os::unix::{fs::PermissionsExt as _, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use rustix::process::{Pid, Signal, kill_process_group};
use skillscanner_api::{Error, RemoteSource, ResolvedSource, visible};
use tempfile::TempDir;

use crate::{
    online::Online,
    tree::{MAX_ENTRIES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, Tree},
};

const MAX_TIME: Duration = Duration::from_secs(180);
const MAX_DOWNLOAD: u64 = 512 << 20;
const MAX_LINK_BYTES: u64 = 4096;
/// Tests and the screenshots of the app read repositories from the disk.
const CAN_READ_DISK: bool = cfg!(any(test, feature = "local-git"));
const PROTOCOLS: &str = if CAN_READ_DISK { "https:file" } else { "https" };

/// What a network that needs a proxy or its own certificates sets. Nothing else is passed on.
const PASSED_ON: [&str; 9] = [
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GIT_SSL_CAINFO",
];

const SETTINGS: [&str; 10] = [
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    // Larger files are not kept in memory.
    "core.bigFileThreshold=8m",
    "credential.helper=",
    "core.askPass=",
    "fetch.recurseSubmodules=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "http.lowSpeedLimit=1000",
    "http.lowSpeedTime=30",
];

/// One commit of a repository, in a temporary folder that is deleted at the end.
pub(crate) struct Repository {
    git: Git,
    pub source: ResolvedSource,
}

struct Git {
    program: PathBuf,
    dir: TempDir,
    until: Instant,
}

/// Why a git command did not finish.
enum Stop {
    Cancelled,
    TooLong,
    TooLarge,
    Private,
    /// What git said.
    Failed(String),
}

impl Repository {
    /// Asks the server which commit is meant, without downloading it.
    pub fn resolve(_: &Online, source: &RemoteSource, cancel: &AtomicBool) -> Result<ResolvedSource, Error> {
        let source = checked(source)?;
        Git::new()?.resolve(source, cancel)
    }

    /// Downloads one commit, without its history.
    pub fn fetch(_: &Online, source: &RemoteSource, cancel: &AtomicBool) -> Result<Self, Error> {
        let source = checked(source)?;
        let approved = source.git_auth_host.is_some();
        let git = Git::new()?;
        let source = git.resolve(source, cancel)?;
        let format = if source.commit.len() == 64 { "sha256" } else { "sha1" };
        let explain = |stop| explain(stop, &source);
        git.run(&["init", "--quiet", "--bare", "--template=", "--object-format", format, "."], cancel, read_all)
            .map_err(explain)?;
        // A filtered fetch records a promisor remote even when given a URL. With lazy
        // fetching disabled, older Git aborts cat-file at the first missing blob.
        // Restore the bare repository's initial config (including its object format)
        // so missing blobs are reported individually and reads stay local.
        let config = git.dir.path().join("repository/config");
        let config_error = |error| Error::Internal(format!("temporary git configuration: {error}"));
        let initial = fs::read(&config).map_err(config_error)?;
        let filter = format!("--filter=blob:limit={}", MAX_FILE_BYTES + 1);
        #[rustfmt::skip]
        let fetch = [
            "fetch", "--quiet", "--depth=1", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
            "--no-auto-maintenance", &filter, &source.url, &source.commit,
        ];
        git.remote(&fetch, approved.then_some(&source.url), cancel).map_err(explain)?;
        fs::write(config, initial).map_err(config_error)?;
        let kind = git.run(&["cat-file", "-t", &source.commit], cancel, read_all).map_err(explain)?;
        if kind.trim_ascii() != b"commit" {
            return Err(Error::InvalidRequest(format!("{} is not a commit.", source.commit)));
        }
        Ok(Self { git, source })
    }

    /// Reads the files below the given folders, or all files if there are none.
    pub fn tree(&self, folders: &[&str], cancel: &AtomicBool) -> Tree {
        let mut tree = Tree::default();
        let mut entries = Vec::new();
        let mut list = vec!["ls-tree", "-r", "-z", "--full-tree", &self.source.commit, "--"];
        list.extend(folders);
        let listed = self.git.run(&list, cancel, |_, out| {
            for name in BufReader::new(out).split(0) {
                // `mode type id<tab>path`
                let Some((entry, path)) = name.as_ref().ok().and_then(|line| {
                    let tab = line.iter().position(|byte| *byte == b'\t')?;
                    let mut fields = std::str::from_utf8(&line[..tab]).ok()?.split(' ');
                    let (mode, _, id) = (fields.next()?, fields.next()?, fields.next()?);
                    Some(((mode.to_owned(), id.to_owned()), String::from_utf8_lossy(&line[tab + 1..]).into_owned()))
                }) else {
                    tree.stop(".", "git gave an unexpected answer");
                    return Break(());
                };
                if entries.len() == MAX_ENTRIES {
                    tree.stop(&path, "too many files; the rest was not read");
                    return Break(());
                }
                entries.push((entry, path));
            }
            Continue(())
        });
        if let Err(stop) = listed {
            tree.stop(".", unfinished(&stop));
        }
        let read = self.git.run(&["cat-file", "--batch"], cancel, |mut to, from| {
            let mut from = BufReader::new(from);
            for ((mode, id), path) in entries {
                if tree.is_full(&path, cancel) {
                    return Break(Ok(()));
                }
                if let Err(error) = object(&mut tree, &mut to, &mut from, &mode, &id, path) {
                    return Break(Err(error));
                }
            }
            Continue(Ok(()))
        });
        match read {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tree.stop(".", &format!("could not be read: {error}")),
            Err(stop) => tree.stop(".", unfinished(&stop)),
        }
        tree.sorted()
    }
}

/// Reads one entry of a folder in the repository.
fn object(
    tree: &mut Tree,
    to: &mut ChildStdin,
    from: &mut BufReader<ChildStdout>,
    mode: &str,
    id: &str,
    path: String,
) -> io::Result<()> {
    if mode == "160000" {
        tree.gap(&path, "another repository (a submodule), not downloaded".into(), 0);
        return Ok(());
    }
    writeln!(to, "{id}")?;
    to.flush()?;
    let mut header = String::new();
    from.by_ref().take(200).read_line(&mut header)?;
    // `id type size`, or `id missing`
    let Some(size) = header.split_whitespace().nth(2).and_then(|size| size.parse::<u64>().ok()) else {
        if header.trim_end().ends_with(" missing") {
            tree.gap(&path, format!("larger than {} MB, not downloaded", MAX_FILE_BYTES >> 20), 1);
            return Ok(());
        }
        return Err(io::Error::other("unexpected answer from git"));
    };
    let is_link = mode == "120000";
    let limit = if is_link { MAX_LINK_BYTES } else { MAX_FILE_BYTES.min(MAX_TOTAL_BYTES - tree.bytes) };
    let mut data = Vec::new();
    // A line break follows the contents.
    if size > limit {
        io::copy(&mut from.by_ref().take(size + 1), &mut io::sink())?;
    } else {
        from.by_ref().take(size).read_to_end(&mut data)?;
        from.by_ref().take(1).read_to_end(&mut Vec::new())?;
        if data.len() as u64 != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    if !tree.name(&path) {
        tree.gap(&path, "the repository holds this name more than once".into(), 0);
    }
    if size > limit {
        tree.gap(&path, "too large".into(), 1);
    } else if is_link {
        tree.named_link(path, String::from_utf8_lossy(&data).into_owned());
    } else if data.starts_with(b"version https://git-lfs.github.com/spec/") && size < 1024 {
        tree.gap(&path, "stored outside the repository (Git LFS), not downloaded".into(), 1);
    } else {
        tree.push(path, data, mode == "100755");
    }
    Ok(())
}

/// Lets the screenshots of the app show a made-up address for a repository on the disk.
fn example_host() -> Vec<String> {
    let root = env::var("SKILLSCANNER_EXAMPLES").ok().filter(|_| CAN_READ_DISK);
    let setting = |root| format!("url.file://{root}/.insteadOf=https://git.example.com/");
    root.map(|root| vec!["-c".into(), setting(root)]).unwrap_or_default()
}

impl Git {
    fn new() -> Result<Self, Error> {
        let internal = |error: io::Error| Error::Internal(format!("no temporary folder: {error}"));
        // Relative entries would let the current folder decide which program runs.
        let program = env::split_paths(&env::var_os("PATH").unwrap_or_else(|| "/usr/bin".into()))
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("git"))
            .find(|path| path.is_file())
            .ok_or_else(|| Error::InvalidRequest("git is not installed. Run: xcode-select --install".into()))?;
        let dir = tempfile::Builder::new()
            .prefix("skillscanner-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(internal)?;
        for name in ["home", "repository"] {
            fs::create_dir(dir.path().join(name)).map_err(internal)?;
        }
        Ok(Self { program, dir, until: Instant::now() + MAX_TIME })
    }

    /// Runs git and lets `talk` use its input and output. `Break` means that the rest is not needed.
    fn run<T>(
        &self,
        args: &[&str],
        cancel: &AtomicBool,
        talk: impl FnOnce(ChildStdin, ChildStdout) -> ControlFlow<T, T>,
    ) -> Result<T, Stop> {
        self.run_with(args, None, cancel, talk)
    }

    /// Only ls-remote and fetch may opt in. Local object reads never receive a helper.
    fn remote(&self, args: &[&str], approved: Option<&str>, cancel: &AtomicBool) -> Result<Vec<u8>, Stop> {
        self.run_with(args, approved, cancel, read_all)
    }

    fn run_with<T>(
        &self,
        args: &[&str],
        approved: Option<&str>,
        cancel: &AtomicBool,
        talk: impl FnOnce(ChildStdin, ChildStdout) -> ControlFlow<T, T>,
    ) -> Result<T, Stop> {
        let failed = |error: io::Error| Stop::Failed(error.to_string());
        let errors = self.dir.path().join("errors");
        let passed_on = PASSED_ON.iter().filter_map(|name| Some((name, env::var_os(name)?)));
        let mut command = Command::new(&self.program);
        command
            .args(SETTINGS.iter().flat_map(|setting| ["-c", setting]))
            .current_dir(self.dir.path().join("repository"))
            .env_clear()
            .envs(passed_on)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.dir.path().join("home"))
            .env("LC_ALL", "C")
            // Without this, git would look for a repository in the folders above.
            .env("GIT_DIR", ".")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", PROTOCOLS)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0);
        if let Some(url) = approved {
            let home = env::home_dir().filter(|p| p.is_absolute()).ok_or(Stop::Private)?;
            self.authorize(&mut command, url, &home)?;
            // Even a server or helper that echoes a secret must not put it in a report or on disk.
            command.stderr(Stdio::null());
        } else {
            command.args(example_host()).stderr(File::create(&errors).map_err(failed)?);
        }
        let mut child = command.args(args).spawn().map_err(failed)?;
        let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
            unreachable!("both are piped");
        };
        let is_enough = AtomicBool::new(false);
        let (out, end) = thread::scope(|scope| {
            let watch = scope.spawn(|| self.watch(child, &is_enough, cancel));
            let out = talk(to, from);
            is_enough.store(out.is_break(), Ordering::Relaxed);
            (out, watch.join().expect("the watch thread does not panic"))
        });
        match (out, end) {
            (Break(out), _) => Ok(out),
            (_, Err(stop)) => Err(stop),
            (Continue(out), Ok(status)) if status.success() => Ok(out),
            (_, Ok(_)) if approved.is_some() => Err(Stop::Private),
            (_, Ok(status)) => {
                let mut text = Vec::new();
                let _ = File::open(errors).and_then(|file| file.take(4096).read_to_end(&mut text));
                let text = String::from_utf8_lossy(&text);
                let lines = || text.lines().filter(|line| !line.trim().is_empty());
                let line = lines().find(|line| line.starts_with("fatal: ")).or_else(|| lines().next_back());
                Err(Stop::Failed(line.map_or_else(|| format!("git ended with {status}"), str::to_owned)))
            }
        }
    }

    /// The helper is constant shell code. All user data travels as separate environment
    /// values and the login stays on the credential protocol pipes between Git processes.
    fn authorize(&self, command: &mut Command, url: &str, home: &Path) -> Result<(), Stop> {
        let (host, path) = url.strip_prefix("https://").and_then(|u| u.split_once('/')).ok_or(Stop::Private)?;
        const HELPER: &str = concat!("credential.helper=!", include_str!("git_login.sh"), "\nlogin");
        command
            .args(["-c", "http.followRedirects=false", "-c", "credential.useHttpPath=true", "-c", HELPER])
            .env("GIT_ALLOW_PROTOCOL", "https")
            .env("SKILLSCANNER_LOGIN_HOST", host)
            .env("SKILLSCANNER_LOGIN_PATH", path)
            .env("SKILLSCANNER_LOGIN_HOME", home)
            .env("SKILLSCANNER_LOGIN_GIT", &self.program);
        Ok(())
    }

    /// Waits for git, and stops it at the first limit it reaches.
    fn watch(&self, mut child: Child, is_enough: &AtomicBool, cancel: &AtomicBool) -> Result<ExitStatus, Stop> {
        let group = Pid::from_child(&child);
        loop {
            let stop = match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Err(error) => Some(Stop::Failed(error.to_string())),
                _ if cancel.load(Ordering::Relaxed) || is_enough.load(Ordering::Relaxed) => Some(Stop::Cancelled),
                _ if Instant::now() > self.until => Some(Stop::TooLong),
                _ if size(self.dir.path()) > MAX_DOWNLOAD => Some(Stop::TooLarge),
                _ => None,
            };
            if let Some(stop) = stop {
                // It may have ended by itself just now.
                let _ = kill_process_group(group, Signal::KILL);
                let _ = child.wait();
                return Err(stop);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn resolve(&self, source: RemoteSource, cancel: &AtomicBool) -> Result<ResolvedSource, Error> {
        let RemoteSource { url, reference, path, git_auth_host } = source;
        let mut out = ResolvedSource { url, reference, commit: String::new(), path };
        if let Some(commit) = out.reference.as_deref().filter(|name| is_commit(name)) {
            out.commit = commit.to_lowercase();
            return Ok(out);
        }
        let wanted: Vec<String> = match out.reference.as_deref() {
            None => vec!["HEAD".into()],
            Some(name) if name.starts_with("refs/") => vec![name.into()],
            Some(name) => vec![format!("refs/heads/{name}"), format!("refs/tags/{name}")],
        };
        let peeled: Vec<String> = wanted.iter().map(|name| format!("{name}^{{}}")).collect();
        let mut args = vec!["ls-remote", "--quiet", &out.url];
        args.extend(wanted.iter().chain(&peeled).map(String::as_str));
        let answer = self
            .remote(&args, git_auth_host.as_ref().map(|_| out.url.as_str()), cancel)
            .map_err(|stop| explain(stop, &out))?;
        let answer = String::from_utf8_lossy(&answer);
        let commit = |wanted: &str| {
            // The server may return other names that end in the same way.
            let id = answer.lines().filter_map(|line| line.split_once('\t')).find(|(_, name)| *name == wanted)?.0;
            is_commit(id).then(|| id.to_owned())
        };
        // A tag can be an object of its own, which then names the commit.
        let mut commits = wanted.iter().zip(&peeled).filter_map(|(name, peeled)| commit(peeled).or(commit(name)));
        out.commit = match (commits.next(), commits.next(), &out.reference) {
            (Some(commit), None, _) => commit,
            (Some(a), Some(b), _) if a == b => a,
            (Some(_), Some(_), Some(name)) => {
                return Err(Error::InvalidRequest(format!(
                    "{name} is both a branch and a tag. Write refs/heads/{name} or refs/tags/{name}."
                )));
            }
            (_, _, Some(name)) => {
                let short = name.len() >= 7 && name.bytes().all(|byte| byte.is_ascii_hexdigit());
                let hint = if short { " A commit needs its full ID." } else { "" };
                return Err(Error::InvalidRequest(format!("{} has no branch or tag named {name}.{hint}", out.url)));
            }
            (_, _, None) => return Err(Error::InvalidRequest(format!("{} is empty.", out.url))),
        };
        Ok(out)
    }
}

fn read_all(_: ChildStdin, out: ChildStdout) -> ControlFlow<Vec<u8>, Vec<u8>> {
    const LIMIT: u64 = 1 << 20;
    let mut data = Vec::new();
    match out.take(LIMIT).read_to_end(&mut data) {
        Ok(length) if length as u64 == LIMIT => Break(data),
        _ => Continue(data),
    }
}

pub(crate) fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The space that a folder takes up. Files that vanish meanwhile do not count.
fn size(dir: &Path) -> u64 {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries.fold(0, |sum, entry| match entry.metadata() {
        Ok(metadata) if metadata.is_dir() => sum + size(&entry.path()),
        Ok(metadata) => sum + metadata.len(),
        Err(_) => sum,
    })
}

fn unfinished(stop: &Stop) -> &'static str {
    match stop {
        Stop::Cancelled => "the scan was stopped here",
        Stop::TooLong => "it took too long; the rest was not read",
        Stop::TooLarge => "too much data; the rest was not read",
        Stop::Private | Stop::Failed(_) => "git could not read it",
    }
}

fn explain(stop: Stop, source: &ResolvedSource) -> Error {
    let url = &source.url;
    Error::Network(match stop {
        Stop::Cancelled => "The scan was cancelled.".into(),
        Stop::TooLong => format!("{url} took longer than {} minutes.", MAX_TIME.as_secs() / 60),
        Stop::TooLarge => format!("{url} is larger than {} MB.", MAX_DOWNLOAD >> 20),
        Stop::Private => format!(
            "Git could not read {url}. Check the saved Git login, repository address and access. \
             Private requests cannot follow redirects."
        ),
        Stop::Failed(error) if error.contains("could not read Username") || error.contains("Authentication failed") => {
            format!(
                "{url} does not exist or is private. No saved Git login was allowed. \
                 For a private repository, enter the exact host in the app or use --git-auth-host HOST."
            )
        }
        Stop::Failed(error) if error.contains("not our ref") || error.contains("unadvertised object") => {
            format!("{url} has no commit {}.", source.commit)
        }
        Stop::Failed(error) => {
            let error: String = visible(error.trim_start_matches("fatal: ")).chars().take(300).collect();
            format!("git could not read {url}: {error}")
        }
    })
}

/// Require the exact HTTPS authority, including any explicit port. Refuse ambiguous
/// numeric hosts, encoded delimiters and paths that could differ between Git and a helper.
fn private_address(host: &str, repository: &str, consent: &str) -> bool {
    if !host.eq_ignore_ascii_case(consent) {
        return false;
    }
    crate::online::canonical_https_authority(host)
        && repository.split('/').all(|part| {
            !matches!(part, "." | "..") && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
        })
}

/// Checks what the user or a marketplace wrote before git sees it.
pub(crate) fn checked(source: &RemoteSource) -> Result<RemoteSource, Error> {
    let invalid = |message: String| Err(Error::InvalidRequest(message));
    let bad_address = || invalid("Enter an HTTPS address for a Git repository without a query or fragment.".into());
    let url = source.url.trim();
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let is_test = CAN_READ_DISK && scheme == "file";
    if !scheme.eq_ignore_ascii_case("https") && !is_test || url.starts_with("git@") {
        return invalid("Only HTTPS repository addresses are supported.".into());
    }
    let (host, repository) = rest.split_once('/').unwrap_or((rest, ""));
    if host.contains('@') {
        return invalid("The address holds a user name or password. Remove it.".into());
    }
    let is_host = host.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-:[]".contains(&byte));
    let is_plain = |text: &str| text.chars().all(|c| !c.is_whitespace() && !c.is_control() && !"\\?#".contains(c));
    if !is_test && (host.is_empty() || !is_host || host.starts_with('-')) || !is_plain(repository) {
        return bad_address();
    }
    if let Some(consent) = &source.git_auth_host
        && (is_test || !private_address(host, repository, consent))
    {
        return invalid(
            "For a saved Git login, enter the exact HTTPS host including any port and use a plain repository path."
                .into(),
        );
    }
    let mut out = source.clone();
    let mut parts: Vec<&str> = repository.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return bad_address();
    }
    // What the browser shows for a folder or file: owner/repository/tree/branch/folder
    if host.eq_ignore_ascii_case("github.com") && parts.len() > 2 {
        if !matches!(parts[2], "tree" | "blob") || parts.len() < 4 {
            return bad_address();
        }
        if out.reference.is_some() || out.path.is_some() {
            return invalid("The address already names a branch. Remove that part, or the options.".into());
        }
        out.reference = Some(parts[3].to_owned());
        out.path = (parts.len() > 4).then(|| parts[4..].join("/"));
        parts.truncate(2);
    }
    let root = if is_test { "/" } else { "" };
    out.url = format!("{}://{}/{root}{}", scheme.to_lowercase(), host.to_lowercase(), parts.join("/"));
    if is_test {
        out.url = url.to_owned();
    }
    if let Some(name) = out.reference.take().map(|name| name.trim().to_owned()).filter(|name| !name.is_empty()) {
        // The rules of `git check-ref-format`. Some of these characters are patterns to git.
        let is_bad = |c: char| c.is_whitespace() || c.is_control() || "~^:?*[\\".contains(c);
        if name.contains(is_bad) || name.starts_with(['-', '/']) || name.contains("..") || name.contains("@{") {
            return invalid(format!("{} is not the name of a branch or tag.", visible(&name)));
        }
        out.reference = Some(name);
    }
    if let Some(path) = out.path.take() {
        let mut parts: Vec<&str> = path.split('/').filter(|part| !matches!(*part, "" | ".")).collect();
        if parts.contains(&"..") {
            return invalid(format!("{} is not a folder in the repository.", visible(&path)));
        }
        // People paste the address of the file they are looking at.
        parts.pop_if(|name| *name == "SKILL.md");
        out.path = (!parts.is_empty()).then(|| parts.join("/"));
    }
    Ok(out)
}

/// The last part of the address, without `.git`.
pub(crate) fn repository_name(url: &str) -> String {
    let name = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    Path::new(name).file_name().and_then(OsStr::to_str).map_or(name, |name| name.trim_end_matches(".git")).to_owned()
}

#[cfg(test)]
#[path = "git_tests.rs"]
mod tests;
