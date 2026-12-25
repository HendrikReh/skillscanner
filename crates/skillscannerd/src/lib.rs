//! The background service. It keeps one engine that several clients can use, and work that goes on
//! when a client leaves.
//!
//! It has no network port. It listens on a socket in a folder that only its user can open, and
//! checks who calls. It is a library as well, so that the app can bring it along.

mod server;

use std::{
    env,
    ffi::OsString,
    fs::{self, DirBuilder, File, Metadata, TryLockError},
    io::{self, Write as _},
    os::unix::{
        fs::{DirBuilderExt as _, MetadataExt as _},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

use clap::Parser;
use skillscanner_client::socket_file;
use skillscanner_engine::{LocalEngine, Locations};

pub use server::{Host, Life, serve};

/// How long the service stays after the last client has left, if it was started by one.
const IDLE_TIME: Duration = Duration::from_secs(60);
const STOP_TIME: Duration = Duration::from_secs(5);

/// The Skillscanner background service.
///
/// The app starts it by itself. It only accepts programs of the same user, and has no network port.
#[derive(Parser)]
#[command(name = "skillscannerd", version, max_term_width = 100)]
struct Options {
    /// Listen on this socket. Its folder must be private
    #[arg(long, value_name = "FILE")]
    socket: Option<PathBuf>,
    /// Read the settings from this file instead of ~/.config/skillscanner/config.yaml
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Read your rules from this file instead of ~/.config/skillscanner/policy.yaml
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Refuse everything that would need the network
    #[arg(long)]
    offline: bool,
    /// Stop one minute after the last program has disconnected and all work is done
    #[arg(long)]
    exit_when_idle: bool,
}

/// Runs the service until it is stopped. `arguments` starts with the name of the program.
pub fn main(arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    match run(Options::parse_from(arguments)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(&format!("error: {error}"));
            ExitCode::from(2)
        }
    }
}

fn run(options: Options) -> Result<(), String> {
    let program = Program::current();
    let locations = Locations::from_env().ok_or("your home folder could not be found")?;
    let socket = options.socket.unwrap_or_else(|| socket_file(&locations.home));
    let engine = LocalEngine::new(locations).with_files(options.config, options.policy);
    let engine = if options.offline { engine.offline() } else { engine };

    let folder = socket.parent().ok_or("the socket needs a folder")?;
    private_folder(folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    let explain = |error: io::Error| format!("{}: {error}", socket.display());
    let Some(_lock) = lock(&socket).map_err(explain)? else {
        return Err("the service is already running".into());
    };
    // Whoever holds the lock is alone, so this is a leftover.
    match fs::remove_file(&socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(explain(error)),
        _ => {}
    }
    let listener = UnixListener::bind(&socket).map_err(explain)?;
    let mine = SocketFile::new(&socket).map_err(explain)?;
    let (stop, stopper) = UnixStream::pair().map_err(explain)?;
    ctrlc::set_handler(move || {
        let _ = (&stopper).write_all(&[1]);
    })
    .map_err(|error| error.to_string())?;
    say(&format!("Listening on {}. Stop with Ctrl-C.", socket.display()));

    let idle = options.exit_when_idle.then_some(IDLE_TIME);
    let engine = std::sync::Arc::new(engine);
    let life = Life { idle, is_current: &|| program.is_current(), is_reachable: &|| mine.is_there() };
    let result = serve(&(engine.clone() as _), &listener, &stop, &life);
    // New clients should not wait for this one.
    mine.remove();
    engine.stop(STOP_TIME);
    result.map_err(explain)
}

/// Not `eprintln`, which fails if the program that started the service has gone.
fn say(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

fn private_folder(folder: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    let found = fs::symlink_metadata(folder)?;
    let is_mine = found.uid() == rustix::process::geteuid().as_raw();
    if !found.is_dir() || !is_mine || found.mode() & 0o077 != 0 {
        let advice = "must be a folder that only you can open. Run `chmod 700` on it, or name another one";
        return Err(io::Error::other(advice));
    }
    Ok(())
}

/// Makes sure that there is only one service. The lock ends with the program, however it ends.
fn lock(socket: &Path) -> io::Result<Option<File>> {
    let mut name = socket.as_os_str().to_owned();
    name.push(".lock");
    let file = File::options().create(true).truncate(false).write(true).open(name)?;
    let until = Instant::now() + STOP_TIME;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::Error(error)) => return Err(error),
            // The other one may be about to stop. Then its socket is gone already.
            Err(TryLockError::WouldBlock) if socket.exists() || Instant::now() > until => return Ok(None),
            Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Someone else can delete the socket. Then another service may have its own in the same place.
struct SocketFile<'a> {
    path: &'a Path,
    id: (u64, u64),
}

impl<'a> SocketFile<'a> {
    fn new(path: &'a Path) -> io::Result<Self> {
        Ok(Self { path, id: Self::id(path)? })
    }

    fn id(path: &Path) -> io::Result<(u64, u64)> {
        fs::symlink_metadata(path).map(|found| (found.dev(), found.ino()))
    }

    fn is_there(&self) -> bool {
        Self::id(self.path).is_ok_and(|id| id == self.id)
    }

    fn remove(&self) {
        if self.is_there() {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// Notices an update, so that old rules are not used for long.
struct Program(Option<(PathBuf, Metadata)>);

impl Program {
    fn current() -> Self {
        Self(env::current_exe().and_then(|path| Ok((path.clone(), fs::metadata(path)?))).ok())
    }

    /// False if the program file was replaced or removed since the start.
    fn is_current(&self) -> bool {
        let Self(Some((path, old))) = self else { return true };
        let stamp = |found: &Metadata| (found.dev(), found.ino(), found.len(), found.mtime(), found.mtime_nsec());
        fs::metadata(path).is_ok_and(|new| stamp(&new) == stamp(old))
    }
}
