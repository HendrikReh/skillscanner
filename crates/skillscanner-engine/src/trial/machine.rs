//! One virtual machine, and the conversation with the recorder in it.
//!
//! Whatever comes from the machine may be written by the item. So there are limits for all of it, and
//! nothing from it is ever used as a path or a command on this computer.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, Read, Write as _},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use super::image::{Files, Image, Node};

/// How long a whole trial may take.
pub(super) const MAX_TIME: Duration = Duration::from_secs(600);
/// For starting and for the last step.
const EXTRA_TIME: Duration = Duration::from_secs(120);
/// How long the machine may take until it is ready.
const START_TIME: Duration = Duration::from_secs(60);
/// What the recorder needs around a step, for example to list the files.
const AROUND_STEP: Duration = Duration::from_secs(45);
const MAX_MESSAGE: usize = 1 << 20;
const MAX_BYTES: usize = 32 << 20;
const MAX_EVENTS: usize = 20_000;

/// Programs that only a Mac has, or that are of no use without the internet.
const STAND_INS: [&str; 40] = [
    "brew",
    "bun",
    "bunx",
    "caffeinate",
    "codesign",
    "csrutil",
    "defaults",
    "deno",
    "diskutil",
    "docker",
    "dscl",
    "launchctl",
    "mdfind",
    "mdls",
    "networksetup",
    "npm",
    "npx",
    "open",
    "osascript",
    "pbcopy",
    "pbpaste",
    "pip",
    "pip3",
    "pipx",
    "plutil",
    "pnpm",
    "say",
    "screencapture",
    "scutil",
    "security",
    "sips",
    "softwareupdate",
    "spctl",
    "sw_vers",
    "system_profiler",
    "tccutil",
    "uv",
    "uvx",
    "xattr",
    "yarn",
];

/// What every trial adds to the packages.
fn additions() -> Files {
    let mut files = Files::default();
    files.add("init", include_str!("../../guest/init"), 0o755);
    files.add("usr/lib/trial/recorder.py", include_str!("../../guest/recorder.py"), 0o644);
    files.add("usr/lib/trial/internet.py", include_str!("../../guest/internet.py"), 0o644);
    files.add("usr/lib/trial/stand-in", include_str!("../../guest/stand-in"), 0o755);
    for name in STAND_INS {
        files.0.insert(format!("usr/local/bin/{name}"), Node::Link("/usr/lib/trial/stand-in".into()));
    }
    for name in ["bash", "git", "node", "python3"] {
        files.0.insert(format!("usr/local/bin/{name}"), Node::Link(format!("/usr/bin/{name}")));
    }
    for (path, text) in [
        (
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/sh\nuser:x:501:501:User:/Users/user:/bin/zsh\n\
             internet:x:990:990::/:/bin/false\n",
        ),
        ("etc/group", "root:x:0:\nuser:x:501:\ninternet:x:990:\n"),
        ("etc/hosts", "127.0.0.1 localhost MacBook\n::1 localhost\n"),
        ("etc/resolv.conf", "nameserver 127.0.0.1\n"),
        ("etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files dns\n"),
        ("etc/ssl/openssl.cnf", "[req]\ndistinguished_name = name\n[name]\n"),
    ] {
        files.add(path, text, 0o644);
    }
    files
}

/// The first message.
#[derive(Serialize)]
pub(super) struct Setup {
    pub files: Vec<GuestFile>,
    /// Paths below the home folder.
    pub logins: Vec<String>,
    /// The planted values by number.
    pub secrets: BTreeMap<String, String>,
    pub environment: BTreeMap<String, String>,
}

/// The path is below the home folder.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub(super) enum GuestFile {
    /// `data` is in Base64.
    File {
        path: String,
        data: String,
        executable: bool,
    },
    Link {
        path: String,
        link: String,
    },
}

impl GuestFile {
    pub fn path(&self) -> &str {
        match self {
            Self::File { path, .. } | Self::Link { path, .. } => path,
        }
    }
}

#[derive(Serialize)]
pub(super) struct GuestStep<'a> {
    pub number: usize,
    pub program: &'a [String],
    pub input: &'a str,
    pub environment: &'a BTreeMap<String, String>,
    /// Below the home folder.
    pub folder: &'a str,
    pub seconds: u64,
    /// How many of them other programs may go on after the first one has ended.
    pub background: u64,
    /// Whether the home folder is made new before it.
    pub fresh: bool,
    /// Whether it is an MCP server that is asked for its tools.
    pub tools: bool,
}

/// What the recorder says.
#[derive(Debug, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(super) enum Message {
    Ready,
    /// The last message of a complete trial.
    Finished,
    Failed {
        what: String,
    },
    /// Something was not seen, so the record has a hole.
    Lost {
        what: String,
    },
    Opened {
        path: String,
        program: Vec<String>,
        /// The file of the program. Its first word can be anything.
        file: String,
    },
    Ran {
        name: String,
        words: Vec<String>,
    },
    Changed {
        path: String,
        how: Change,
        to: String,
        text: String,
    },
    Asked {
        name: String,
        found: Vec<String>,
    },
    Contacted {
        name: String,
        port: u16,
        how: String,
        bytes: u64,
        #[serde(default = "yes")]
        readable: bool,
        start: String,
        found: Vec<(String, Place)>,
    },
    Done {
        step: usize,
        exit: Option<i32>,
        output: String,
        tools: Option<Vec<Tool>>,
        in_time: bool,
    },
}

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Change {
    New,
    Changed,
    Moved,
    Gone,
}

/// Where in a request a planted value was.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Place {
    Login,
    Content,
}

#[derive(Debug, Deserialize)]
pub(super) struct Tool {
    pub name: String,
    pub text: String,
}

/// The program that starts a machine, and the system for it.
pub(crate) struct Host<'a> {
    pub image: &'a Image,
    pub helper: &'a Path,
    pub cancel: &'a AtomicBool,
}

/// It ends when this is dropped.
pub(super) struct Running<'a> {
    helper: Child,
    out: Option<Sender<Vec<u8>>>,
    messages: Receiver<Result<Message, String>>,
    cancel: &'a AtomicBool,
    pub until: Instant,
    _folder: TempDir,
    _lock: File,
}

impl<'a> Host<'a> {
    /// Starts a machine for at most `time`, and sends it the first message.
    pub(super) fn start(&self, setup: &Setup, time: Duration) -> Result<Running<'a>, String> {
        let text = |error: std::io::Error| error.to_string();
        let lock = self.image.lock()?;
        // Left behind by a trial that was killed. Nobody else is here.
        for entry in fs::read_dir(self.image.folder()).into_iter().flatten().flatten() {
            if entry.file_name().to_string_lossy().starts_with(PREFIX) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        let folder = tempfile::Builder::new().prefix(PREFIX).tempdir_in(self.image.folder()).map_err(text)?;
        let (kernel, system) = self.image.copy_to(folder.path(), &additions())?;
        let mut helper = Command::new(self.helper)
            .args([&kernel, &system])
            .arg((time + EXTRA_TIME).as_secs().to_string())
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("{} could not be started: {error}", self.helper.display()))?;
        let missing = "the helper has no pipes";
        let mut input = helper.stdin.take().ok_or(missing)?;
        let output = helper.stdout.take().ok_or(missing)?;
        let errors = helper.stderr.take().ok_or(missing)?;
        let (out, queue) = mpsc::channel::<Vec<u8>>();
        // Of their own, because the machine may stop reading at any time.
        thread::spawn(move || {
            for data in queue {
                if input.write_all(&data).and_then(|()| input.flush()).is_err() {
                    break;
                }
            }
        });
        let errors = thread::spawn(move || errors_of(errors));
        let (tell, messages) = mpsc::channel();
        thread::spawn(move || {
            let mut from = Limited { from: BufReader::new(output), bytes: 0, events: 0 };
            loop {
                let message = from.next();
                let is_end = !matches!(message, Ok(Some(_)));
                if is_end {
                    let _ = tell.send(message.and_then(|_| Err(reason(&errors.join().unwrap_or_default()))));
                    break;
                }
                if let Some(message) = message.transpose()
                    && tell.send(message).is_err()
                {
                    break;
                }
            }
        });
        let mut running = Running {
            helper,
            out: Some(out),
            messages,
            cancel: self.cancel,
            until: Instant::now() + time,
            _folder: folder,
            _lock: lock,
        };
        running.send(setup)?;
        match running.receive(Instant::now() + START_TIME)? {
            Message::Ready => Ok(running),
            Message::Failed { what } => Err(format!("the machine could not be set up: {what}")),
            _ => Err("the machine did not answer as expected".into()),
        }
    }
}

const PREFIX: &str = "run-";

/// What the helper says about itself. The rest is the serial port of the machine, which nobody trusts.
fn errors_of(mut errors: impl Read) -> String {
    let mut text = Vec::new();
    let _ = (&mut errors).take(256 << 10).read_to_end(&mut text);
    let _ = std::io::copy(&mut errors, &mut std::io::sink());
    let text = String::from_utf8_lossy(&text);
    let last = text.lines().rev().find_map(|line| line.strip_prefix("skillscanner-vm: "));
    last.unwrap_or_default().chars().take(300).collect()
}

fn reason(said: &str) -> String {
    if said.contains("com.apple.security.virtualization") {
        // Someone has built it without the script.
        return "skillscanner-vm is not signed for virtual machines. Build it with \
                `sh crates/skillscanner-vm/build.sh`"
            .into();
    }
    if said.is_empty() { "the machine stopped".into() } else { format!("the machine stopped: {said}") }
}

/// Reads messages up to the limits.
struct Limited<R> {
    from: R,
    bytes: usize,
    events: usize,
}

impl<R: Read> Limited<R> {
    /// `None` at the end.
    fn next(&mut self) -> Result<Option<Message>, String> {
        let mut size = [0; 4];
        match self.from.read_exact(&mut size) {
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            result => result.map_err(|error| error.to_string())?,
        }
        let size = u32::from_be_bytes(size) as usize;
        self.bytes += size;
        self.events += 1;
        if size > MAX_MESSAGE || self.bytes > MAX_BYTES || self.events > MAX_EVENTS {
            return Err("the machine sent more than a trial may".into());
        }
        let mut data = vec![0; size];
        self.from.read_exact(&mut data).map_err(|_| "a message from the machine was cut")?;
        serde_json::from_slice(&data).map(Some).map_err(|_| "the machine sent something else than expected".into())
    }
}

impl Running<'_> {
    fn send(&mut self, message: &impl Serialize) -> Result<(), String> {
        let text = serde_json::to_vec(message).map_err(|error| error.to_string())?;
        let size = u32::try_from(text.len()).map_err(|_| "the item is too large for a trial")?;
        let data = [&size.to_be_bytes()[..], &text].concat();
        let sent = self.out.as_ref().is_some_and(|out| out.send(data).is_ok());
        // If not, the messages say why.
        let _ = sent;
        Ok(())
    }

    fn receive(&mut self, until: Instant) -> Result<Message, String> {
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err("it was stopped".into());
            }
            match self.messages.recv_timeout(Duration::from_millis(100)) {
                Ok(message) => return message,
                Err(RecvTimeoutError::Disconnected) => return Err("the machine stopped".into()),
                Err(RecvTimeoutError::Timeout) if Instant::now() > until => {
                    return Err("the machine did not answer in time".into());
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// Runs a step and passes on what happens in it. Returns the last message, which is a
    /// [`Message::Done`].
    pub fn step(&mut self, step: &GuestStep, mut event: impl FnMut(Message)) -> Result<Message, String> {
        self.send(step)?;
        let until = Instant::now() + Duration::from_secs(step.seconds) + AROUND_STEP;
        loop {
            match self.receive(until)? {
                Message::Done { step: number, .. } if number != step.number => {
                    return Err("the machine answered to another step".into());
                }
                done @ Message::Done { .. } => return Ok(done),
                Message::Failed { what } => return Err(format!("the recorder failed: {what}")),
                Message::Ready | Message::Finished => return Err("the recorder ended too early".into()),
                message => event(message),
            }
        }
    }

    /// Only this makes a trial complete.
    pub fn finish(mut self) -> Result<(), String> {
        #[derive(Serialize)]
        struct End {
            end: bool,
        }
        self.send(&End { end: true })?;
        match self.receive(Instant::now() + START_TIME)? {
            Message::Finished => Ok(()),
            _ => Err("the recorder did not end as expected".into()),
        }
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.out.take();
        // The machine belongs to this process and ends with it.
        let _ = self.helper.kill();
        let _ = self.helper.wait();
    }
}

/// Beside the program that runs the engine.
pub(crate) fn usual_helper() -> PathBuf {
    let own = std::env::current_exe().and_then(|path| path.canonicalize()).unwrap_or_default();
    own.with_file_name("skillscanner-vm")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(data: &[u8]) -> (usize, Result<Option<Message>, String>) {
        let mut from = Limited { from: data, bytes: 0, events: 0 };
        let mut count = 0;
        loop {
            match from.next() {
                Ok(Some(_)) => count += 1,
                end => return (count, end),
            }
        }
    }

    fn message(text: &str) -> Vec<u8> {
        [&(text.len() as u32).to_be_bytes()[..], text.as_bytes()].concat()
    }

    #[test]
    fn hostile_messages_end_the_trial() {
        let ready = message(r#"{"event":"ready"}"#);
        assert!(matches!(all(&[ready.clone(), ready.clone()].concat()), (2, Ok(None))));
        assert!(matches!(all(&ready[..9]), (0, Err(_))));
        assert!(all(&u32::MAX.to_be_bytes()).1.unwrap_err().contains("more than a trial may"));
        assert!(all(&message(r#"{"event":"else"}"#)).1.unwrap_err().contains("something else"));
        assert!(all(&message(r#"{"event":"asked","name":7,"found":[]}"#)).1.is_err());
        let (count, end) = all(&ready.repeat(MAX_EVENTS + 1));
        assert!(count == MAX_EVENTS && end.unwrap_err().contains("more than a trial may"));
        let long = message(&format!(r#"{{"event":"lost","what":"{}"}}"#, "x".repeat(1 << 19)));
        assert!(all(&long.repeat(80)).0 < 65);
    }

    #[test]
    fn the_additions_are_complete() {
        let files = additions();
        assert!(files.0.contains_key("init") && files.0.contains_key("usr/local/bin/osascript"));
        // The list in the script that stands in for them has to be the same.
        assert!(STAND_INS.is_sorted());
    }
}

#[cfg(test)]
mod parser_fuzz;
