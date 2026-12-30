//! The service as a program: how it starts and stops, and whom it answers.

#[path = "../../../tools/test_support/program.rs"]
mod program;

use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    os::unix::{
        fs::PermissionsExt as _,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use skillscanner_api::{API_VERSION, Answer, Engine as _, Error, Request, ScanRequest, Source};
use skillscanner_client::Service;
use skillscanner_engine::{LocalEngine, Locations};
use skillscannerd::{Life, serve};
use tempfile::TempDir;

const PROGRAM: &str = env!("CARGO_BIN_EXE_skillscannerd");
const LONG: Duration = Duration::from_secs(20);

/// Stops the service at the end of a test, also when it fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(program: &Path, socket: &Path) -> Running {
    let mut child = Command::new(program).arg("--socket").arg(socket).stderr(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.as_mut().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with("Listening on "), "{line}");
    Running(child)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < LONG, "{what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn signal(child: &Child, name: &str) {
    assert!(Command::new("kill").args([name, &child.id().to_string()]).status().unwrap().success());
}

fn is_service_error<T>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Service(_)))
}

#[test]
fn it_stops_cleanly_and_there_is_only_one() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("private/s");
    assert!(is_service_error(Service::connect(socket.clone())));
    let mut first = start(Path::new(PROGRAM), &socket);
    let client = Service::connect(socket.clone()).unwrap();

    let second = Command::new(PROGRAM).arg("--socket").arg(&socket).output().unwrap();
    assert_eq!(second.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&second.stderr).contains("already running"));
    assert!(client.contents(&[dir.path().to_string_lossy().into_owned()]).is_ok(), "the first one is not disturbed");

    signal(&first.0, "-TERM");
    assert_eq!(first.0.wait().unwrap().code(), Some(0));
    assert!(!socket.exists());
    assert!(is_service_error(client.contents(&[])), "it has gone");
}

#[test]
fn a_client_starts_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("private/s");
    let folder = dir.path().to_string_lossy().into_owned();
    let mut killed = start(Path::new(PROGRAM), &socket);
    let arguments = || vec!["--socket".into(), socket.clone().into(), "--exit-when-idle".into()];
    let client = Service::start(socket.clone(), PROGRAM.into(), arguments()).unwrap();
    signal(&killed.0, "-KILL");
    killed.0.wait().unwrap();
    assert!(socket.exists(), "it had no time to clean up");
    assert!(client.contents(std::slice::from_ref(&folder)).is_ok(), "the next call starts it");
    let source = Source::Local { paths: vec![folder] };
    let job = client.start_scan(ScanRequest::from(source)).unwrap();

    signal_all(&socket, "-KILL");
    assert!(is_service_error(client.report(job)), "nobody can answer this any more");

    // Several programs that start it at the same time share one.
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| Service::start(socket.clone(), PROGRAM.into(), arguments()).unwrap());
        }
    });
    signal_all(&socket, "-TERM");
    wait_for("it stops", || !socket.exists());

    let error = Service::start(socket, PROGRAM.into(), vec!["--no-such-option".into()]).err().unwrap().to_string();
    assert!(error.contains("could not be started") && error.contains("--no-such-option"), "{error}");
}

/// Signals a service that a client has started.
fn signal_all(socket: &Path, name: &str) {
    let found = Command::new("pgrep").args(["-f", &format!("skillscannerd --socket {}", socket.display())]).output();
    let list = String::from_utf8(found.unwrap().stdout).unwrap();
    let ids: Vec<_> = list.lines().collect();
    assert_eq!(ids.len(), 1, "one service: {ids:?}");
    assert!(Command::new("kill").args([name, ids[0]]).status().unwrap().success());
    wait_for("it ends", || {
        !Command::new("kill").args(["-0", ids[0]]).stderr(Stdio::null()).status().unwrap().success()
    });
}

#[test]
fn an_update_replaces_it() {
    let dir = tempfile::tempdir().unwrap();
    let (socket, program) = (dir.path().join("private/s"), dir.path().join("skillscannerd"));
    program::copy(PROGRAM, &program);
    let mut old = start(&program, &socket);
    assert!(Service::connect(socket.clone()).is_ok());
    fs::remove_file(&program).unwrap();
    program::copy(PROGRAM, &program);
    let arguments = vec!["--socket".into(), socket.clone().into()];
    Service::start(socket.clone(), program.clone(), arguments).unwrap();
    assert_eq!(old.0.wait().unwrap().code(), Some(0), "the old one has left");
    signal_all(&socket, "-TERM");
}

#[test]
fn a_service_without_its_socket_makes_room() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("private/s");
    let mut old = start(Path::new(PROGRAM), &socket);
    let client = Service::connect(socket.clone()).unwrap();
    fs::remove_dir_all(socket.parent().unwrap()).unwrap();
    let new = start(Path::new(PROGRAM), &socket);
    assert_eq!(old.0.wait().unwrap().code(), Some(0));
    assert!(socket.exists(), "this is the socket of the new one");
    assert!(client.contents(&[dir.path().to_string_lossy().into_owned()]).is_ok(), "clients find the new one");
    drop(new);
}

#[test]
fn it_only_uses_private_folders() {
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&open, &link).unwrap();
    for folder in [open, link] {
        let output = Command::new(PROGRAM).arg("--socket").arg(folder.join("s")).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("only you can open"));
    }
    let socket = dir.path().join("new/folder/s");
    let _running = start(Path::new(PROGRAM), &socket);
    let mode = fs::metadata(socket.parent().unwrap()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

fn serve_here(idle: Option<Duration>) -> (TempDir, PathBuf, thread::JoinHandle<std::io::Result<()>>, UnixStream) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    let (stop, stopper) = UnixStream::pair().unwrap();
    let engine = LocalEngine::new(Locations::under(Path::new("/nonexistent")));
    let server = thread::spawn(move || {
        let life = Life { idle, ..Life::default() };
        serve(&(Arc::new(engine) as _), &listener, &stop, &life)
    });
    (dir, socket, server, stopper)
}

#[test]
fn it_leaves_when_nobody_needs_it() {
    let (_dir, socket, server, _stopper) = serve_here(Some(Duration::from_millis(200)));
    let client = Service::connect(socket).unwrap();
    thread::sleep(Duration::from_millis(600));
    assert!(!server.is_finished(), "a client is connected");
    drop(client);
    wait_for("it leaves", || server.is_finished());
    server.join().unwrap().unwrap();
}

#[test]
fn bad_callers_are_turned_away() {
    let (_dir, socket, server, stopper) = serve_here(None);
    // Sends one text after the other and returns the answers.
    let say = |texts: &[&str]| {
        let mut stream = BufReader::new(UnixStream::connect(&socket).unwrap());
        let mut answers = Vec::new();
        for text in texts {
            // It may hang up before everything is sent.
            let _ = stream.get_mut().write_all(text.as_bytes());
            let mut line = String::new();
            if stream.read_line(&mut line).unwrap_or_default() > 0 {
                answers.push(serde_json::from_str::<Answer>(&line).unwrap());
            }
        }
        answers
    };
    let hello = |api_version| serde_json::to_string(&Request::Hello { api_version }).unwrap() + "\n";
    let good = hello(API_VERSION);
    assert!(matches!(say(&[&good])[..], [Answer::Capabilities(_)]));

    let old = say(&[&hello(API_VERSION - 1), &good]);
    assert!(matches!(&old[..], [Answer::Error(Error::Service(text))] if text.contains("version")), "{old:?}");
    let refused = |answers: &[Answer]| matches!(answers, [Answer::Error(Error::InvalidRequest(_))]);
    assert!(refused(&say(&["{\"call\":\"cancel\",\"with\":1}\n", &good])), "no hello");
    assert!(refused(&say(&["GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", &good])), "a web page");
    let deep = "[".repeat(100_000) + "\n";
    for text in ["{\"call\":\"no_such_call\"}\n", "\n", "\u{0}\n", &deep] {
        assert!(refused(&say(&[&good, text, &good])[1..]), "{text:.20}");
    }
    assert!(say(&[&good, &"x".repeat(3 << 20)]).len() <= 2, "too long");
    assert!(Service::connect(socket.clone()).is_ok(), "it still works");
    (&stopper).write_all(&[1]).unwrap();
    server.join().unwrap().unwrap();
}
