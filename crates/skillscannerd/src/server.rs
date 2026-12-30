//! Answers clients. Each connection has its own thread and does one thing at a time.

use std::{
    io,
    os::unix::net::{UnixListener, UnixStream},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use skillscanner_api::{API_VERSION, Answer, Engine, Error, Request};
use skillscanner_client::Connection;
use skillscanner_engine::LocalEngine;

const MAX_REQUEST: u64 = 1 << 20;
const MAX_CONNECTIONS: usize = 64;
/// A client that has gone is only noticed when it gets an answer.
const MAX_WAIT: Duration = Duration::from_secs(20);
/// How long to sleep between two looks at the socket file.
const MAX_PAUSE: Duration = Duration::from_secs(2);

/// An engine that can say whether it still has work.
pub trait Host: Engine {
    fn is_busy(&self) -> bool;
}

impl Host for LocalEngine {
    fn is_busy(&self) -> bool {
        self.is_busy()
    }
}

/// When a service that nobody has stopped ends by itself.
pub struct Life<'a> {
    /// After this time without clients and work.
    pub idle: Option<Duration>,
    /// When a client calls while this is false.
    pub is_current: &'a dyn Fn() -> bool,
    /// Soon after this is false, when the work is done. Nobody new can call then, and the service
    /// would only be in the way of another one.
    pub is_reachable: &'a dyn Fn() -> bool,
}

/// Until someone stops it.
impl Default for Life<'_> {
    fn default() -> Self {
        Self { idle: None, is_current: &|| true, is_reachable: &|| true }
    }
}

/// Accepts clients until something arrives on `stop` or its life ends.
///
/// # Errors
/// If the socket cannot be used any more.
pub fn serve(host: &Arc<dyn Host>, listener: &UnixListener, stop: &UnixStream, life: &Life<'_>) -> io::Result<()> {
    let idle = life.idle;
    let pause = idle.map_or(MAX_PAUSE, |idle| MAX_PAUSE.min(idle / 4));
    let pause = Timespec::try_from(pause).map_err(io::Error::other)?;
    listener.set_nonblocking(true)?;
    let connections = Arc::new(AtomicUsize::new(0));
    let mut last_used = Instant::now();
    loop {
        let mut wanted = [PollFd::new(listener, PollFlags::IN), PollFd::new(stop, PollFlags::IN)];
        match poll(&mut wanted, Some(&pause)) {
            Err(rustix::io::Errno::INTR) => continue,
            result => result?,
        };
        if !wanted[1].revents().is_empty() {
            return Ok(());
        }
        if connections.load(Ordering::Acquire) > 0 || host.is_busy() {
            last_used = Instant::now();
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let is_over = idle.is_some_and(|idle| last_used.elapsed() >= idle);
                if is_over || !host.is_busy() && !(life.is_reachable)() {
                    return Ok(());
                }
                continue;
            }
            // The client has gone already, or there are too many open files for the moment.
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if !(life.is_current)() {
            return Ok(());
        }
        last_used = Instant::now();
        if connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            connections.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let (host, guard) = (host.clone(), Guard(connections.clone()));
        thread::spawn(move || {
            let _guard = guard;
            // An error means that the client has gone or is not allowed. Nobody waits for the reason.
            let _ = stream.set_nonblocking(false).and_then(|()| talk(&*host, stream));
        });
    }
}

struct Guard(Arc<AtomicUsize>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn talk(host: &dyn Host, stream: UnixStream) -> io::Result<()> {
    let mut client = Connection::new(stream)?;
    let mut is_known = false;
    loop {
        let request = match client.receive(MAX_REQUEST) {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let message = format!("The service does not understand this request: {error}");
                return client.send(&Answer::Error(Error::InvalidRequest(message)));
            }
            Err(error) => return Err(error),
        };
        let answer = match request {
            Request::Hello { api_version } if api_version != API_VERSION => {
                let message = format!(
                    "The background service speaks version {API_VERSION} of the interface, but this program needs \
                     version {api_version}. Update both to the same version."
                );
                return client.send(&Answer::Error(Error::Service(message)));
            }
            Request::Hello { .. } => {
                is_known = true;
                Answer::Capabilities(host.capabilities())
            }
            _ if !is_known => {
                return client.send(&Answer::Error(Error::InvalidRequest("The first request must be hello.".into())));
            }
            request => catch_unwind(AssertUnwindSafe(|| answer(host, request)))
                .unwrap_or_else(|_| Err(Error::Internal("the request crashed".into())))
                .unwrap_or_else(Answer::Error),
        };
        client.send(&answer)?;
    }
}

fn answer(engine: &dyn Host, request: Request) -> Result<Answer, Error> {
    Ok(match request {
        Request::Hello { .. } => Answer::Capabilities(engine.capabilities()),
        Request::Inventory(query) => Answer::Inventory(engine.inventory(&query)?),
        Request::Contents(paths) => Answer::Contents(engine.contents(&paths)?),
        Request::IncludeFolder(path) => {
            engine.include_folder(&path)?;
            Answer::Done
        }
        Request::Resolve(source) => Answer::Resolved(engine.resolve(&source)?),
        Request::StartScan(request) => Answer::Job(engine.start_scan(request)?),
        Request::StartCompare(request) => Answer::Job(engine.start_compare(request)?),
        Request::StartEvaluation(request) => Answer::Job(engine.start_evaluation(request)?),
        Request::Events { job, after, wait_ms } => {
            Answer::Events(engine.events(job, after, Duration::from_millis(wait_ms).min(MAX_WAIT))?)
        }
        Request::Cancel(job) => {
            engine.cancel(job)?;
            Answer::Done
        }
        Request::Report(job) => Answer::Report(Box::new(engine.report(job)?)),
        Request::Comparison(job) => Answer::Comparison(Box::new(engine.comparison(job)?)),
        Request::Evaluation(job) => Answer::Evaluation(Box::new(engine.evaluation(job)?)),
        Request::StartAction(request) => Answer::Job(engine.start_action(request)?),
        Request::Plan(job) => Answer::Plan(Box::new(engine.plan(job)?)),
        Request::Apply(job) => Answer::Action(Box::new(engine.apply(job)?)),
        Request::History => Answer::History(engine.history()?),
        Request::Machine => Answer::Machine(engine.machine()?),
        Request::StartPrepare => Answer::Job(engine.start_prepare()?),
        Request::RemoveMachine => {
            engine.remove_machine()?;
            Answer::Done
        }
        Request::StartTrial(request) => Answer::Job(engine.start_trial(request)?),
        Request::Trial(job) => Answer::Trial(Box::new(engine.trial(job)?)),
        Request::StartBenefit(request) => Answer::Job(engine.start_benefit(request)?),
        Request::Benefit(job) => Answer::Benefit(Box::new(engine.benefit(job)?)),
        Request::StartWatch => Answer::Job(engine.start_watch()?),
    })
}

#[cfg(test)]
mod baseline;
