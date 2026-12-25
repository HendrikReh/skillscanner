//! Sends every call of the engine to the background service.

use std::{
    env,
    ffi::OsString,
    io::{self, Read as _},
    os::unix::{net::UnixStream, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use skillscanner_api::{
    API_VERSION, Action, ActionPlan, ActionRequest, Answer, Benefit, BenefitRequest, Capabilities, CompareRequest,
    Comparison, Contents, Engine, Error, Evaluation, EvaluationRequest, Event, History, Inventory, InventoryQuery,
    JobId, Machine, RemoteSource, Report, Request, ResolvedSource, ScanRequest, Source, Trial, TrialRequest, visible,
};

use crate::Connection;

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Reports about many items are long. This only stops a program that never stops sending.
const MAX_ANSWER: u64 = 1 << 30;
const START_TIME: Duration = Duration::from_secs(10);
const ATTEMPTS: usize = 3;

/// Can be used from several threads. Each call that runs at the same time has its own connection.
pub struct Service {
    socket: PathBuf,
    /// How to start the service: a program and its arguments.
    program: Option<(PathBuf, Vec<OsString>)>,
    starting: Mutex<()>,
    free: Mutex<Vec<Connection>>,
    capabilities: Capabilities,
}

enum Failure {
    /// Nobody is there, or it is about to stop.
    NotRunning,
    Other(Error),
}

impl Service {
    /// Uses a service that is already running.
    pub fn connect(socket: PathBuf) -> Result<Self, Error> {
        Self::new(socket, None)
    }

    /// Starts the service with this command if it is not running, now or later.
    pub fn start(socket: PathBuf, program: PathBuf, arguments: Vec<OsString>) -> Result<Self, Error> {
        Self::new(socket, Some((program, arguments)))
    }

    fn new(socket: PathBuf, program: Option<(PathBuf, Vec<OsString>)>) -> Result<Self, Error> {
        let capabilities = Capabilities {
            api_version: API_VERSION,
            engine_version: VERSION.into(),
            checks: Vec::new(),
            missing_checks: Vec::new(),
            rules: Vec::new(),
        };
        let mut service = Self { socket, program, starting: Mutex::default(), free: Mutex::default(), capabilities };
        let (connection, capabilities) = service.open()?;
        service.capabilities = capabilities;
        lock(&service.free).push(connection);
        Ok(service)
    }

    fn open(&self) -> Result<(Connection, Capabilities), Error> {
        let Some((program, arguments)) = &self.program else {
            return hello(&self.socket).map_err(|failure| match failure {
                Failure::NotRunning => Error::Service("The background service is not running.".into()),
                Failure::Other(error) => error,
            });
        };
        let _only_one = lock(&self.starting);
        let until = Instant::now() + START_TIME;
        let mut child: Option<Child> = None;
        let mut attempts = 0;
        loop {
            match hello(&self.socket) {
                Err(Failure::NotRunning) => {}
                Err(Failure::Other(error)) => return Err(error),
                Ok(connection) => {
                    // Someone has to take note of its end.
                    if let Some(mut child) = child {
                        thread::spawn(move || child.wait());
                    }
                    return Ok(connection);
                }
            }
            let failed = |why: String| Error::Service(format!("The background service could not be started: {why}"));
            match &mut child {
                None => {
                    attempts += 1;
                    child = Some(spawn(program, arguments).map_err(|error| failed(error.to_string()))?);
                }
                Some(running) => {
                    if let Some(status) = running.try_wait().map_err(|error| failed(error.to_string()))? {
                        let mut message = String::new();
                        if let Some(stderr) = running.stderr.take() {
                            let _ = stderr.take(1000).read_to_string(&mut message);
                        }
                        let message = message.trim();
                        // Another program may have been faster, or its service was just leaving.
                        if attempts == ATTEMPTS && hello(&self.socket).is_err() {
                            let why = if message.is_empty() { status.to_string() } else { message.to_owned() };
                            return Err(failed(why));
                        }
                        child = None;
                    }
                }
            }
            if Instant::now() > until {
                return Err(failed("it does not answer.".into()));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn call(&self, request: &Request) -> Result<Answer, Error> {
        loop {
            let free = lock(&self.free).pop();
            let is_old = free.is_some();
            let mut connection = match free {
                Some(connection) => connection,
                None => self.open()?.0,
            };
            let answer = connection.send(request).and_then(|()| connection.receive(MAX_ANSWER));
            let error = match answer {
                Ok(Some(answer)) => {
                    lock(&self.free).push(connection);
                    return if let Answer::Error(error) = answer { Err(error) } else { Ok(answer) };
                }
                Ok(None) => None,
                Err(error) => Some(error),
            };
            // The others are just as useless.
            lock(&self.free).clear();
            // The service may have left a while ago. A new one can do this as well, unless it is
            // about a job of the old one.
            let is_about_job = matches!(
                request,
                Request::Events { .. }
                    | Request::Cancel(_)
                    | Request::Report(_)
                    | Request::Comparison(_)
                    | Request::Evaluation(_)
                    | Request::Plan(_)
                    | Request::Apply(_)
                    | Request::Trial(_)
                    | Request::Benefit(_)
            );
            if !is_old || is_about_job {
                let why = error.map(|error| format!(" ({error})")).unwrap_or_default();
                return Err(Error::Service(format!("The background service has stopped{why}. Try again.")));
            }
        }
    }
}

fn hello(socket: &Path) -> Result<(Connection, Capabilities), Failure> {
    let other = |message: String| Failure::Other(Error::Service(message));
    let explain = |error: io::Error| match error.kind() {
        io::ErrorKind::NotFound
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected
        | io::ErrorKind::UnexpectedEof => Failure::NotRunning,
        _ => other(format!("The background service at {} cannot be used: {error}", socket.display())),
    };
    let mut connection = UnixStream::connect(socket).and_then(Connection::new).map_err(explain)?;
    connection.send(&Request::Hello { api_version: API_VERSION }).map_err(explain)?;
    match connection.receive(MAX_ANSWER).map_err(explain)? {
        None => Err(Failure::NotRunning),
        Some(Answer::Capabilities(found)) if found.engine_version == VERSION => Ok((connection, found)),
        Some(Answer::Capabilities(found)) => {
            let version = visible(&found.engine_version);
            Err(other(format!(
                "Version {version} of the background service is running, but this is version {VERSION}. Close the \
                 other Skillscanner programs and try again in a few minutes."
            )))
        }
        Some(Answer::Error(error)) => Err(Failure::Other(error)),
        Some(_) => Err(other("The background service gave an unexpected answer.".into())),
    }
}

fn spawn(program: &Path, arguments: &[OsString]) -> io::Result<Child> {
    Command::new(program)
        .args(arguments)
        // It outlives this program, and must not keep a folder or terminal busy.
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
}

/// The service has another working folder.
fn full(path: &str) -> String {
    std::path::absolute(path).map_or_else(|_| path.to_owned(), |path| path.to_string_lossy().into_owned())
}

fn make_full(source: &mut Source) {
    match source {
        Source::Local { paths } => paths.iter_mut().for_each(|path| *path = full(path)),
        Source::Skill { project: Some(path), .. } => *path = full(path),
        _ => {}
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

macro_rules! expect {
    ($call:expr, $answer:pat => $result:expr) => {
        match $call? {
            $answer => Ok($result),
            _ => Err(Error::Service("The background service gave an unexpected answer.".into())),
        }
    };
}

impl Engine for Service {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory, Error> {
        expect!(self.call(&Request::Inventory(query.clone())), Answer::Inventory(found) => found)
    }

    fn contents(&self, paths: &[String]) -> Result<Vec<Contents>, Error> {
        let paths = paths.iter().map(|path| full(path)).collect();
        expect!(self.call(&Request::Contents(paths)), Answer::Contents(found) => found)
    }

    fn include_folder(&self, path: &str) -> Result<(), Error> {
        expect!(self.call(&Request::IncludeFolder(full(path))), Answer::Done => ())
    }

    fn resolve(&self, source: &RemoteSource) -> Result<ResolvedSource, Error> {
        expect!(self.call(&Request::Resolve(source.clone())), Answer::Resolved(found) => found)
    }

    fn start_scan(&self, mut request: ScanRequest) -> Result<JobId, Error> {
        make_full(&mut request.source);
        expect!(self.call(&Request::StartScan(request)), Answer::Job(job) => job)
    }

    fn start_compare(&self, request: CompareRequest) -> Result<JobId, Error> {
        expect!(self.call(&Request::StartCompare(request)), Answer::Job(job) => job)
    }

    fn start_evaluation(&self, mut request: EvaluationRequest) -> Result<JobId, Error> {
        make_full(&mut request.source);
        expect!(self.call(&Request::StartEvaluation(request)), Answer::Job(job) => job)
    }

    fn events(&self, job: JobId, after: u64, wait: Duration) -> Result<Vec<Event>, Error> {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        expect!(self.call(&Request::Events { job, after, wait_ms }), Answer::Events(events) => events)
    }

    fn cancel(&self, job: JobId) -> Result<(), Error> {
        expect!(self.call(&Request::Cancel(job)), Answer::Done => ())
    }

    fn report(&self, job: JobId) -> Result<Report, Error> {
        expect!(self.call(&Request::Report(job)), Answer::Report(report) => *report)
    }

    fn comparison(&self, job: JobId) -> Result<Comparison, Error> {
        expect!(self.call(&Request::Comparison(job)), Answer::Comparison(comparison) => *comparison)
    }

    fn evaluation(&self, job: JobId) -> Result<Evaluation, Error> {
        expect!(self.call(&Request::Evaluation(job)), Answer::Evaluation(evaluation) => *evaluation)
    }

    fn start_action(&self, mut request: ActionRequest) -> Result<JobId, Error> {
        if let ActionRequest::Install { source, .. } = &mut request {
            make_full(source);
        }
        expect!(self.call(&Request::StartAction(request)), Answer::Job(job) => job)
    }

    fn plan(&self, job: JobId) -> Result<ActionPlan, Error> {
        expect!(self.call(&Request::Plan(job)), Answer::Plan(plan) => *plan)
    }

    fn apply(&self, job: JobId) -> Result<Action, Error> {
        expect!(self.call(&Request::Apply(job)), Answer::Action(action) => *action)
    }

    fn history(&self) -> Result<History, Error> {
        expect!(self.call(&Request::History), Answer::History(history) => history)
    }

    fn start_watch(&self) -> Result<JobId, Error> {
        expect!(self.call(&Request::StartWatch), Answer::Job(job) => job)
    }

    fn machine(&self) -> Result<Machine, Error> {
        expect!(self.call(&Request::Machine), Answer::Machine(machine) => machine)
    }

    fn start_prepare(&self) -> Result<JobId, Error> {
        expect!(self.call(&Request::StartPrepare), Answer::Job(job) => job)
    }

    fn remove_machine(&self) -> Result<(), Error> {
        expect!(self.call(&Request::RemoveMachine), Answer::Done => ())
    }

    fn start_trial(&self, mut request: TrialRequest) -> Result<JobId, Error> {
        make_full(&mut request.source);
        expect!(self.call(&Request::StartTrial(request)), Answer::Job(job) => job)
    }

    fn trial(&self, job: JobId) -> Result<Trial, Error> {
        expect!(self.call(&Request::Trial(job)), Answer::Trial(trial) => *trial)
    }

    fn start_benefit(&self, mut request: BenefitRequest) -> Result<JobId, Error> {
        make_full(&mut request.source);
        expect!(self.call(&Request::StartBenefit(request)), Answer::Job(job) => job)
    }

    fn benefit(&self, job: JobId) -> Result<Benefit, Error> {
        expect!(self.call(&Request::Benefit(job)), Answer::Benefit(benefit) => *benefit)
    }
}
