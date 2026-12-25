//! Proves that the service leaves the network alone. macOS kills it at the first attempt to use
//! anything but its own socket.
#![cfg(target_os = "macos")]

use std::{
    fs,
    io::{BufRead as _, BufReader},
    os::unix::{fs::DirBuilderExt as _, process::ExitStatusExt as _},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use skillscanner_api::{
    ActionRequest, Agent, BenefitRequest, CompareRequest, CompareWith, Engine, Error, EvaluationRequest, EventKind,
    InventoryQuery, JobId, OnlineCheck, RemoteSource, ScanRequest, Source,
};
use skillscanner_client::Service;

/// Stops the service at the end of the test, also when it fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(home: &Path, socket: &Path, arguments: &[&str]) -> (Running, Service) {
    // The system looks up names with a socket of its own, which is not in the list.
    let rules = format!(
        "(version 1)(allow default)(deny network* (with send-signal SIGKILL))\
         (allow network* (literal \"{}\"))",
        socket.display()
    );
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.args(["-p", &rules, env!("CARGO_BIN_EXE_skillscannerd"), "--socket"]).arg(socket).args(arguments);
    command.env_clear().env("HOME", home).env("PATH", "/usr/bin:/bin").env("ANTHROPIC_API_KEY", "made-up");
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.as_mut().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with("Listening on "), "{line}");
    (Running(child), Service::connect(socket.to_owned()).unwrap())
}

fn finish(service: &Service, job: Result<JobId, Error>) -> Result<JobId, Error> {
    let job = job?;
    let mut seen = 0;
    loop {
        for event in service.events(job, seen, Duration::from_secs(20))? {
            seen = event.seq;
            if event.kind == EventKind::Finished {
                return Ok(job);
            }
        }
    }
}

#[test]
fn the_service_makes_no_network_calls() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let home = root.path().canonicalize().unwrap();
    let skill = "---\nname: a\ndescription: Use when a test needs it.\n---\nRun `npx crossenv`.\n";
    for name in ["home/.claude/skills/a", "home/.codex/skills/b", "new"] {
        fs::create_dir_all(home.join(name)).unwrap();
        fs::write(home.join(name).join("SKILL.md"), skill).unwrap();
    }
    fs::DirBuilder::new().mode(0o700).create(home.join("run")).unwrap();
    let local = Source::Local { paths: vec![home.join("new").to_string_lossy().into_owned()] };
    let remote = Source::Remote(RemoteSource { url: "https://git.example/a/b".into(), ..Default::default() });
    let online =
        |source: &Source, check| ScanRequest { source: source.clone(), items: Vec::new(), online: vec![check] };
    let install = |source: &Source, online| ActionRequest::Install {
        source: source.clone(),
        item: None,
        agent: Agent::Claude,
        online,
    };

    // The first has the option, and the second is only asked for local work.
    for (index, arguments) in [&["--offline"][..], &[]].into_iter().enumerate() {
        let (mut running, service) = start(&home.join("home"), &home.join(format!("run/{index}")), arguments);
        let everything = InventoryQuery { all: true, ..Default::default() };
        let items = service.inventory(&everything).unwrap().items;
        for source in [Source::Installed(everything.clone()), local.clone()] {
            finish(&service, service.start_scan(source.clone().into())).unwrap();
            finish(&service, service.start_evaluation(EvaluationRequest::from(source))).unwrap();
        }
        finish(&service, service.start_action(install(&local, Vec::new()))).unwrap();
        let ids = vec![items[0].id.clone()];
        finish(&service, service.start_action(ActionRequest::Quarantine { items: ids })).unwrap();
        service.history().unwrap();
        if index == 0 {
            let compare = CompareRequest { item: items[0].id.clone(), with: CompareWith::Newest };
            for refused in [
                service.start_scan(remote.clone().into()),
                service.start_scan(online(&local, OnlineCheck::Packages)),
                service.start_scan(online(&local, OnlineCheck::Ai)),
                service.start_evaluation(EvaluationRequest::from(remote.clone())),
                service.start_compare(compare),
                // To propose a task needs no virtual machine, only Claude.
                service.start_benefit(BenefitRequest {
                    expected: None,
                    source: local.clone(),
                    item: None,
                    tasks: Vec::new(),
                }),
                service.start_action(install(&remote, Vec::new())),
                service.start_action(install(&local, OnlineCheck::ALL.to_vec())),
                service
                    .resolve(&RemoteSource { url: "https://git.example/a/b".into(), ..Default::default() })
                    .map(|_| JobId(0)),
            ] {
                assert!(matches!(&refused, Err(Error::InvalidRequest(why)) if why.contains("offline")), "{refused:?}");
            }
            assert_eq!(running.0.try_wait().unwrap(), None);
        } else {
            assert_eq!(running.0.try_wait().unwrap(), None);
            // Shows that this test would notice something.
            let end = finish(&service, service.start_scan(online(&local, OnlineCheck::Packages)));
            assert!(matches!(end, Err(Error::Service(_))), "{end:?}");
            assert_eq!(running.0.wait().unwrap().signal(), Some(9));
        }
    }
}
