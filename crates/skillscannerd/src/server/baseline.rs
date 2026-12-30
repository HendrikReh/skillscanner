//! Exercise the real dispatcher and framing even on hosts without filesystem sockets.

use std::{os::unix::net::UnixStream, thread, time::Duration};

use skillscanner_api::{
    API_VERSION, ActionRequest, Answer, Decision, EventKind, JobId, Report, Request, ScanRequest, Severity, Source,
};
use skillscanner_client::Connection;
use skillscanner_engine::{LocalEngine, Locations};

#[path = "../../../../experiments/baseline/contract.rs"]
mod fixture;

struct Replay<F>(F);

impl<F: FnMut(Request) -> Answer> Replay<F> {
    fn finish(&mut self, start: Request) -> JobId {
        let Answer::Job(job) = (self.0)(start) else { panic!("expected job") };
        let mut after = 0;
        loop {
            let Answer::Events(events) = (self.0)(Request::Events { job, after, wait_ms: 10_000 }) else {
                panic!("expected events")
            };
            let last = events.last().expect("baseline job stalled");
            if last.kind == EventKind::Finished {
                return job;
            }
            after = last.seq;
        }
    }

    fn scan(&mut self, source: Source, items: Vec<String>) -> Box<Report> {
        let job = self.finish(Request::StartScan(ScanRequest { source, items, online: vec![] }));
        let Answer::Report(report) = (self.0)(Request::Report(job)) else { panic!("expected report") };
        report
    }

    fn run(mut self) {
        let hello = (self.0)(Request::Hello { api_version: API_VERSION });
        assert!(matches!(hello, Answer::Capabilities(_)));
        let installed = || Source::Installed(Default::default());
        let all = self.scan(installed(), vec![]);
        fixture::check(&all);
        let id = |name| all.items.iter().find(|row| row.item.name == name).unwrap().item.id.clone();
        let absent = "missing".to_owned();
        for ids in [vec![absent.clone()], vec![id("pass"), absent.clone(), id("pass"), absent.clone()]] {
            let selected = self.scan(installed(), ids.clone());
            assert_eq!(selected, self.scan(Source::Items { ids: ids.clone() }, vec![]));
            assert_eq!(selected.decision(), Decision::Incomplete);
            assert_eq!(selected.problems.len(), 1);
            assert_eq!(selected.problems[0].path, absent);
            assert_eq!(selected.items.len(), usize::from(ids.len() > 1));
            if let Some(only) = selected.items.first() {
                assert_eq!(only.item.id, id("pass"));
            }
        }
        for (name, decision) in [("review", Decision::Review), ("block", Decision::Block)] {
            let selected = self.scan(installed(), vec![absent.clone(), id(name)]);
            assert_eq!(selected.decision(), decision);
            assert_eq!(selected.problems[0].path, absent);
        }

        // A filter narrows the source. It cannot pick up a different installed item.
        let restricted = Source::Items { ids: vec![id("pass"), id("block")] };
        let filtered = self.scan(restricted, vec![id("pass"), id("review")]);
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].item.id, id("pass"));
        assert_eq!(filtered.problems.len(), 1);
        assert_eq!(filtered.problems[0].path, id("review"));
        assert_eq!(filtered.decision(), Decision::Incomplete);

        // Accepting the review changes its severity, but cannot clear the independent coverage gap.
        let item = id("both");
        let job = self.finish(Request::StartAction(ActionRequest::Approve {
            item: item.clone(),
            reason: "Synthetic baseline".into(),
            online: vec![],
        }));
        let Answer::Plan(plan) = (self.0)(Request::Plan(job)) else { panic!("expected plan") };
        assert!(plan.refusal.is_none());
        assert_eq!(plan.report.unwrap().decision, Decision::Review);
        assert!(matches!((self.0)(Request::Apply(job)), Answer::Action(_)));
        let after = self.scan(installed(), vec![item]);
        assert_eq!(after.decision(), Decision::Incomplete);
        let row = &after.items[0];
        assert_eq!(row.coverage.gaps.len(), 1);
        let finding = row.findings.iter().find(|f| f.rule == "hidden.text-direction").unwrap();
        assert_eq!(finding.severity, Severity::Info);
        let changed = finding.policy.as_ref().unwrap();
        assert_eq!(changed.severity, Severity::Review);
        assert_eq!(changed.reason.as_deref(), Some("Synthetic baseline"));
    }
}

#[test]
fn baseline_dispatch_and_socket_pair() {
    let home = tempfile::tempdir().unwrap();
    let engine = || LocalEngine::new(Locations::under(home.path())).offline();
    fixture::populate(&home.path().join(".claude/skills"));
    let direct = engine();
    Replay(|request| super::answer(&direct, request).unwrap()).run();

    let other = tempfile::tempdir().unwrap();
    fixture::populate(&other.path().join(".claude/skills"));
    let service = LocalEngine::new(Locations::under(other.path())).offline();
    let (client, server) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let worker = thread::spawn(move || super::talk(&service, server));
    let mut client = Connection::new(client).unwrap();
    Replay(|request: Request| {
        client.send(&request).unwrap();
        client.receive(1 << 20).unwrap().unwrap()
    })
    .run();
    drop(client);
    worker.join().unwrap().unwrap();
}
