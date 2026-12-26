//! The only place that talks to servers other than git's. Nothing here runs unless a request names
//! the check, and a failed check never looks like a good answer.

mod claude;
mod osv;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use skillscanner_api::{ComparisonModels, Error, Finding, ItemReport, Lookup, OnlineCheck, TaskModels};
use tokio::runtime::{Builder, Runtime};

use crate::{analyse::Needs, tree::Tree};
use claude::Claude;
pub(crate) use claude::Reviews;
use osv::Osv;
pub(crate) use worker::{Verdict, Winner, Worked};

/// Check the host and optional port without contacting a server. Reject spellings
/// that a URL parser would silently rewrite, such as a shortened numeric IP.
pub(crate) fn canonical_https_authority(host: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(&format!("https://{host}/")) else { return false };
    let Some(name) = url.host_str() else { return false };
    let authority = host.to_ascii_lowercase();
    let Some(port) = authority.strip_prefix(name) else { return false };
    if !name.starts_with('[')
        && name
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-'))
    {
        return false;
    }
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.parse::<u16>().is_ok_and(|number| number != 0 && p == number.to_string()))
}

/// The permission to use the network, and the ways to use it. Everything that contacts a server asks
/// for it, git included. Only [`LocalEngine`](crate::LocalEngine) makes one, and never when it is
/// offline.
pub(crate) struct Online {
    checks: BTreeSet<OnlineCheck>,
    runtime: Runtime,
    osv: Osv,
    claude: Option<Claude>,
    memory: Memory,
}

/// What the checks have found since the engine was started. Without it, the next scan of the same
/// files would look better than the last one, because it does not ask again.
#[derive(Clone, Default)]
pub(crate) struct Memory(Arc<Mutex<HashMap<Key, Known>>>);

/// The item and its content.
type Key = (String, String);
type Known = BTreeMap<OnlineCheck, (Lookup, Vec<Finding>)>;

const MAX_KNOWN: usize = 10_000;
/// How long a download may stand still.
const CONNECT: Duration = Duration::from_secs(30);

impl Memory {
    fn of(&self, report: &ItemReport) -> Known {
        let key = (report.item.id.clone(), report.content_hash.clone());
        self.0.lock().unwrap_or_else(PoisonError::into_inner).get(&key).cloned().unwrap_or_default()
    }

    fn keep(&self, report: &ItemReport, lookup: &Lookup, findings: &[Finding]) {
        let key = (report.item.id.clone(), report.content_hash.clone());
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= MAX_KNOWN {
            all.clear();
        }
        all.entry(key).or_default().insert(lookup.check, (lookup.clone(), findings.to_vec()));
    }

    /// Another agent uses the same files, so they were only checked once.
    pub fn share(&self, from: &ItemReport, to: &mut ItemReport) {
        for lookup in &mut to.lookups {
            lookup.reused = true;
            lookup.sent = "nothing now, because another agent uses the same files".into();
        }
        for (lookup, findings) in self.of(from).values() {
            self.keep(to, lookup, findings);
        }
    }

    /// Adds what other checks have found in exactly this item before.
    ///
    /// `with_failed`: also those that failed. They matter as long as the user asks for more, because
    /// another check does not make up for them.
    pub fn add_to(&self, report: &mut ItemReport, with_failed: bool) {
        for (check, (mut lookup, findings)) in self.of(report) {
            let is_empty = lookup.problem.is_some() && findings.is_empty();
            if report.lookups.iter().any(|lookup| lookup.check == check) || is_empty && !with_failed {
                continue;
            }
            lookup.reused = true;
            lookup.sent = "nothing now, because it was asked before".into();
            report.lookups.push(lookup);
            report.findings.extend(findings);
        }
        report.lookups.sort_by_key(|lookup| lookup.check);
    }
}

impl Online {
    /// `is_offline` has to be given here, so that nobody can forget to ask.
    ///
    /// # Errors
    /// In offline mode, or if a check cannot work at all.
    pub fn new(is_offline: bool, checks: &[OnlineCheck]) -> Result<Self, Error> {
        if is_offline {
            return Err(Error::InvalidRequest("This needs the network, but offline mode is on.".into()));
        }
        let internal = |error: &dyn fmt::Display| Error::Internal(format!("the network cannot be used: {error}"));
        // Several threads can use it at the same time.
        let runtime = Builder::new_current_thread().enable_all().build().map_err(|error| internal(&error))?;
        let checks: BTreeSet<_> = checks.iter().copied().collect();
        let claude = checks.contains(&OnlineCheck::Ai).then(Claude::new).transpose().map_err(Error::InvalidRequest)?;
        Ok(Self { checks, runtime, osv: Osv::new(), claude, memory: Memory::default() })
    }

    /// Uses earlier reviews of the same text, and keeps all that is new.
    #[must_use]
    pub fn remembering(mut self, reviews: &Reviews, memory: &Memory) -> Self {
        if let Some(claude) = &mut self.claude {
            claude.reviews = reviews.clone();
        }
        self.memory = memory.clone();
        self
    }

    /// Gets a file of a known size. Whoever asks has to check its sum.
    pub fn download(&self, url: &str, size: usize, cancel: &AtomicBool) -> Result<Vec<u8>, String> {
        let client = reqwest::Client::builder().https_only(true).connect_timeout(CONNECT).read_timeout(CONNECT);
        let client = client.build().map_err(|error| error.to_string())?;
        let text = |error: reqwest::Error| error.without_url().to_string();
        let answer = async {
            let mut answer =
                client.get(url).send().await.and_then(reqwest::Response::error_for_status).map_err(text)?;
            let mut data = Vec::with_capacity(size);
            while let Some(part) = answer.chunk().await.map_err(text)? {
                if data.len() + part.len() > size {
                    return Err("it is longer than expected".to_owned());
                }
                data.extend(part);
            }
            Ok(data)
        };
        self.runtime.block_on(unless_cancelled(cancel, "it was stopped".to_owned(), answer))
    }

    fn claude(&self) -> Result<&Claude, String> {
        self.claude.as_ref().ok_or_else(|| "nobody has allowed to ask Claude".into())
    }

    /// The address that Claude is asked at.
    pub fn server(&self) -> String {
        self.claude.as_ref().map(Claude::server).unwrap_or_default()
    }

    pub fn comparison_tokens(&self) -> u64 {
        self.claude.as_ref().map_or(0, |client| client.comparison_tokens.load(Ordering::Relaxed))
    }

    pub fn comparison_models(&self) -> ComparisonModels {
        self.claude.as_ref().map_or_else(ComparisonModels::default, |client| {
            client.models.lock().unwrap_or_else(PoisonError::into_inner).clone()
        })
    }

    #[cfg(test)]
    pub fn comparison_events(&self) -> skillscanner_api::ComparisonEvents {
        self.comparison_models().events()
    }

    /// Claude does a task with commands that `run` runs. `skill` is what it knows about one.
    pub fn work(
        &self,
        task: &str,
        skill: Option<&str>,
        cancel: &AtomicBool,
        run: impl FnMut(&str) -> Result<String, String>,
    ) -> Result<Worked, String> {
        let claude = self.claude()?;
        let mut calls = Vec::new();
        let answer = claude.work(task, skill, &mut calls, run);
        let result = self.runtime.block_on(unless_cancelled(cancel, "it was stopped".to_owned(), answer));
        let mut models = claude.models.lock().unwrap_or_else(PoisonError::into_inner);
        if skill.is_some() || models.tasks.is_empty() {
            models.tasks.push(TaskModels::default());
        }
        let task = models.tasks.last_mut().expect("started a task");
        if skill.is_some() {
            task.with_skill = calls;
        } else {
            task.without_skill = calls;
        }
        result
    }

    /// Returns a task for a skill, and the tokens.
    pub fn propose(&self, text: &str, cancel: &AtomicBool) -> Result<(String, u64), String> {
        let claude = self.claude()?;
        let mut calls = Vec::new();
        let answer = claude.propose(text, &mut calls);
        let result = self.runtime.block_on(unless_cancelled(cancel, "it was stopped".to_owned(), answer));
        let mut models = claude.models.lock().unwrap_or_else(PoisonError::into_inner);
        models.proposal.extend(calls);
        result
    }

    /// Says which of two results is better, and returns the tokens.
    pub fn judge(&self, text: &str, cancel: &AtomicBool) -> Result<(Verdict, u64), String> {
        let claude = self.claude()?;
        let mut calls = Vec::new();
        let answer = claude.judge(text, &mut calls);
        let result = self.runtime.block_on(unless_cancelled(cancel, "it was stopped".to_owned(), answer));
        let mut models = claude.models.lock().unwrap_or_else(PoisonError::into_inner);
        if models.tasks.is_empty() {
            models.tasks.push(TaskModels::default());
        }
        models.tasks.last_mut().expect("started a task").judge = calls;
        result
    }

    pub fn has(&self, check: OnlineCheck) -> bool {
        self.checks.contains(&check)
    }

    /// Adds what the checks find to a finished report.
    pub fn check(&self, report: &mut ItemReport, tree: &Tree, needs: &Needs, cancel: &AtomicBool) {
        if self.has(OnlineCheck::Packages) {
            let (lookup, findings) = self.runtime.block_on(self.osv.check(needs, cancel));
            self.add(report, lookup, findings, cancel);
        }
        if let Some(claude) = &self.claude {
            let (lookup, findings) = self.runtime.block_on(claude.check(report, tree, cancel));
            self.add(report, lookup, findings, cancel);
        }
        // A scan of a repository uses the network as well, but asks nothing about the items.
        if !self.checks.is_empty() {
            self.memory.add_to(report, true);
        }
    }

    fn add(&self, report: &mut ItemReport, lookup: Lookup, mut findings: Vec<Finding>, cancel: &AtomicBool) {
        // A server that is down does not make an earlier answer wrong.
        let earlier = self.memory.of(report).remove(&lookup.check);
        if let Some((earlier, found)) = earlier.filter(|_| lookup.problem.is_some()) {
            findings.extend(found.into_iter().filter(|old| !findings.contains(old)).collect::<Vec<_>>());
            if earlier.problem.is_some() && !cancel.load(Ordering::Relaxed) {
                self.memory.keep(report, &lookup, &findings);
            }
        } else if !cancel.load(Ordering::Relaxed) {
            self.memory.keep(report, &lookup, &findings);
        }
        report.lookups.push(lookup);
        report.findings.extend(findings);
    }
}

/// Waits for an answer, unless the user stops the job.
async fn unless_cancelled<T, E>(
    cancel: &AtomicBool,
    stopped: E,
    answer: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let until_then = async {
        while !cancel.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        answer = answer => answer,
        () = until_then => Err(stopped),
    }
}

fn count(number: usize, thing: &str) -> String {
    format!("{number} {thing}{}", if number == 1 { "" } else { "s" })
}
