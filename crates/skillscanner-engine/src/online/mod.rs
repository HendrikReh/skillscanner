//! The only place that talks to servers other than git's. Nothing here runs unless a request names
//! the check, and a failed check never looks like a good answer.

mod claude;
mod osv;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use skillscanner_api::{Error, Finding, ItemReport, Lookup, OnlineCheck};
use tokio::runtime::{Builder, Runtime};

use crate::{analyse::Needs, tree::Tree};
use claude::Claude;
pub(crate) use claude::Reviews;
use osv::Osv;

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
    pub fn share(&self, from: &ItemReport, to: &ItemReport) {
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
