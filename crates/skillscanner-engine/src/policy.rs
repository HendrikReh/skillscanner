//! The optional file in which the user says how serious a rule is, and what is accepted.
//!
//! A hostile item could edit this file. So it can never hide anything: every change is part of the
//! report, a block is only accepted for exactly one content, and nothing makes up for parts that
//! were not checked. A policy inside a scanned item has no effect.
//!
//! What the user approves in a client is kept in the [`Store`], with the same limits.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use skillscanner_api::{Finding, ItemReport, PolicyChange, Severity};

use crate::{
    agents::Locations,
    config,
    rules::{self, WITH_ENTRIES},
    scan::decide,
    store::Store,
};

#[derive(Clone, Debug, Default)]
pub(crate) struct Policy {
    file: Option<PathBuf>,
    rules: BTreeMap<String, Severity>,
    accept: Vec<Accepted>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    rules: Option<BTreeMap<String, Severity>>,
    accept: Option<Vec<Accepted>>,
}

/// Findings that the user has looked at.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Accepted {
    /// The name, for people, and to notice that the content has changed.
    pub item: String,
    /// [`ItemReport::content_hash`]
    pub content: String,
    pub rules: Vec<String>,
    /// [`Finding::entries`]. What a public list says tomorrow is not accepted today.
    #[serde(default)]
    pub entries: Vec<String>,
    /// Trial rules can produce different severities for the same entry.
    #[serde(default)]
    pub severity: Option<Severity>,
    pub reason: String,
}

impl Accepted {
    fn covers(&self, finding: &Finding, original: Severity) -> bool {
        if finding.rule.starts_with("trial.") {
            // Legacy approvals pooled entries across rules and did not record severity.
            return self.severity == Some(original)
                && self.rules.len() == 1
                && self.rules[0] == finding.rule
                && !finding.entries.is_empty()
                && finding.entries.iter().all(|entry| self.entries.contains(entry));
        }
        self.rules.contains(&finding.rule) && finding.entries.iter().all(|entry| self.entries.contains(entry))
    }
}

impl Policy {
    /// Reads `path`, or the usual file if there is one.
    ///
    /// # Errors
    /// A policy that cannot be understood is never ignored: it may make a rule stricter.
    pub fn read(locations: &Locations, path: Option<&Path>) -> Result<Self, String> {
        let file = path.map_or_else(|| locations.config_file().with_file_name("policy.yaml"), Path::to_owned);
        let explain = |error: String| format!("the policy {}: {error}", file.display());
        let text = config::read_file::<Text>(&file, path.is_some()).map_err(explain)?;
        let mut policy = Self { file: text.is_some().then(|| file.clone()), ..Self::default() };
        if let Some(text) = text {
            policy.rules = text.rules.unwrap_or_default();
            policy.accept = text.accept.unwrap_or_default();
            policy.check().map_err(explain)?;
        }
        // A file that the user names is the whole policy, so that it gives the same result anywhere.
        if path.is_none() {
            policy.accept.extend(Store::at(&locations.data).accepted());
        }
        Ok(policy)
    }

    fn check(&self) -> Result<(), String> {
        let known = |rule: &str| {
            rules::severity(rule)
                .ok_or_else(|| format!("there is no rule {rule}. `skillscanner explain` lists them all"))
        };
        for (rule, severity) in &self.rules {
            if known(rule)? == Severity::Block && *severity < Severity::Block {
                return Err(format!(
                    "{rule} blocks, and that cannot be lowered for every item. Use `accept` for the one that you checked"
                ));
            }
        }
        for Accepted { item, content, rules, entries, severity, reason } in &self.accept {
            if content.len() != 64 || !content.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!("accept {item}: `content` must be the 64 characters that `--details` shows"));
            }
            if rules.is_empty() || reason.trim().is_empty() {
                return Err(format!("accept {item}: name the rules that you accept, and a reason"));
            }
            if rules.iter().any(|rule| rule.starts_with("trial.")) && (rules.len() != 1 || severity.is_none()) {
                return Err(format!("accept {item}: give one trial rule and its original severity per approval"));
            }
            rules.iter().try_for_each(|rule| known(rule).map(|_| ()))?;
            if let Some(rule) = rules.iter().find(|rule| entries.is_empty() && WITH_ENTRIES.contains(&rule.as_str())) {
                return Err(format!(
                    "accept {item}: {rule} needs `entries` as well: what exactly you accept, such as MAL-2024-1234 \
                     from a public list. `--format json` shows them all"
                ));
            }
        }
        Ok(())
    }

    /// The file, if there is one.
    pub fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// Changes the severities and with them the decision. Can be repeated.
    pub(crate) fn apply(&self, report: &mut ItemReport) {
        let accepted: Vec<_> =
            self.accept.iter().filter(|accepted| accepted.content.eq_ignore_ascii_case(&report.content_hash)).collect();
        for finding in &mut report.findings {
            let original = finding.policy.take().map_or(finding.severity, |change| change.severity);
            let accepted = accepted.iter().find(|accepted| accepted.covers(finding, original));
            let (severity, reason) = match (accepted, self.rules.get(&finding.rule)) {
                (Some(accepted), _) => (Severity::Info, Some(accepted.reason.clone())),
                // The same rule can be a review in one case and a block in another.
                (None, Some(_)) if original == Severity::Block => (original, None),
                (None, Some(severity)) => (*severity, None),
                (None, None) => (original, None),
            };
            finding.severity = severity;
            if severity != original {
                finding.policy = Some(PolicyChange { severity: original, reason });
            }
        }
        report.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.confidence.cmp(&a.confidence)));
        report.acceptance_expired =
            accepted.is_empty() && self.accept.iter().any(|accepted| accepted.item == report.item.name);
        report.decision = decide(report);
    }
}
