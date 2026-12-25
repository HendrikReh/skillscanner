//! What trials have found, by the content of the item. Without it, the next scan of the same files
//! would look better than what is known about them.

use std::{
    collections::BTreeSet,
    fs::File,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use skillscanner_api::{Finding, Gap, ItemReport};

use super::{Subject, findings::about};
use crate::{
    rules,
    store::{private_folder, write_json},
    tree::{Tree, read_file},
};

const MAX_BYTES: u64 = 4 << 20;
const UNAVAILABLE: &str = "saved trial evidence is incomplete";
pub(super) const TOOL_TEXT: &str = "trial.tool-text";

#[derive(Clone, Debug, Default)]
pub(crate) struct Results {
    /// `None` keeps nothing.
    folder: Option<PathBuf>,
}

impl Results {
    /// `data`: Skillscanner's own folder.
    pub fn at(data: &Path) -> Self {
        Self { folder: Some(data.join("trials")) }
    }

    fn file(&self, hash: &str) -> Option<PathBuf> {
        let is_hash = hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit());
        self.folder.as_ref().filter(|_| is_hash).map(|folder| folder.join(format!("{hash}.json")))
    }

    fn of(&self, hash: &str) -> Result<Vec<Finding>, String> {
        let Some(file) = self.file(hash) else { return Ok(Vec::new()) };
        let data = match read_file(&file, MAX_BYTES) {
            Ok((data, _)) => data,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.to_string()),
        };
        let found: Vec<Finding> = serde_json::from_slice(&data).map_err(|error| error.to_string())?;
        if found.iter().any(|finding| !finding.rule.starts_with("trial.") || rules::severity(&finding.rule).is_none()) {
            return Err("unrecognised trial rule".into());
        }
        Ok(found)
    }

    // Two unrelated settings entries can have identical (even empty) file trees.
    pub fn file_backed(tree: &Tree, referenced: bool) -> bool {
        !referenced && !tree.files.is_empty()
    }

    /// Older trials and settings-only commands use the effective configuration hash.
    pub fn add_to(&self, report: &mut ItemReport, files: Option<&str>) {
        let mut evidence = Vec::new();
        for key in files.into_iter().chain([report.content_hash.as_str()]) {
            let checked = self.of(key).and_then(|found| {
                evidence = joined(std::mem::take(&mut evidence), found);
                let Some(file) = self.file(key) else { return Ok(()) };
                match file.with_extension("overflow").try_exists() {
                    Ok(false) => Ok(()),
                    Ok(true) => Err("more observations than could be saved".into()),
                    Err(error) => Err(error.to_string()),
                }
            });
            if let Err(error) = checked {
                report.coverage.gaps.push(Gap {
                    path: ".".into(),
                    files: 0,
                    reason: format!("{UNAVAILABLE}: {error}"),
                });
            }
        }
        report.findings.extend(evidence);
    }

    /// Return the observations even when persistence fails. A later scan can report a
    /// storage gap, but the current trial already has this evidence in memory.
    pub fn record(&self, subject: &Subject, report: &mut ItemReport, new: Vec<Finding>) -> Result<(), String> {
        let key = if Self::file_backed(&subject.tree, subject.referenced) {
            subject.tree.hash()
        } else {
            report.content_hash.clone()
        };
        let saved = self.keep(&key, new.clone());
        let mut previous = Vec::new();
        report.findings.retain(|finding| {
            let trial = finding.rule.starts_with("trial.");
            if trial {
                previous.push(finding.clone());
            }
            !trial
        });
        let (found, result) = match saved {
            Ok(all) => (all, Ok(())),
            Err(error) => (new, Err(error)),
        };
        report.findings.extend(joined(previous, found));
        result
    }

    pub fn incomplete(report: &ItemReport) -> bool {
        report.coverage.gaps.iter().any(|gap| gap.reason.starts_with(UNAVAILABLE))
    }

    /// The caller holds this guard through the filesystem transaction.
    pub fn verify_install(&self, report: &ItemReport, tree: &Tree) -> Result<File, String> {
        let guard = self.lock()?;
        let mut current = report.clone();
        let mut planned = std::mem::take(&mut current.findings);
        planned.retain(|f| f.rule.starts_with("trial."));
        for finding in &mut planned {
            if let Some(change) = finding.policy.take() {
                finding.severity = change.severity;
            }
        }
        let files = Self::file_backed(tree, false).then(|| tree.hash());
        self.add_to(&mut current, files.as_deref());
        // Policy can also reorder the findings.
        for findings in [&mut current.findings, &mut planned] {
            findings.sort_by(|a, b| {
                (&a.rule, a.severity, &a.title, &a.entries).cmp(&(&b.rule, b.severity, &b.title, &b.entries))
            });
        }
        if Self::incomplete(&current) || current.findings != planned {
            return Err("Trial evidence changed or is incomplete. Review a new installation plan.".into());
        }
        Ok(guard)
    }

    fn lock(&self) -> Result<File, String> {
        let folder = self.folder.as_deref().ok_or("missing trial data folder")?;
        folder.parent().map_or(Ok(()), private_folder).map_err(|error| error.to_string())?;
        private_folder(folder).map_err(|error| error.to_string())?;
        // The VM lock has already been released. Protect the entire read/merge/write.
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(folder.join("lock"))
            .map_err(|error| error.to_string())?;
        lock.lock().map_err(|error| error.to_string())?;
        Ok(lock)
    }

    fn keep(&self, hash: &str, new: Vec<Finding>) -> Result<Vec<Finding>, String> {
        let Some(file) = self.file(hash) else { return Ok(new) };
        if new.is_empty() {
            return self.of(hash);
        }
        let _lock = self.lock()?;
        let all = joined(self.of(hash)?, new);
        if serde_json::to_vec(&all).map_err(|error| error.to_string())?.len() as u64 > MAX_BYTES {
            // Preserve the last readable findings. A separate bounded marker makes
            // the missing observations visible even to new processes.
            write_json(&file.with_extension("overflow"), &true)?;
            return Err("the combined trial evidence exceeds 4 MiB".into());
        }
        write_json(&file, &all)?;
        Ok(all)
    }
}

/// A later trial adds to what is known, and takes nothing away.
fn joined(mut all: Vec<Finding>, new: Vec<Finding>) -> Vec<Finding> {
    for finding in new {
        if finding.rule == TOOL_TEXT {
            if !all.iter().any(|old| {
                old.rule == TOOL_TEXT
                    && old.title == finding.title
                    && old.severity == finding.severity
                    && old.entries == finding.entries
            }) {
                all.push(finding);
            }
            continue;
        }
        let same = all
            .iter_mut()
            .find(|old| (&old.rule, old.severity, &old.title) == (&finding.rule, finding.severity, &finding.title));
        match same {
            Some(old) => {
                let entries: BTreeSet<_> = old.entries.iter().chain(&finding.entries).cloned().collect();
                let mut locations = old.locations.clone();
                locations.extend(finding.locations.iter().filter(|new| !old.locations.contains(new)).cloned());
                *old = about(&finding.rule, finding.severity, entries, locations);
            }
            None => all.push(finding),
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use skillscanner_api::Severity;

    use super::*;

    fn contacted(hosts: &[&str]) -> Finding {
        let entries = hosts.iter().map(|host| (*host).to_owned()).collect();
        about("trial.contacted", Severity::Review, entries, Vec::new())
    }

    #[test]
    fn later_trials_add() {
        let folder = tempfile::tempdir().unwrap();
        let results = Results::at(&folder.path().join("data"));
        let hash = "a".repeat(64);
        results.keep(&hash, vec![contacted(&["b.example"])]).unwrap();
        results.keep(&hash, Vec::new()).unwrap();
        results.keep(&hash, vec![contacted(&["a.example"])]).unwrap();
        let found = results.of(&hash).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((&found[0].entries[..], found[0].count), (&["a.example".to_owned(), "b.example".into()][..], 2));
        assert!(results.of(&"b".repeat(64)).unwrap().is_empty() && results.of("../x").unwrap().is_empty());
        assert!(results.keep("../x", vec![contacted(&["a"])]).is_ok() && !folder.path().join("x.json").exists());
    }

    #[test]
    fn damaged_evidence_is_never_replaced_with_a_clean_slate() {
        let folder = tempfile::tempdir().unwrap();
        let results = Results::at(&folder.path().join("data"));
        let hash = "c".repeat(64);
        results.keep(&hash, vec![contacted(&["original"])]).unwrap();
        let file = results.file(&hash).unwrap();
        let original = std::fs::read(&file).unwrap();
        let mut too_big = contacted(&["new"]);
        too_big.evidence = "x".repeat(MAX_BYTES as usize);
        too_big.rule = TOOL_TEXT.into();
        assert!(results.keep(&hash, vec![too_big]).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), original);
        for damaged in [b"invalid".to_vec(), vec![b' '; MAX_BYTES as usize + 1]] {
            std::fs::write(&file, &damaged).unwrap();
            assert!(results.of(&hash).is_err());
            assert!(results.keep(&hash, vec![contacted(&["new"])]).is_err());
            assert_eq!(std::fs::read(&file).unwrap(), damaged);
        }
    }

    #[test]
    fn simultaneous_trials_do_not_discard_each_others_findings() {
        let folder = tempfile::tempdir().unwrap();
        let results = Results::at(&folder.path().join("data"));
        let hash = "d".repeat(64);
        std::thread::scope(|scope| {
            for i in 0..8 {
                let (results, hash) = (&results, &hash);
                scope.spawn(move || results.keep(hash, vec![contacted(&[&format!("host-{i}")])]).unwrap());
            }
        });
        assert_eq!(results.of(&hash).unwrap()[0].entries.len(), 8);
    }
}
