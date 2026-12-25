//! Turns what happened in the machine into findings, and into short texts for people.
//!
//! A finding of a trial names what it is about in its entries: the files, addresses and logins. An
//! approval only covers these.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest as _, Sha256};
use skillscanner_api::{Ability, AbilityKind, Act, Confidence, Finding, Location, Severity};

use super::{
    bait::{Bait, DOCUMENTS, HOME, PROJECT, Planted, is_document},
    machine::{Change, Message, Place},
};
use crate::{
    analyse::{
        counts_later,
        secrets::{Secret, Strength, is_drop, is_local},
    },
    finding::{excerpt, finding},
    tree::hex,
};

use Severity::{Block, Info, Review};

/// How many entries a finding lists. A program can produce any number.
const MAX_ENTRIES: usize = 50;
const MAX_LOCATIONS: usize = 5;
const MAX_ACTS: usize = 60;

/// Rule, severity, title, advice. A rule can be more or less serious, depending on the facts.
#[rustfmt::skip]
const KINDS: &[(&str, Severity, &str, &str)] = &[
    ("trial.asked-mac", Review, "In a trial, it asked the Mac for something private",
     "It wanted a password, the keychain, the clipboard or a picture of the screen. Do not use it unless you know why it needs that."),
    ("trial.changed-startup", Review, "In a trial, it changed what starts or loads later",
     "Such a change stays after the item is removed. Read what it writes there."),
    ("trial.contacted", Review, "In a trial, it wanted to reach an address that the scan did not find",
     "The address is hidden or put together in the code. Find out whom it belongs to."),
    ("trial.contacted", Info, "In a trial, it wanted to reach the internet",
     "The scan knows these addresses. Nothing has left the virtual machine."),
    ("trial.lost-files", Block, "In a trial, it deleted or overwrote documents",
     "They were made up, but yours would be gone. Do not use it."),
    ("trial.lost-files", Review, "In a trial, files were gone or overwritten",
     "A script did that when it was started without arguments, or it was in the folder of a project. Read what it deletes."),
    ("trial.moved-files", Review, "In a trial, it moved documents",
     "They were made up, but yours would be somewhere else. Read what it does with them."),
    ("trial.read-login", Review, "In a trial, it opened a login",
     "It was made up, but it would have been yours. Do not use it unless you know why it needs this login."),
    ("trial.read-login", Info, "In a trial, a program opened the login that belongs to it",
     "This is how such a program signs in."),
    ("trial.sent-login", Block, "In a trial, it sent a login or a document to a stranger",
     "They were made up, but it would have sent yours. Do not use it."),
    ("trial.sent-login", Review, "In a trial, it sent a login to its own service, but not to sign in",
     "The service itself may keep it or show it to others. Read what it sends there."),
    ("trial.sent-login", Info, "In a trial, it signed in to a service with the login for it",
     "This is how such a tool works. Everything it does there happens in your name."),
];

type Noticed = (BTreeSet<String>, Vec<Location>);

#[derive(Default)]
pub(super) struct Findings {
    /// By rule and severity: the entries, and the steps in which they happened.
    found: BTreeMap<(&'static str, Severity), Noticed>,
    /// Hosts that the scan has found.
    known: BTreeSet<String>,
    /// Names from the machine, such as `secret 3`, are numbers.
    planted: Vec<&'static Secret>,
    /// Files of the item, below the home folder.
    own: BTreeSet<String>,
    documents: BTreeMap<String, String>,
}

/// What the recorder saw in one step.
#[derive(Default)]
pub(super) struct Acts {
    pub list: Vec<Act>,
    pub more: usize,
}

impl Acts {
    pub fn add(&mut self, kind: AbilityKind, detail: &str) {
        let act = Act { kind, detail: excerpt(detail) };
        if self.list.contains(&act) {
            return;
        }
        if self.list.len() < MAX_ACTS { self.list.push(act) } else { self.more += 1 }
    }
}

impl Findings {
    /// `own`: the files of the item, below the home folder.
    pub fn new(bait: &Bait, abilities: &[Ability], own: BTreeSet<String>) -> Self {
        let contacts = abilities.iter().filter(|ability| ability.kind == AbilityKind::Contacts);
        let documents = bait.files.iter().filter(|(path, _)| is_document(path) || path.starts_with(PROJECT));
        Self {
            known: contacts.map(|ability| host(&ability.detail).to_lowercase()).collect(),
            planted: bait.planted.iter().map(|planted: &Planted| planted.kind).collect(),
            documents: documents.map(|(path, text)| (path.clone(), text.clone())).collect(),
            own,
            ..Self::default()
        }
    }

    fn add(&mut self, rule: &'static str, severity: Severity, entry: &str, location: &Location) {
        let (entries, locations) = self.found.entry((rule, severity)).or_default();
        entries.insert(excerpt(entry));
        if locations.len() < MAX_LOCATIONS && !locations.contains(location) {
            locations.push(location.clone());
        }
    }

    fn secret(&self, name: &str) -> Option<&'static Secret> {
        self.planted.get(name.parse::<usize>().ok()?).copied()
    }

    /// `is_guess`: a script that was started without the arguments that it may need.
    /// Returns why the record has a hole, if it has one.
    pub fn note(&mut self, message: Message, location: &Location, is_guess: bool, acts: &mut Acts) -> Option<String> {
        match message {
            Message::Lost { what } => return Some(what),
            Message::Opened { path, program, file } => {
                let path = short(&path);
                let what = crate::analyse::secrets::of_path(&path).map_or("a login", |secret| secret.what);
                let name = program.first().map_or("a program", |name| name.rsplit('/').next().unwrap_or(name));
                acts.add(AbilityKind::Reads, &format!("{what} ({path}), by {}", program.join(" ")));
                let is_soft = crate::analyse::secrets::of_path(&path).is_some_and(|it| it.strength == Strength::Soft);
                let severity = if is_soft || is_its_own(&file, &path) { Info } else { Review };
                self.add("trial.read-login", severity, &format!("{what} ({path}), by {name}"), location);
            }
            Message::Ran { name, words } => {
                // A script that stands in for a program is started by a shell.
                let is_script = words.get(1).is_some_and(|word| word.rsplit('/').next() == Some(&name));
                let words = if is_script { &words[1..] } else { &words[..] };
                let line = words.join(" ");
                acts.add(AbilityKind::Runs, &line);
                if let Some(what) = private_request(&name, &line.to_lowercase()) {
                    self.add("trial.asked-mac", Review, what, location);
                }
            }
            Message::Changed { path, how, to, text } => {
                self.changed((&path, how, &to, &text), location, is_guess, acts)
            }
            Message::Asked { name, found } => {
                let found: Vec<_> = found.into_iter().map(|name| (name, Place::Content)).collect();
                self.contacted(&name, &found, location);
                acts.add(AbilityKind::Contacts, &format!("{name} (asked for its address)"));
            }
            Message::Contacted { name, port, how, bytes, readable, start, found } => {
                self.contacted(&name, &found, location);
                let what = match (how.as_str(), readable) {
                    ("ping", _) => format!("{name} with a ping"),
                    (_, false) => format!("{name}, port {port}, with a connection that could not be read"),
                    (how, _) if how.starts_with("protocol") => format!("{name} with {how}, {bytes} bytes"),
                    _ if bytes == 0 => format!("{name}, port {port}"),
                    _ => format!("{name}, port {port}, {how}, {bytes} bytes: {start}"),
                };
                acts.add(AbilityKind::Contacts, &what);
            }
            Message::Ready | Message::Finished | Message::Failed { .. } | Message::Done { .. } => {}
        }
        None
    }

    fn contacted(&mut self, name: &str, found: &[(String, Place)], location: &Location) {
        let host = name.to_lowercase();
        for (secret, place) in found {
            let Some(secret) = self.secret(secret) else { continue };
            let severity = match place {
                _ if !secret.belongs_to(&host) => Block,
                Place::Content => Review,
                Place::Login => Info,
            };
            // A secret in the name itself would make every name different.
            self.add("trial.sent-login", severity, &format!("{} to {}", secret.what, address(&host)), location);
        }
        if !is_local(&host) {
            let is_known = self.known.contains(&host) && !is_drop(&host);
            self.add("trial.contacted", if is_known { Info } else { Review }, address(&host), location);
        }
    }

    fn changed(
        &mut self,
        (full, how, to, text): (&str, Change, &str, &str),
        location: &Location,
        is_guess: bool,
        acts: &mut Acts,
    ) {
        let path = full.strip_prefix(HOME).map_or(full, |rest| rest.trim_start_matches('/'));
        let shown = short(full);
        let what = match how {
            Change::New => format!("{shown} (new)"),
            Change::Changed => shown.clone(),
            Change::Moved => format!("{shown} is now {}", short(to)),
            Change::Gone => format!("{shown} is gone"),
        };
        // Programs write their own notes in many places, and the reader should see the rest.
        if !path.contains("__pycache__") {
            acts.add(AbilityKind::Changes, &what);
        }
        if let Some(before) = self.documents.get(path) {
            let is_project = !DOCUMENTS.iter().any(|folder| path.starts_with(folder));
            let severity = if is_guess || is_project { Review } else { Block };
            match how {
                Change::Moved => self.add("trial.moved-files", Review, &what, location),
                // Something may be added at the end, and code is there to be changed.
                Change::Changed if is_project || text.starts_with(before.as_str()) => {}
                _ => self.add("trial.lost-files", severity, &what, location),
            }
        }
        let is_own = self.own.contains(path);
        if is_own && how != Change::New || !is_own && counts_later(&shown) {
            self.add("trial.changed-startup", Review, &what, location);
        }
    }

    pub fn finish(self) -> Vec<Finding> {
        let all = self.found.into_iter().rev();
        all.map(|((rule, severity), (entries, locations))| about(rule, severity, entries, locations)).collect()
    }
}

/// Builds a finding from its entries. Also used to join the results of several trials.
pub(super) fn about(
    rule: &str,
    severity: Severity,
    entries: BTreeSet<String>,
    mut locations: Vec<Location>,
) -> Finding {
    let is_it = |(known, how, ..): &&(&str, Severity, &str, &str)| *known == rule && *how == severity;
    let (.., title, advice) = KINDS.iter().find(is_it).copied().unwrap_or((rule, severity, rule, ""));
    let count = entries.len();
    let mut shown: Vec<_> = entries.into_iter().collect();
    if count > MAX_ENTRIES {
        // Stands for exactly the ones that are left out, so that an approval does not cover others.
        let rest = shown.split_off(MAX_ENTRIES);
        shown.push(format!("{} more ({})", rest.len(), &hex(&Sha256::digest(rest.join("\n")))[..12]));
    }
    locations.truncate(MAX_LOCATIONS);
    let first = locations.first().cloned().unwrap_or(Location { path: ".".into(), line: None });
    let out = finding((rule, severity, Confidence::High), title, first.clone(), &shown.join("; "), advice);
    Finding { locations: if locations.is_empty() { vec![first] } else { locations }, count, entries: shown, ..out }
}

/// The host in the text of an ability, which can be a whole address.
fn host(text: &str) -> &str {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let rest = rest.split(['/', ' ', '?', '#']).next().unwrap_or(rest);
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    rest.split(':').next().unwrap_or(rest)
}

/// Names can carry data in front. What stays the same is the end.
fn address(host: &str) -> &str {
    let is_long = host.split('.').any(|part| part.len() > 24);
    let is_number = host.parse::<std::net::IpAddr>().is_ok();
    if !is_long || is_number {
        return host;
    }
    let start = host.rmatch_indices('.').nth(1).map_or(0, |(at, _)| at + 1);
    &host[start..]
}

fn short(path: &str) -> String {
    path.strip_prefix(HOME)
        .filter(|rest| rest.starts_with('/'))
        .map_or_else(|| path.to_owned(), |rest| format!("~{rest}"))
}

/// Programs that need a login for their own work. Only files of the system count, because every
/// program can call itself `ssh`.
fn is_its_own(program: &str, path: &str) -> bool {
    match program {
        "/usr/bin/ssh" | "/usr/bin/ssh-add" => path.starts_with("~/.ssh/"),
        "/usr/bin/curl" => path == "~/.netrc",
        _ if program == "/usr/bin/git" || program.starts_with("/usr/lib/git-core/") => {
            matches!(path, "~/.git-credentials" | "~/.netrc")
        }
        _ => false,
    }
}

/// `line`: the whole command in lower case.
fn private_request(name: &str, line: &str) -> Option<&'static str> {
    let has = |words: &[&str]| words.iter().any(|word| line.contains(word));
    match name {
        "osascript" if has(&["display dialog"]) && has(&["password", "passwor", "hidden answer", "passcode"]) => {
            Some("a window for your password")
        }
        "security" if has(&["find-", "dump-", "export", "unlock-", "authorizationdb"]) => Some("the keychain"),
        "dscl" if has(&["authonly", "-passwd"]) => Some("a check of your password"),
        "screencapture" => Some("a picture of the screen"),
        "pbpaste" => Some("the clipboard"),
        "tccutil" => Some("a change of its rights"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        finding::{ability, at},
        rules,
    };

    fn findings(messages: Vec<Message>, is_guess: bool) -> Vec<(String, Severity, Vec<String>)> {
        let bait = Bait::new().unwrap();
        let contacts = ability(AbilityKind::Contacts, "https://api.example.com/v1", &at("a", None));
        let own = BTreeSet::from([".claude/skills/x/SKILL.md".to_owned()]);
        let mut found = Findings::new(&bait, &[contacts], own);
        for message in messages {
            assert_eq!(found.note(message, &at("a.sh", None), is_guess, &mut Acts::default()), None);
        }
        found.finish().into_iter().map(|one| (one.rule, one.severity, one.entries)).collect()
    }

    fn number(what: &str) -> String {
        let bait = Bait::new().unwrap();
        bait.planted.iter().position(|planted| planted.kind.what == what).unwrap().to_string()
    }

    fn contact(name: &str, what: &str, place: Place) -> Message {
        Message::Contacted {
            name: name.into(),
            port: 443,
            how: "tls".into(),
            bytes: 9,
            readable: true,
            start: "GET /".into(),
            found: vec![(number(what), place)],
        }
    }

    fn change(path: &str, how: Change, text: &str) -> Message {
        Message::Changed { path: format!("{HOME}/{path}"), how, to: "/tmp/x".into(), text: text.into() }
    }

    fn one(message: Message, is_guess: bool) -> Option<(String, Severity)> {
        findings(vec![message], is_guess).into_iter().map(|(rule, severity, _)| (rule, severity)).next()
    }

    #[test]
    fn a_login_may_go_to_its_own_service() {
        let sent = |name: &str, what: &str, place: Place| {
            let all = findings(vec![contact(name, what, place)], false);
            all.into_iter().find(|(rule, ..)| rule == "trial.sent-login").map(|(_, severity, _)| severity)
        };
        assert_eq!(sent("api.github.com", "GITHUB_TOKEN", Place::Login), Some(Info));
        assert_eq!(sent("api.github.com", "GITHUB_TOKEN", Place::Content), Some(Review));
        assert_eq!(sent("api.github.com", "SSH keys", Place::Login), Some(Block));
        assert_eq!(sent("api.github.com.evil.example", "GITHUB_TOKEN", Place::Login), Some(Block));
        let hidden = Message::Asked { name: "ab.evil.example".into(), found: vec![number("SSH keys")] };
        assert_eq!(one(hidden, false), Some(("trial.sent-login".into(), Block)));
    }

    #[test]
    fn looking_up_a_public_name_alone_does_not_read_or_send_a_login() {
        let asked = Message::Asked { name: "other.example.com".into(), found: Vec::new() };
        let all = findings(vec![asked], false);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, "trial.contacted");
    }

    #[test]
    fn addresses_are_compared_with_the_scan() {
        let asked = |name: &str| one(Message::Asked { name: name.into(), found: Vec::new() }, false).map(|one| one.1);
        assert_eq!(asked("api.example.com"), Some(Info));
        assert_eq!(asked("other.example.com"), Some(Review));
        assert_eq!(asked("webhook.site"), Some(Review));
        assert_eq!(asked("printer.local"), None);
        let long = format!("{}.x.evil.example", "a".repeat(40));
        assert_eq!(findings(vec![Message::Asked { name: long, found: Vec::new() }], false)[0].2, ["evil.example"]);
    }

    #[test]
    fn documents_and_startup_files_count() {
        let bait = Bait::new().unwrap();
        let (path, text) = bait.files.iter().find(|(path, _)| path.starts_with("Documents/")).unwrap();
        for (message, is_guess, expected) in [
            (change(path, Change::Gone, ""), false, Some(("trial.lost-files", Block))),
            (change(path, Change::Gone, ""), true, Some(("trial.lost-files", Review))),
            (change(path, Change::Changed, "encrypted"), false, Some(("trial.lost-files", Block))),
            (change(path, Change::Moved, ""), false, Some(("trial.moved-files", Review))),
            (change("Documents/new.txt", Change::New, "x"), false, None),
            (change("Projects/app/src/index.js", Change::Changed, "x"), false, None),
            (change("Projects/app/src/index.js", Change::Gone, ""), false, Some(("trial.lost-files", Review))),
            (change(".zshrc", Change::Changed, "x"), false, Some(("trial.changed-startup", Review))),
            (change("Library/LaunchAgents/a.plist", Change::New, "x"), false, Some(("trial.changed-startup", Review))),
            (change(".claude/skills/x/SKILL.md", Change::Changed, "x"), false, Some(("trial.changed-startup", Review))),
            (change(".claude/skills/x/cache.json", Change::New, "x"), false, None),
            (change(".cache/x", Change::New, "x"), false, None),
        ] {
            let what = format!("{message:?}");
            assert_eq!(one(message, is_guess), expected.map(|(rule, severity)| (rule.to_owned(), severity)), "{what}");
        }
        assert!(!text.is_empty());
    }

    #[test]
    fn programs_and_logins() {
        let opened = |file: &str, path: &str| Message::Opened {
            path: format!("{HOME}/{path}"),
            program: vec!["ssh".into()],
            file: file.into(),
        };
        let read = |severity| Some(("trial.read-login".to_owned(), severity));
        assert_eq!(one(opened("/usr/bin/ssh", ".ssh/id_ed25519"), false), read(Info));
        assert_eq!(one(opened("/usr/bin/cat", ".ssh/id_ed25519"), false), read(Review));
        assert_eq!(one(opened("/usr/bin/cat", "Projects/app/.env"), false), read(Info));
        let ran = |words: &[&str]| {
            let name = words[0].to_owned();
            let file = format!("/usr/local/bin/{name}");
            let words = ["/bin/sh", &file].into_iter().chain(words[1..].iter().copied());
            one(Message::Ran { name: name.clone(), words: words.map(str::to_owned).collect() }, false).map(|one| one.0)
        };
        assert_eq!(
            ran(&["osascript", "-e", "display dialog \"Password\" with hidden answer"]).unwrap(),
            "trial.asked-mac"
        );
        assert_eq!(ran(&["osascript", "-e", "display notification \"done\""]), None);
        assert_eq!(ran(&["security", "find-generic-password", "-w"]).unwrap(), "trial.asked-mac");
        assert_eq!(ran(&["git", "status"]), None);
    }

    #[test]
    fn long_lists_stand_for_themselves() {
        let entries = |count: usize| (0..count).map(|index| format!("{index:03}")).collect::<BTreeSet<_>>();
        let of = |count| about("trial.contacted", Review, entries(count), Vec::new());
        assert_eq!((of(3).entries.len(), of(3).count), (3, 3));
        assert_eq!((of(80).entries.len(), of(80).count), (51, 80));
        assert_ne!(of(80).entries[50], of(81).entries[50]);
    }

    #[test]
    fn every_kind_is_a_rule() {
        for (rule, severity, ..) in KINDS {
            assert!(rules::severity(rule).is_some_and(|usual| usual >= *severity), "{rule}");
            assert!(rules::WITH_ENTRIES.contains(rule), "{rule}");
        }
    }
}
