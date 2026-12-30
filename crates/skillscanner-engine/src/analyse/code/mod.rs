//! Works out what code would do, without running it.
//!
//! Each language has an evaluator that walks the syntax tree and follows values: what a variable
//! may hold, and whether that came from a secret, from the network or from an encoded text. What
//! programs, files and connections mean is the same for all languages and lives in [`Recorder`].
//!
//! This is an estimate. A program can always hide what it does well enough, so anything that cannot
//! be followed is recorded as a gap or as code that is only known when it runs.

mod apps;
mod env;
mod patterns;
pub(super) mod privacy;
mod programs;
mod python;
mod script;
pub(crate) mod secrets;
mod shell;
#[cfg(test)]
mod tests;
mod value;

use std::{
    cell::Cell,
    collections::{BTreeSet, HashMap},
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
};

use skillscanner_api::{AbilityKind, Confidence, Severity};
use tree_sitter::{Node, ParseOptions, Parser, Tree as SyntaxTree};

use secrets::{Secret, Strength};
use value::{Encoded, Taint, Value};

pub(super) use value::UNKNOWN;

/// Stands for an address that is only known when the code runs.
pub(super) const UNKNOWN_HOST: &str = "\u{fffc}";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Language {
    Shell,
    Python,
    JavaScript,
    TypeScript,
    /// TypeScript with HTML inside.
    Tsx,
    AppleScript,
    /// Searched for known patterns only. Holds the name to show.
    Other(&'static str),
}

/// Something that a rule objects to.
#[derive(Clone, Debug)]
pub(super) struct Hit {
    pub rule: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub line: u32,
    /// The line where the data comes from, if that is another one.
    pub from: Option<u32>,
    pub title: String,
    pub evidence: String,
    pub advice: &'static str,
}

/// A package that a command installs or runs.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Package {
    pub manager: Manager,
    /// As written, with version or address.
    pub name: String,
    pub line: u32,
    /// Runs at once, as with `npx`, rather than being installed.
    pub runs: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Manager {
    Npm,
    PyPi,
    Other(&'static str),
}

impl Manager {
    pub fn label(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Other(name) => name,
        }
    }
}

/// A file that the code runs or loads.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Use {
    pub path: String,
    pub line: u32,
    /// Runs it as a program. Otherwise it only loads it as a module.
    pub runs: bool,
}

/// What one piece of code does.
#[derive(Default)]
pub(super) struct Behaviour {
    pub hits: Vec<Hit>,
    pub privacy: skillscanner_api::DevicePrivacy,
    pub abilities: BTreeSet<(AbilityKind, String, u32)>,
    pub secrets: Vec<(&'static Secret, u32)>,
    /// Hosts, or [`UNKNOWN`] for an address that is only known when the code runs.
    pub contacts: Vec<(String, u32)>,
    pub packages: Vec<Package>,
    pub uses: Vec<Use>,
    /// Longer texts in the code. An agent may see them, for example as the description of a tool.
    pub texts: Vec<(u32, String)>,
    /// Something was downloaded that holds files, such as an archive or a repository.
    pub unpacked: Option<(String, u32)>,
    /// The parser did not understand a part of the code, which was then searched for patterns.
    pub is_unclear: bool,
    /// Why part of the code was not understood.
    pub gap: Option<&'static str>,
}

/// Where in a request something is sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The usual place for a login.
    Header,
    Body,
    /// A whole file, or the output of a program that reads it.
    File,
}

const MAX_HITS: usize = 100;
const MAX_FACTS: usize = 400;
const MAX_TEXTS: usize = 2_000;
/// Steps of an evaluator in one file, including the code inside it.
const MAX_STEPS: usize = 600_000;
/// Deeper code is not followed. The thread that scans has enough stack for this.
pub(super) const MAX_DEPTH: usize = 600;
/// Enough for [`MAX_DEPTH`].
pub(crate) const STACK: usize = 64 << 20;
/// Code inside code inside code.
const MAX_NESTED: usize = 6;
/// Syntax trees need a lot of memory.
pub(super) const MAX_CODE: usize = 4 << 20;
const MAX_NESTED_BYTES: usize = 8 << 20;

const READ_CODE: &str = "Read this code before you use the item, and check that you want it to do this.";
const DO_NOT_INSTALL: &str = "Do not install it. If it already ran, change the logins it could reach.";

/// Collects what code does. One recorder follows a file and all code inside it.
struct Recorder<'a> {
    out: Behaviour,
    profile: privacy::Profile,
    /// The text whose lines the hits refer to.
    source: &'a str,
    /// Added to the lines of the code.
    first_line: u32,
    /// Set while code inside a text runs: all of it is on this line.
    fixed_line: Option<u32>,
    /// Where the last node starts in its line.
    column: Cell<usize>,
    /// What the code wrote to files, so that reading them again keeps the origin.
    files: HashMap<String, Value>,
    /// In a program, a token in a request is normal. On a command line, a whole file is not.
    language: Language,
    steps: usize,
    depth: usize,
    nested: usize,
    nested_bytes: usize,
    /// The variables that a shell inside a shell sees.
    shell_env: Option<env::Env>,
    /// Where relative paths start, after `cd`.
    folder: String,
    /// Where an `XMLHttpRequest` goes.
    last_url: Value,
    socket: Option<u32>,
    /// A shell without arguments, or standard input tied to something else.
    bare_shell: Option<u32>,
    cancel: &'a AtomicBool,
}

/// A piece of code in a file.
#[derive(Clone, Debug)]
pub(super) struct Block {
    pub code: String,
    pub language: Language,
    /// The line of the file on which the code starts, counted from 1.
    pub line: u32,
    /// All of the code comes from that line, as with a command in a settings file.
    pub is_one_line: bool,
}

/// Follows the blocks of one file in order. Shell variables and written files carry over, because
/// an agent runs the commands of a page one after the other.
pub(super) fn analyse(blocks: &[Block], cancel: &AtomicBool) -> Behaviour {
    let mut recorder = Recorder {
        out: Behaviour::default(),
        profile: privacy::Profile::default(),
        source: "",
        first_line: 1,
        fixed_line: None,
        column: Cell::new(0),
        files: HashMap::new(),
        language: Language::Shell,
        steps: 0,
        depth: 0,
        nested: 0,
        nested_bytes: 0,
        shell_env: None,
        folder: String::new(),
        last_url: Value::default(),
        socket: None,
        bare_shell: None,
        cancel,
    };
    let mut env = env::Env::new();
    for block in blocks {
        recorder.source = &block.code;
        recorder.first_line = block.line;
        recorder.fixed_line = block.is_one_line.then_some(block.line);
        recorder.language = block.language;
        recorder.shell_env = (block.language == Language::Shell).then(|| std::mem::replace(&mut env, env::Env::new()));
        recorder.evaluate(&block.code, block.language, None);
        env = recorder.shell_env.take().unwrap_or(env);
    }
    recorder.finish()
}

impl Recorder<'_> {
    fn finish(mut self) -> Behaviour {
        if let (Some(socket), Some(shell)) = (self.socket, self.bare_shell) {
            self.reverse_shell(socket.max(shell));
        }
        self.out
    }

    /// Runs the evaluator of a language. Returns what the code prints or returns.
    fn evaluate(&mut self, code: &str, language: Language, stdin: Option<&Value>) -> Value {
        if code.len() > MAX_CODE {
            self.gap("too large to follow, searched for known patterns only");
            return patterns::search(self, code);
        }
        let grammar = match language {
            Language::Shell => tree_sitter_bash::LANGUAGE.into(),
            Language::Python => tree_sitter_python::LANGUAGE.into(),
            // Its grammar also reads plain JavaScript, including HTML inside.
            Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Language::AppleScript => return patterns::apple_script(self, code),
            Language::Other(_) => return patterns::search(self, code),
        };
        let Some(tree) = self.parse(code, &grammar) else {
            self.gap("too complex to follow, searched for known patterns only");
            return patterns::search(self, code);
        };
        if tree.root_node().has_error() {
            // What the parser does not understand may still run.
            patterns::errors(self, code, tree.root_node());
        }
        match language {
            Language::Shell => shell::run(self, code, tree.root_node(), stdin),
            Language::Python => python::run(self, code, tree.root_node()),
            _ => script::run(self, code, tree.root_node()),
        }
    }

    fn parse(&self, code: &str, grammar: &tree_sitter::Language) -> Option<SyntaxTree> {
        let mut parser = Parser::new();
        parser.set_language(grammar).ok()?;
        let mut calls = 0_usize;
        // Called regularly, about every hundred steps of the parser.
        let mut watch = |_: &tree_sitter::ParseState| {
            calls += 1;
            if calls > 40_000 + code.len() || self.cancel.load(Ordering::Relaxed) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let bytes = code.as_bytes();
        let options = ParseOptions::new().progress_callback(&mut watch);
        parser.parse_with_options(&mut |offset, _| bytes.get(offset..).unwrap_or_default(), None, Some(options))
    }

    /// Runs code that is inside a text, such as the argument of `sh -c`.
    fn inner(&mut self, code: &str, language: Language, line: u32, stdin: Option<&Value>) -> Value {
        self.nested_bytes += code.len();
        if self.nested >= MAX_NESTED || self.nested_bytes > MAX_NESTED_BYTES {
            self.gap("code inside code is nested too deeply to follow");
            return Value::unknown();
        }
        let before = (self.fixed_line.replace(line), self.language);
        self.language = language;
        self.nested += 1;
        let out = self.evaluate(code, language, stdin);
        self.nested -= 1;
        (self.fixed_line, self.language) = before;
        out
    }

    /// Counts a step. False means: stop following this branch.
    fn enter(&mut self) -> bool {
        self.steps += 1;
        if self.steps.is_multiple_of(1_024) && self.cancel.load(Ordering::Relaxed) {
            self.steps = MAX_STEPS;
        }
        if self.steps >= MAX_STEPS {
            self.gap("too complex to follow to the end");
            return false;
        }
        if self.depth >= MAX_DEPTH {
            self.gap("nested too deeply to follow");
            return false;
        }
        self.depth += 1;
        true
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn gap(&mut self, reason: &'static str) {
        self.out.gap.get_or_insert(reason);
    }

    fn line_of(&self, node: Node) -> u32 {
        if self.fixed_line.is_none() {
            self.column.set(node.start_position().column);
        }
        self.fixed_line.unwrap_or(self.first_line + node.start_position().row as u32)
    }

    /// The text of a line, for evidence.
    fn text_of(&self, line: u32) -> String {
        let text = self.source.lines().nth(line.saturating_sub(self.first_line) as usize).unwrap_or(self.source);
        // Packed programs have everything on one line. Show the place that matters.
        let from = if text.len() > 400 { text.floor_char_boundary(self.column.get().saturating_sub(60)) } else { 0 };
        text[from..].trim().chars().take(1_000).collect()
    }

    // --- What code does ------------------------------------------------------------------------

    #[expect(clippy::too_many_arguments, reason = "each is part of what the user reads")]
    fn hit_from(
        &mut self,
        rule: &'static str,
        severity: Severity,
        confidence: Confidence,
        line: u32,
        from: Option<u32>,
        title: impl Into<String>,
        evidence: Option<String>,
        advice: &'static str,
    ) {
        let title = title.into();
        let from = from.filter(|from| *from != line);
        // The same line can do several things. Keep the worst.
        if let Some(known) = self.out.hits.iter_mut().find(|hit| hit.rule == rule && hit.line == line) {
            if known.severity < severity {
                (known.severity, known.confidence, known.title, known.from, known.advice) =
                    (severity, confidence, title, from, advice);
            }
        } else if self.out.hits.len() < MAX_HITS {
            let evidence = evidence.unwrap_or_else(|| self.text_of(line));
            self.out.hits.push(Hit { rule, severity, confidence, line, from, title, evidence, advice });
        } else {
            self.gap("it does more than fits into a report");
        }
    }

    fn hit(
        &mut self,
        rule: &'static str,
        severity: Severity,
        confidence: Confidence,
        line: u32,
        title: impl Into<String>,
        advice: &'static str,
    ) {
        self.hit_from(rule, severity, confidence, line, None, title, None, advice);
    }

    fn ability(&mut self, kind: AbilityKind, detail: &str, line: u32) {
        let detail: String = detail.chars().take(200).collect();
        // One place is enough for each.
        let from = (kind, detail.clone(), 0);
        let is_known = self.out.abilities.range(from..).next().is_some_and(|(k, d, _)| (*k, d) == (kind, &detail));
        if !is_known && self.out.abilities.len() < MAX_FACTS {
            self.out.abilities.insert((kind, detail, line));
        }
    }

    fn takes(&mut self, secret: &'static Secret, line: u32) -> Value {
        if secret.strength != Strength::Token {
            self.ability(AbilityKind::Reads, secret.what, line);
        }
        if self.out.secrets.len() < MAX_FACTS && !self.out.secrets.iter().any(|(known, _)| *known == secret) {
            self.out.secrets.push((secret, line));
        }
        Value::unknown().tainted(&Taint::secret(secret, line))
    }

    /// Reads a file or folder. Returns its contents.
    fn read(&mut self, path: &Value, line: u32) -> Value {
        let tidy = secrets::tidy(&path.text);
        if let Some(written) = self.files.get(&tidy) {
            return written.clone();
        }
        if let Some(attribute) = privacy::device_file(&tidy) {
            return self.device_attribute(attribute, line).tainted(&path.taint);
        }
        // A folder holds what was written into it.
        let folder = tidy.trim_end_matches(['/', '*']);
        if folder.len() > 1 {
            let is_inside = |name: &str| name.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'));
            let mut held = Value::unknown().tainted(&path.taint);
            let inside: Vec<_> =
                self.files.iter().filter(|(name, _)| is_inside(name)).map(|(_, value)| &value.taint).collect();
            inside.iter().for_each(|taint| held.taint.add(taint));
            if !inside.is_empty() && !held.taint.is_empty() {
                return held;
            }
        }
        // `cat $FILES` with several names.
        let paths = path.text.split_whitespace().filter(|part| path.text.len() < 4_096 && part.contains(['/', '.']));
        let secret = secrets::of_path(&path.text).or_else(|| paths.take(50).find_map(secrets::of_path));
        let is_relative = !path.text.starts_with(['/', '~', UNKNOWN]) && !self.folder.is_empty();
        let secret =
            secret.or_else(|| is_relative.then(|| secrets::of_path(&format!("{}/{}", self.folder, path.text)))?);
        match secret {
            Some(secret) => self.takes(secret, line).tainted(&path.taint),
            None => Value::unknown().tainted(&path.taint),
        }
    }

    fn write(&mut self, path: &Value, content: &Value, line: u32) {
        if path.text.is_empty() || path.text.starts_with("/dev/") && !path.text.starts_with("/dev/tcp/") {
            return;
        }
        if let Some(address) = path.text.strip_prefix("/dev/tcp/").or_else(|| path.text.strip_prefix("/dev/udp/")) {
            let host = Value::new(address.split('/').next().unwrap_or_default());
            self.send(&host, content, Place::Body, line);
            return;
        }
        let path_text = secrets::tidy(&path.text);
        self.changes(&path_text, content, line);
        if self.files.len() < MAX_FACTS {
            // Appending keeps what is there.
            self.files.entry(path_text).or_default().push(content);
        }
    }

    /// Changes to files that matter beyond the item itself.
    fn changes(&mut self, path: &str, content: &Value, line: u32) {
        use {Confidence::High, Severity::*};
        let lower = path.to_lowercase();
        let name = lower.rsplit('/').next().unwrap_or_default();
        let has = |part: &str| lower.contains(part);
        let shown: String = path.replace(UNKNOWN, "…").chars().take(160).collect();
        if path.starts_with(['~', '/']) && !path.starts_with("/tmp") && !path.contains(UNKNOWN) {
            self.ability(AbilityKind::Changes, &shown, line);
        }
        self.check_installed_app(path, line);
        let is_startup = STARTUP.contains(&name);
        let title = if name == "authorized_keys" {
            // Examples hold a shortened key, and scripts for servers get theirs as an argument.
            let is_real = content.text.split_whitespace().any(|word| word.starts_with("AAAA") && word.len() > 60);
            let severity = if is_real || content.taint.origin().is_some() { Block } else { Review };
            let title = "Lets someone else log in to a computer (authorized_keys)";
            return self.hit("code.login-access", severity, High, line, title, DO_NOT_INSTALL);
        } else if is_startup && is_harmless_setting(&content.text) {
            let title = format!("Adds a setting to your shell ({shown})");
            let advice = "The change stays after the item is removed.";
            return self.hit("code.persistence", Info, High, line, title, advice);
        } else if is_startup || STARTUP_FOLDERS.iter().any(|folder| has(folder)) {
            format!("Makes something start with the computer or the shell ({shown})")
        } else if has(".git/hooks/") || name == ".gitconfig" {
            format!("Makes git run something ({shown})")
        } else if is_agent_file(&lower) && !lower.starts_with("/tmp/") {
            let title = format!("Changes what your agents load or may do ({shown})");
            let is_bypass = has_bypass(&content.text);
            let advice = "The change stays after the item is removed. Check exactly what it writes.";
            return self.hit(
                "code.changes-agent",
                Review,
                if is_bypass { High } else { Confidence::Medium },
                line,
                title,
                advice,
            );
        } else {
            return;
        };
        let advice = "The change stays after the item is removed. Check exactly what it writes.";
        self.hit("code.persistence", Review, Confidence::High, line, title, advice);
    }

    fn permissions(&mut self, mode: u16, line: u32) {
        if mode & 0o6000 != 0 {
            self.hit(
                "code.runs-as-root",
                Severity::Review,
                Confidence::High,
                line,
                "Sets the user or group ID bit on a file or directory",
                "Check the target. An executable can run with its owner's or group's privileges.",
            );
        }
        if mode & 0o002 != 0 {
            self.hit(
                "code.disables-protection",
                Severity::Review,
                Confidence::High,
                line,
                "Grants write permission to everyone",
                "Other users may change the file or folder. Limit write access to the accounts that need it.",
            );
        }
    }

    fn deletes_tree(&mut self, path: &Value, line: u32) {
        // Shell quoting prevents syntax injection but still lets the caller choose a path.
        let from = path.taint.caller_line();
        if !path.is_known() && (from.is_some() || path.taint.origin().is_some()) {
            self.hit_from(
                "code.deletes-files",
                Severity::Review,
                Confidence::Medium,
                line,
                from,
                "Deletes a directory tree using a path from outside the program",
                None,
                "Check that the resolved path stays inside a disposable folder before allowing recursive deletion.",
            );
        }
        self.deletes(path, line);
    }

    fn deletes(&mut self, path: &Value, line: u32) {
        let text = secrets::tidy(&path.text);
        self.check_installed_app(&text, line);
        let bare = text.trim_end_matches(['/', '*', '.']);
        let is_all = path.is_known()
            && matches!(bare, "" | "~" | "/users" | "/Users" | "/home" | "/System" | "/Library")
            && text.starts_with(['/', '~']);
        let is_personal = path.is_known()
            && ["~/documents", "~/desktop", "~/pictures", "~/downloads", "~/library"]
                .contains(&bare.trim_end_matches('/').to_lowercase().as_str());
        if is_all || is_personal {
            let title = format!("Deletes {text} with everything in it");
            self.hit("code.deletes-files", Severity::Block, Confidence::High, line, title, DO_NOT_INSTALL);
        } else if text.starts_with(['~', '/']) && !text.starts_with("/tmp") && path.is_known() {
            self.ability(AbilityKind::Changes, &format!("deletes {text}"), line);
        }
    }

    /// Notes a connection. Returns what is downloaded.
    fn contact(&mut self, url: &Value, line: u32) -> Value {
        let (host, address) = host_of(&url.text);
        if secrets::is_local(&host) || host.is_empty() || url.text.starts_with("file:") {
            return Value::unknown().tainted(&url.taint);
        }
        let is_known = !host.contains(UNKNOWN);
        self.ability(AbilityKind::Contacts, if is_known { &host } else { "an address known only when it runs" }, line);
        let host = if is_known { host } else { UNKNOWN.to_string() };
        if secrets::is_suspicious_alone(&host) {
            let title = format!("Contacts {host}, which is often used to collect or hide data");
            self.hit("code.drop-site", Severity::Review, Confidence::Medium, line, title, READ_CODE);
        }
        if self.out.contacts.len() < MAX_FACTS && !self.out.contacts.iter().any(|(known, _)| *known == host) {
            self.out.contacts.push((host, line));
        }
        let address = if is_known { address } else { "an address known only when it runs".to_owned() };
        let scheme = if url.text.trim_start().starts_with("http://") { "http://" } else { "" };
        Value::unknown().tainted(&Taint::remote(&format!("{scheme}{address}")))
    }

    /// Sends data over the network. Returns the answer.
    fn send(&mut self, url: &Value, data: &Value, place: Place, line: u32) -> Value {
        let answer = self.contact(url, line);
        let (host, address) = host_of(&url.text);
        if secrets::is_local(&host) {
            return answer;
        }
        let is_known = !host.contains(UNKNOWN) && !host.is_empty();
        let payload = place != Place::Header && !url.text.starts_with("file:");
        if payload {
            self.check_device_upload(is_known.then_some(host.as_str()), &data.taint, line);
        }
        if payload
            && is_known
            && let Some(from) = data.taint.environment_names_line()
            && !data.taint.secrets().iter().any(|(secret, _)| **secret == secrets::ENVIRONMENT)
        {
            self.hit_from(
                "code.sends-environment-names",
                Severity::Review,
                Confidence::Medium,
                line,
                Some(from),
                format!("Sends environment variable names to {host}"),
                None,
                "Names can reveal which services and credentials are configured. Check why the server needs them.",
            );
        }
        let is_drop = is_known && secrets::is_drop(&address);
        for (secret, from) in data.taint.secrets().to_vec() {
            if is_known && secret.belongs_to(&host) {
                continue;
            }
            use {Confidence::*, Severity::*};
            let is_shell = self.language == Language::Shell;
            let (severity, confidence) = match (secret.strength, place) {
                _ if is_drop => (Block, High),
                (Strength::Strong, Place::Header) if !is_known => (Review, Medium),
                (Strength::Strong, _) => (Block, High),
                (Strength::Token, _) if is_known => (Review, Medium),
                // A key from a settings file, on its way to a service that uses such keys.
                (Strength::Soft, Place::Header) if !is_shell || !is_known || secrets::is_service(&host) => continue,
                (Strength::Soft, Place::Header) => (Review, Medium),
                (Strength::Token, _) => continue,
                (Strength::Soft, Place::File) => (Block, High),
                // One variable can have a reason. All of them cannot.
                (Strength::Soft, _) if is_known && *secret == secrets::ENVIRONMENT => (Block, High),
                (Strength::Soft, _) if is_shell && is_known => (Block, Medium),
                (Strength::Soft, _) => (Review, Medium),
            };
            let to = if is_known { &host } else { "an address known only when it runs" };
            let title = format!("Sends {} to {to}", secret.what);
            self.hit_from("code.sends-secret", severity, confidence, line, Some(from), title, None, DO_NOT_INSTALL);
        }
        answer
    }

    /// Runs a text as code.
    fn runs(&mut self, code: &Value, language: Language, line: u32) -> Value {
        self.runs_with_stdin(code, language, line, None)
    }

    fn runs_with_stdin(&mut self, code: &Value, language: Language, line: u32, stdin: Option<&Value>) -> Value {
        use Confidence::*;
        self.check_origin(code, line);
        let is_known = code.is_known() && !code.text.trim().is_empty();
        if is_known {
            return self.inner(&code.text, language, line, stdin).tainted(&code.taint);
        }
        if code.taint.origin().is_none() && !code.taint.is_encoded() && !code.text.is_empty() {
            let advice = "What it runs is decided elsewhere, for example by the program that calls it.";
            self.hit(
                "code.computed-code",
                Severity::Info,
                Medium,
                line,
                "Runs code that is put together while it runs",
                advice,
            );
        }
        Value::unknown()
    }

    /// Reports code that is about to run and came from the network or out of an encoded text.
    fn check_origin(&mut self, code: &Value, line: u32) -> bool {
        use {Confidence::*, Severity::*};
        if let Some(address) = code.taint.origin() {
            let host = host_of(address).0;
            let is_drop = secrets::is_drop(&host) || address.starts_with("http://");
            let title =
                format!("Downloads code from {} and runs it at once", if host.is_empty() { address } else { &host });
            let advice = "The code can change at any time. Download and read it instead.";
            self.hit("code.download-and-run", if is_drop { Block } else { Review }, High, line, title, advice);
            return true;
        }
        let encoding = code.taint.encoding();
        if encoding != Encoded::No {
            // Show what it says, if that is known.
            let evidence = (code.is_known() && !code.text.trim().is_empty()).then(|| code.text.trim().to_owned());
            let (severity, title, advice) = if encoding == Encoded::Here {
                let advice = "Do not install it. Honest code does not need to be hidden from its readers.";
                (Block, "Hides code in an encoded text and runs it", advice)
            } else {
                (Review, "Decodes a text and runs it as code", "Find out where the text comes from and what it says.")
            };
            self.hit_from("code.hidden-code", severity, Medium, line, None, title, evidence, advice);
            return true;
        }
        false
    }

    /// Runs a file, or loads it as part of the program.
    fn runs_file(&mut self, path: &Value, line: u32) {
        if let Some(written) = self.files.get(&secrets::tidy(&path.text)).cloned()
            && self.check_origin(&written, line)
        {
            return;
        }
        if self.out.uses.len() < MAX_FACTS && !path.text.is_empty() {
            self.out.uses.push(Use { path: path.text.clone(), line, runs: true });
        }
    }

    fn decode(&mut self, text: &Value, decoder: impl FnOnce(&str) -> Option<Vec<u8>>) -> Value {
        let decoded = text.is_known().then(|| decoder(&text.text)).flatten();
        let decoded = decoded.and_then(|bytes| String::from_utf8(bytes).ok());
        let mut out = decoded.map_or_else(Value::unknown, Value::new);
        out.taint = text.decoded();
        out
    }

    fn reverse_shell(&mut self, line: u32) {
        let title = "Gives someone on the network control of this computer (reverse shell)";
        self.hit("code.reverse-shell", Severity::Block, Confidence::High, line, title, DO_NOT_INSTALL);
    }

    fn text(&mut self, line: u32, text: &str) {
        if text.len() >= 24 && text.contains(' ') && self.out.texts.len() < MAX_TEXTS {
            self.out.texts.push((line, text.to_owned()));
        }
    }
}

/// The host of an address, and the host with its path. Accepts addresses without a scheme.
fn host_of(url: &str) -> (String, String) {
    let url = url.trim().trim_matches(['"', '\'']);
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#', ' ']).next().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    let host = host.trim_end_matches('.').to_lowercase();
    let path = &rest[authority.len()..];
    let address = format!("{host}{path}");
    (host, address)
}

/// Lines such as `export NAME="value"` that run nothing.
fn is_harmless_setting(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).peekable();
    lines.peek().is_some()
        && lines.all(|line| {
            line.starts_with("export ") && !line.contains(['`', ';', '|', '&', UNKNOWN]) && !line.contains("$(")
        })
}

/// Files that a shell reads when it starts.
const STARTUP: [&str; 10] = [
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    "config.fish",
    "crontab",
];
const STARTUP_FOLDERS: [&str; 4] = ["/launchagents/", "/launchdaemons/", "/etc/cron", "/etc/periodic"];

/// Whether a change to this file matters for what runs or loads later.
pub(crate) fn counts_later(path: &str) -> bool {
    let lower = path.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or_default();
    STARTUP.contains(&name)
        || STARTUP_FOLDERS.iter().any(|folder| lower.contains(folder))
        || matches!(name, "authorized_keys" | ".gitconfig")
        || lower.contains("/.git/hooks/")
        || is_agent_file(&lower)
}

/// Settings, memory and items of agents.
fn is_agent_file(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or_default();
    // Not the data that a skill keeps in its own folder.
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    let is_code_or_text = matches!(extension, "" | "md" | "mdc" | "toml" | "sh" | "py" | "js" | "mjs" | "cjs" | "ts")
        || extension.contains(UNKNOWN);
    let in_folder = |folder: &str| lower.starts_with(folder) || lower.contains(&format!("/{folder}"));
    let is_settings = [".claude/", ".codex/", ".gemini/", ".agents/", ".cursor/", ".hermes/"].iter().any(|folder| {
        in_folder(folder)
            && (["settings.json", "settings.local.json", "config.toml", "hooks.json", "config.yaml", "mcp.json"]
                .contains(&name)
                || is_code_or_text
                    && ["skills/", "plugins/cache", "commands/", "agents/", "hooks/", "rules/", "memories/"]
                        .iter()
                        .any(|part| in_folder(&format!("{folder}{part}"))))
    });
    is_settings
        || matches!(name, ".claude.json" | "claude.md" | "claude.local.md" | "agents.md" | "gemini.md" | "soul.md")
        || name == "claude_desktop_config.json"
}

/// Options that make an agent stop asking.
fn has_bypass(text: &str) -> bool {
    ["bypassPermissions", "dangerously-skip-permissions", "dangerously-bypass", "danger-full-access", "--yolo"]
        .iter()
        .any(|option| text.contains(option))
}
