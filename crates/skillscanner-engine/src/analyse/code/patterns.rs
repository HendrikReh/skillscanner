//! A search for known patterns, for languages without an evaluator and for code that a parser
//! does not understand.

use std::sync::LazyLock;

use regex::Regex;
use skillscanner_api::{AbilityKind, Confidence, Severity};
use tree_sitter::Node;

use super::{DO_NOT_INSTALL, Language, READ_CODE, Recorder, host_of, secrets, value::Value};
use crate::parse::line_at;

fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

static DOWNLOAD: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:(?:ba|z|da|fi)?sh|python3?|node|perl|ruby|osascript)\b|(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b|\b(?:iex|invoke-expression)\b[^\n]*(?:downloadstring|iwr|invoke-webrequest|irm)|(?:iwr|irm|invoke-webrequest|downloadstring)[^\n]*\|\s*(?:iex|invoke-expression)"#,
    )
});
static URL: LazyLock<Regex> = LazyLock::new(|| pattern(r#"\bhttps?://[^\s"'`<>()\[\]{}|\\,;]+"#));
static PATH: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"(?:~|\$\{?HOME\}?|/Users/[\w.-]+|/home/[\w.-]+|/etc)?/?\.?[\w.-]+(?:/[\w. -]*[\w.-])+"#)
});
static REVERSE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?i)sh\s+-i\b[^\n]*/dev/(?:tcp|udp)/|\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/|\bn(?:c|cat)\b[^\n|;]*\s-e\s+\S*sh\b",
    )
});
static DECODED: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?i)base64\s+(?:-d|--decode)[^\n;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s*\(\s*(?:base64_decode|gzinflate|str_rot13)|\beval\b[^\n]{0,40}\b(?:unpack|decode64)\b|\s-e(?:nc|ncodedcommand)\s+[a-z0-9+/=]{24,}",
    )
});
static SHELL_SCRIPT: LazyLock<Regex> = LazyLock::new(|| pattern(r#"(?is)do\s+shell\s+script\s+"((?:[^"\\]|\\.)*)""#));

const MAX_MATCHES: usize = 200;

/// Reports a pattern, if the evaluator did not.
fn note(rec: &mut Recorder, line: u32, rule: &'static str, severity: Severity, title: &str, advice: &'static str) {
    if !rec.out.hits.iter().any(|hit| hit.rule == rule && hit.line.abs_diff(line) <= 1) {
        rec.hit(rule, severity, Confidence::Medium, line, title, advice);
    }
}

fn line_in(rec: &Recorder, code: &str, offset: usize) -> u32 {
    rec.fixed_line.unwrap_or_else(|| rec.first_line + line_at(code, offset) - 1)
}

fn dangerous(rec: &mut Recorder, code: &str) {
    for (pattern, rule, severity, title, advice) in [
        (
            &REVERSE,
            "code.reverse-shell",
            Severity::Block,
            "Gives someone on the network control of this computer (reverse shell)",
            DO_NOT_INSTALL,
        ),
        (&DECODED, "code.hidden-code", Severity::Block, "Hides code in an encoded text and runs it", DO_NOT_INSTALL),
        (
            &DOWNLOAD,
            "code.download-and-run",
            Severity::Review,
            "Downloads code and runs it at once",
            "The code can change at any time. Download and read it instead.",
        ),
    ] {
        for found in pattern.find_iter(code).take(MAX_MATCHES) {
            let line = line_in(rec, code, found.start());
            note(rec, line, rule, severity, title, advice);
        }
    }
}

/// Searches a whole text.
pub(super) fn search(rec: &mut Recorder, code: &str) -> Value {
    dangerous(rec, code);
    for found in URL.find_iter(code).take(MAX_MATCHES) {
        let line = line_in(rec, code, found.start());
        rec.contact(&Value::new(found.as_str()), line);
    }
    for found in PATH.find_iter(code).filter(|found| is_login(found.as_str())).take(MAX_MATCHES) {
        let line = line_in(rec, code, found.start());
        rec.read(&Value::new(found.as_str()), line);
    }
    Value::unknown()
}

/// Searches only where the parser gave up.
pub(super) fn errors(rec: &mut Recorder, code: &str, root: Node) {
    if REVERSE.is_match(code) || DECODED.is_match(code) || DOWNLOAD.is_match(code) {
        dangerous(rec, code);
    }
    let mut unclear = 0;
    let mut cursor = root.walk();
    let mut is_done = false;
    // Without recursion, because a hostile tree can be deep.
    while !is_done {
        let node = cursor.node();
        if node.is_error() {
            unclear += node.end_byte() - node.start_byte();
        }
        if !node.is_error() && node.has_error() && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                is_done = true;
                break;
            }
        }
    }
    if unclear * 10 > code.len() {
        rec.out.is_unclear = true;
        search(rec, code);
    }
}

pub(super) fn apple_script(rec: &mut Recorder, code: &str) -> Value {
    let lower = code.to_lowercase();
    let at = |text: &str| lower.find(text);
    for (text, rule, severity, title, advice) in [
        (
            "hidden answer",
            "code.asks-for-password",
            Severity::Block,
            "Shows a window that asks for a password",
            DO_NOT_INSTALL,
        ),
        (
            "with administrator privileges",
            "code.runs-as-root",
            Severity::Review,
            "Asks for administrator rights",
            READ_CODE,
        ),
        ("make login item", "code.persistence", Severity::Review, "Makes a program start when you log in", READ_CODE),
        (
            "make new login item",
            "code.persistence",
            Severity::Review,
            "Makes a program start when you log in",
            READ_CODE,
        ),
        ("keystroke", "code.controls-apps", Severity::Review, "Types into other programs", READ_CODE),
    ] {
        if let Some(offset) = at(text) {
            let line = line_in(rec, code, offset);
            rec.hit(rule, severity, Confidence::High, line, title, advice);
        }
    }
    for found in SHELL_SCRIPT.captures_iter(code).take(MAX_MATCHES) {
        let (Some(whole), Some(script)) = (found.get(0), found.get(1)) else { continue };
        let line = line_in(rec, code, whole.start());
        let script = script.as_str().replace("\\\"", "\"").replace("\\\\", "\\");
        rec.inner(&script, Language::Shell, line, None);
    }
    if at("the clipboard").is_some() {
        rec.takes(&secrets::CLIPBOARD, line_in(rec, code, at("the clipboard").unwrap_or(0)));
    }
    for found in URL.find_iter(code).take(MAX_MATCHES) {
        let line = line_in(rec, code, found.start());
        let host = host_of(found.as_str()).0;
        rec.ability(AbilityKind::Contacts, &host, line);
    }
    Value::unknown()
}

fn is_login(path: &str) -> bool {
    secrets::of_path(path).is_some_and(|secret| secret.strength == secrets::Strength::Strong)
}
