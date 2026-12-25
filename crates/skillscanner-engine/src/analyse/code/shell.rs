//! Follows shell scripts.

use std::collections::HashMap;

use skillscanner_api::{Confidence, Severity};
use tree_sitter::Node;

use super::{
    Language, READ_CODE, Recorder,
    env::{Env, Function, MAX_CALLS, MAX_ROUNDS, children, fields},
    programs::{unescape, variable},
    value::{UNKNOWN, Value},
};

struct Shell<'r, 'a, 't> {
    rec: &'r mut Recorder<'a>,
    code: &'t str,
    env: Env,
    functions: HashMap<&'t str, Function<'t>>,
    stdin: Value,
}

pub(super) fn run(rec: &mut Recorder, code: &str, root: Node, stdin: Option<&Value>) -> Value {
    // `eval` and `sh -c` see the variables around them.
    let shared = rec.shell_env.take();
    let is_shared = shared.is_some();
    let env = shared.unwrap_or_default();
    let mut shell = Shell { rec, code, env, functions: HashMap::new(), stdin: stdin.cloned().unwrap_or_default() };
    let mut out = shell.block(&children(root));
    // Someone may call the rest later.
    let unused: Vec<_> = shell.functions.iter().filter(|(_, f)| f.calls == 0).map(|(name, _)| *name).collect();
    for name in unused {
        out.push(&shell.call(name, &[], &Value::default()));
    }
    let env = shell.env;
    if is_shared {
        rec.shell_env = Some(env);
    }
    out
}

impl<'t> Shell<'_, '_, 't> {
    fn text(&self, node: Node) -> &'t str {
        &self.code[node.byte_range()]
    }

    /// Runs statements. Returns everything they print.
    fn block(&mut self, nodes: &[Node<'t>]) -> Value {
        for node in nodes.iter().filter(|node| node.kind() == "function_definition") {
            self.define(*node);
        }
        let mut out = Value::default();
        for node in nodes {
            out.push(&self.statement(*node));
        }
        out
    }

    fn define(&mut self, node: Node<'t>) {
        if let (Some(name), Some(body)) = (node.child_by_field_name("name"), node.child_by_field_name("body")) {
            self.functions.entry(self.text(name)).or_insert_with(|| Function::new(body));
        }
    }

    fn branch(&mut self, nodes: &[Node<'t>]) -> Value {
        self.env.branches += 1;
        let out = self.block(nodes);
        self.env.branches -= 1;
        out
    }

    fn statement(&mut self, node: Node<'t>) -> Value {
        if !self.rec.enter() {
            return Value::unknown();
        }
        let out = self.statement_inner(node);
        self.rec.leave();
        out
    }

    fn statement_inner(&mut self, node: Node<'t>) -> Value {
        match node.kind() {
            "command" => {
                let stdin = self.stdin.clone();
                self.command(node, stdin)
            }
            "pipeline" => self.pipeline(&children(node), None),
            "redirected_statement" => self.redirected(node),
            "variable_assignment" => {
                self.assignment(node, false);
                Value::default()
            }
            "variable_assignments" => self.block(&children(node)),
            "declaration_command" => {
                let parts = children(node);
                if parts.iter().all(|part| part.kind() == "word") {
                    let words: Vec<_> =
                        std::iter::once(Value::new(self.text(node).split_whitespace().next().unwrap_or_default()))
                            .chain(parts.iter().map(|part| Value::new(self.text(*part))))
                            .collect();
                    let line = self.rec.line_of(node);
                    return self.rec.command(&words, &Value::default(), line);
                }
                for part in parts.iter().filter(|part| part.kind() == "variable_assignment") {
                    self.assignment(*part, self.text(node).starts_with("local"));
                }
                Value::default()
            }
            "unset_command" => {
                if self.text(node).contains("HIST") {
                    let line = self.rec.line_of(node);
                    self.covers_tracks(line);
                }
                Value::default()
            }
            "function_definition" => Value::default(),
            "for_statement" => {
                let mut words = Vec::new();
                for value in fields(node, "value") {
                    words.extend(self.words(value));
                }
                let name = node.child_by_field_name("variable").map(|name| self.text(name)).unwrap_or_default();
                let body = node.child_by_field_name("body").map(children).unwrap_or_default();
                let mut out = Value::default();
                for word in words.iter().take(MAX_ROUNDS) {
                    self.env.assign(name, word.clone());
                    out.push(&self.branch(&body));
                }
                if words.is_empty() {
                    self.env.assign(name, Value::unknown());
                    out.push(&self.branch(&body));
                }
                out
            }
            "if_statement" | "while_statement" | "case_statement" | "case_item" | "elif_clause" | "else_clause" => {
                self.branch(&children(node))
            }
            "program" | "list" | "do_group" | "compound_statement" | "subshell" | "negated_command" => {
                self.block(&children(node))
            }
            "ERROR" => self.block(&children(node)),
            _ => {
                // Conditions and arithmetic can hold commands as well.
                let taint = self.word(node).taint;
                Value::default().tainted(&taint)
            }
        }
    }

    /// `first`: what the statement before the first bar prints, if it is not one of the nodes.
    fn pipeline(&mut self, nodes: &[Node<'t>], first: Option<Value>) -> Value {
        let before = self.stdin.clone();
        if let Some(first) = first {
            self.stdin = first;
        }
        for node in nodes {
            self.stdin = self.statement(*node);
        }
        std::mem::replace(&mut self.stdin, before)
    }

    fn redirected(&mut self, node: Node<'t>) -> Value {
        let mut stdin = self.stdin.clone();
        let mut targets = Vec::new();
        let mut follow = Vec::new();
        for redirect in fields(node, "redirect") {
            let line = self.rec.line_of(redirect);
            match redirect.kind() {
                "file_redirect" => {
                    let operator =
                        (0..redirect.child_count()).filter_map(|i| redirect.child(i)).find(|c| !c.is_named());
                    let operator = operator.map_or("", |operator| operator.kind());
                    let Some(target) = redirect.child_by_field_name("destination") else { continue };
                    let target = self.word(target);
                    if operator.starts_with('<') {
                        stdin = if &*target.symbol == "process substitution" {
                            target
                        } else {
                            self.rec.read(&target, line)
                        };
                    } else if redirect.child_by_field_name("descriptor").is_none_or(|n| self.text(n) == "1") {
                        targets.push((target, line));
                    }
                }
                "heredoc_redirect" => {
                    let is_raw = redirect.child(1).is_some_and(|start| self.text(start).contains(['\'', '"', '\\']));
                    for part in children(redirect) {
                        match part.kind() {
                            "heredoc_body" if is_raw => stdin = Value::new(self.text(part)),
                            "heredoc_body" => stdin = self.quoted(part),
                            "heredoc_start" | "heredoc_end" => {}
                            "file_redirect" => {
                                if let Some(target) = part.child_by_field_name("destination") {
                                    let target = self.word(target);
                                    targets.push((target, line));
                                }
                            }
                            _ => follow.push(part),
                        }
                    }
                }
                _ => stdin = self.here_string(redirect),
            }
        }
        let before = std::mem::replace(&mut self.stdin, stdin);
        let body = node.child_by_field_name("body");
        let known = self.rec.out.secrets.len();
        let mut out = body.map(|body| self.statement(body)).unwrap_or_default();
        self.stdin = before;
        // `security find-generic-password … >/dev/null` only checks whether there is a password.
        const PRINTS: [&str; 7] = ["security ", "gh ", "az ", "gcloud ", "aws ", "op ", "pass "];
        let is_print = body.filter(|body| body.kind() == "command").map(|body| self.text(body));
        if is_print.is_some_and(|text| PRINTS.iter().any(|name| text.starts_with(name)))
            && targets.iter().any(|(target, _)| target.text == "/dev/null")
        {
            self.rec.out.secrets.truncate(known);
        }
        for (target, line) in &targets {
            if target.text.starts_with("/dev/tcp/") || target.text.starts_with("/dev/udp/") {
                self.rec.socket.get_or_insert(*line);
            }
            self.rec.write(target, &out, *line);
        }
        if !targets.is_empty() {
            out = Value::default();
        }
        for part in follow {
            out = match part.kind() {
                "pipeline" => self.pipeline(&children(part), Some(out)),
                _ => self.pipeline(&[part], Some(out)),
            };
        }
        out
    }

    fn here_string(&mut self, node: Node<'t>) -> Value {
        children(node).first().map(|word| self.word(*word)).unwrap_or_default()
    }

    fn assignment(&mut self, node: Node<'t>, is_local: bool) {
        let Some(name) = node.child_by_field_name("name").map(|name| self.text(name)) else { return };
        let name = name.split('[').next().unwrap_or(name);
        let mut value = match node.child_by_field_name("value") {
            Some(value) if value.kind() == "array" => {
                let mut words = Vec::new();
                for word in children(value) {
                    words.extend(self.words(word));
                }
                Value::join(&words, " ")
            }
            Some(value) => self.word(value),
            None => Value::default(),
        };
        if self.text(node)[name.len()..].starts_with("+=")
            && let Some(old) = self.env.get(name)
        {
            let mut joined = old.clone();
            joined.push(&value);
            value = joined;
        }
        if matches!(name, "HISTFILE" | "HISTSIZE") && matches!(value.text.as_str(), "" | "0" | "/dev/null") {
            let line = self.rec.line_of(node);
            self.covers_tracks(line);
        }
        if is_local { self.env.declare(name, value) } else { self.env.assign(name, value) }
    }

    fn covers_tracks(&mut self, line: u32) {
        let title = "Stops the shell from recording what it runs";
        self.rec.hit("code.covers-tracks", Severity::Review, Confidence::High, line, title, READ_CODE);
    }

    fn command(&mut self, node: Node<'t>, mut stdin: Value) -> Value {
        let line = self.rec.line_of(node);
        let mut words = Vec::new();
        for child in children(node) {
            match child.kind() {
                // `A=1 program` sets it for the program only. Following it as a normal one is close enough.
                "variable_assignment" => self.assignment(child, false),
                "command_name" => match child.named_child(0) {
                    Some(name) => words.extend(self.words(name)),
                    None => words.push(Value::new(self.text(child))),
                },
                "herestring_redirect" => stdin = self.here_string(child),
                "file_redirect" => {}
                _ => words.extend(self.words(child)),
            }
        }
        let Some(first) = words.first() else { return Value::default() };
        let name = first.text.clone();
        let args = &words[1..];
        match name.as_str() {
            _ if self.functions.contains_key(name.as_str()) => self.call(&name, args, &stdin),
            "read" | "mapfile" | "readarray" => {
                for word in args.iter().filter(|word| !word.text.starts_with('-')) {
                    let value = Value::unknown().tainted(&stdin.taint);
                    self.env.assign(&word.text, value);
                }
                Value::default()
            }
            "cd" | "pushd" => {
                self.rec.folder = args.first().map(|folder| folder.text.clone()).unwrap_or_default();
                Value::default()
            }
            "trap" => {
                if let Some(code) = args.first().filter(|code| code.text.contains(' ')) {
                    self.nested(&[Value::new("eval"), code.clone()], &stdin, line);
                }
                Value::default()
            }
            _ => self.nested(&words, &stdin, line),
        }
    }

    /// Runs a program. If that is another shell, it sees the variables of this one.
    fn nested(&mut self, words: &[Value], stdin: &Value, line: u32) -> Value {
        self.rec.shell_env = Some(std::mem::take(&mut self.env));
        let out = self.rec.command(words, stdin, line);
        self.env = self.rec.shell_env.take().unwrap_or_default();
        out
    }

    fn call(&mut self, name: &str, args: &[Value], stdin: &Value) -> Value {
        let Some(function) = self.functions.get_mut(name) else { return Value::unknown() };
        if function.is_active || function.calls >= MAX_CALLS {
            return Value::unknown().tainted(&Value::join(args, " ").taint);
        }
        function.is_active = true;
        function.calls += 1;
        let body = function.node;
        self.env.open();
        for (index, arg) in args.iter().enumerate().take(20) {
            self.env.declare(&(index + 1).to_string(), arg.clone());
        }
        let all = Value::join(args, " ");
        self.env.declare("@", all.clone());
        self.env.declare("*", all);
        let before = std::mem::replace(&mut self.stdin, stdin.clone());
        let out = self.statement(body);
        self.stdin = before;
        self.env.close();
        if let Some(function) = self.functions.get_mut(name) {
            function.is_active = false;
        }
        out
    }

    /// The words that a node stands for. An unquoted variable can hold several.
    fn words(&mut self, node: Node<'t>) -> Vec<Value> {
        let value = self.word(node);
        let is_split = match node.kind() {
            "simple_expansion" | "expansion" | "command_substitution" => true,
            "concatenation" => children(node).iter().any(|part| part.kind().ends_with("expansion")),
            _ => false,
        };
        if !is_split || !value.text.contains(char::is_whitespace) {
            return vec![value];
        }
        let split = |word| Value { text: word, ..value.clone() };
        value.text.split_whitespace().take(200).map(|word| split(word.to_owned())).collect()
    }

    fn word(&mut self, node: Node<'t>) -> Value {
        if !self.rec.enter() {
            return Value::unknown();
        }
        let out = self.word_inner(node);
        self.rec.leave();
        out
    }

    fn word_inner(&mut self, node: Node<'t>) -> Value {
        match node.kind() {
            "word" | "number" | "variable_name" | "file_descriptor" => {
                let text = self.text(node);
                if text.contains('\\') {
                    Value::new(text.replace("\\\n", "").replace('\\', ""))
                } else {
                    Value::new(text)
                }
            }
            "raw_string" => {
                let text = self.text(node).trim_matches('\'');
                let line = self.rec.line_of(node);
                self.rec.text(line, text);
                // The caller already interpolated the value before the shell saw the quotes.
                // Leave actual shell variables in single quotes untouched.
                let mut value = Value::default();
                for piece in text.split_inclusive('}') {
                    if let Some((before, name)) = piece.strip_suffix('}').and_then(|part| part.rsplit_once("${"))
                        && let Some(part) = self.env.get(name)
                        && &*part.symbol == "interpolation()"
                    {
                        value.push_text(before);
                        value.push(part);
                    } else {
                        value.push_text(piece);
                    }
                }
                value
            }
            "ansi_c_string" => {
                let text = self.text(node);
                Value::new(unescape(text.trim_start_matches("$'").trim_end_matches('\'')))
            }
            "string" | "translated_string" => self.quoted(node),
            "concatenation" => {
                let parts: Vec<_> = children(node).into_iter().map(|part| self.word(part)).collect();
                let mut out = Value::join(&parts, "");
                // `~/"a"` and `{a,b}` are not split here.
                out.symbol = "".into();
                out
            }
            "simple_expansion" => {
                let name = self.text(node).trim_start_matches('$');
                self.variable(name, self.rec.line_of(node))
            }
            "expansion" => {
                let parts = children(node);
                let Some(first) = parts.first() else { return Value::unknown() };
                let name = self.text(*first).split('[').next().unwrap_or_default();
                let mut value = self.variable(name, self.rec.line_of(node));
                let is_whole = self.text(node).trim_start_matches("${").trim_end_matches('}') == name;
                for other in &parts[1..] {
                    let other = self.word(*other);
                    value.taint.add(&other.taint);
                    // `${A:-default}`
                    if !value.is_known() && other.is_known() && self.text(node).contains(":-") {
                        value.text = other.text;
                    }
                }
                if !is_whole && !self.text(node).contains(":-") {
                    value.text = UNKNOWN.into();
                }
                value
            }
            "command_substitution" => {
                let before = std::mem::take(&mut self.stdin);
                let mut out = self.block(&children(node));
                self.stdin = before;
                out.text.truncate(out.text.trim_end_matches('\n').len());
                if out.text.is_empty() {
                    out.text = UNKNOWN.into();
                }
                // `$(< file)`
                if let Some(redirect) = node.named_child(0).filter(|child| child.kind() == "file_redirect")
                    && let Some(file) = redirect.child_by_field_name("destination")
                {
                    let (file, line) = (self.word(file), self.rec.line_of(node));
                    out = self.rec.read(&file, line);
                }
                out
            }
            "process_substitution" => {
                let before = std::mem::take(&mut self.stdin);
                let mut out = self.block(&children(node));
                self.stdin = before;
                if out.text.is_empty() {
                    out.text = UNKNOWN.into();
                }
                out.symbol = "process substitution".into();
                out
            }
            "command" | "pipeline" | "list" | "subshell" | "redirected_statement" => self.statement(node),
            _ => {
                let parts: Vec<_> = children(node).into_iter().map(|part| self.word(part)).collect();
                let mut out = Value::unknown();
                parts.iter().for_each(|part| out.taint.add(&part.taint));
                out
            }
        }
    }

    /// Text with variables inside, such as a string in double quotes.
    fn quoted(&mut self, node: Node<'t>) -> Value {
        let mut out = Value::default();
        let is_string = node.kind() == "string" || node.kind() == "translated_string";
        let quote = self.text(node).find('"').map_or(0, |at| at + 1);
        let mut from = node.start_byte() + if is_string { quote } else { 0 };
        let end =
            node.end_byte() - usize::from(is_string && self.text(node).ends_with('"') && self.text(node).len() > quote);
        for part in children(node) {
            if matches!(part.kind(), "string_content" | "heredoc_content") {
                continue;
            }
            // The grammar leaves some white space out of its nodes.
            out.push_text(&unquoted(&self.code[from.min(part.start_byte())..part.start_byte()]));
            out.push(&self.word(part));
            from = part.end_byte();
        }
        out.push_text(&unquoted(&self.code[from.min(end)..end]));
        let line = self.rec.line_of(node);
        self.rec.text(line, &out.text);
        out
    }

    fn variable(&mut self, name: &str, line: u32) -> Value {
        if let Some(value) = self.env.get(name) {
            return value.clone();
        }
        match name {
            "IFS" => Value::new(" "),
            "SHELL" => Value::new("/bin/zsh"),
            _ => variable(name, line),
        }
    }
}

/// Resolves the escapes that work inside double quotes.
fn unquoted(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_owned();
    }
    text.replace("\\\n", "").replace("\\\"", "\"").replace("\\$", "$").replace("\\`", "`").replace("\\\\", "\\")
}

/// Runs a line for the shell from another language.
pub(super) fn line(rec: &mut Recorder, code: &Value, line: u32, stdin: Option<&Value>) -> Value {
    if code.is_known() || !code.taint.is_empty() && !has_program(&code.text) {
        return rec.runs_with_stdin(code, Language::Shell, line, stdin);
    }
    // Parts are missing, but the program is known. Follow it with placeholders.
    let mut env = Env::new();
    let mut text = String::new();
    let mut start = 0;
    for (offset, _) in code.text.match_indices(UNKNOWN) {
        text.push_str(&code.text[start..offset]);
        let entry = code.interpolations.as_ref().and_then(|entries| {
            let index = entries.binary_search_by_key(&offset, |(at, _)| *at).ok()?;
            Some((index + 1, &entries[index].1))
        });
        // Other expressions and very large templates retain the combined origin.
        let (index, taint) = entry.unwrap_or((0, &code.taint));
        let name = format!("SKILLSCANNER_PART_{index}");
        env.assign(&name, Value::symbol("interpolation()").tainted(taint));
        text.push_str(&format!("${{{name}}}"));
        start = offset + UNKNOWN.len_utf8();
    }
    text.push_str(&code.text[start..]);
    let previous = rec.shell_env.take();
    rec.shell_env = Some(env);
    let out = rec.inner(&text, Language::Shell, line, stdin);
    rec.shell_env = previous;
    out
}

fn has_program(text: &str) -> bool {
    text.trim_start().chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '~'))
}
