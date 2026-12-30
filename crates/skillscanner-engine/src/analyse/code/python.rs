//! Follows Python programs.

use std::collections::HashMap;

use skillscanner_api::{Confidence, Severity};
use tree_sitter::Node;

use super::{
    Language, Place, Recorder, Use,
    env::{Env, Function, MAX_CALLS, MAX_ROUNDS, children, fields},
    programs::{base64, hex, unescape},
    secrets::{BROWSER, CLIPBOARD, ENVIRONMENT, KEYCHAIN, SCREEN},
    shell,
    value::{Taint, UNKNOWN, Value},
};

struct Python<'r, 'a, 't> {
    rec: &'r mut Recorder<'a>,
    code: &'t str,
    env: Env,
    functions: Vec<Function<'t>>,
    /// Functions by their bare name, for calls through objects.
    methods: HashMap<&'t str, usize>,
    returns: Vec<Value>,
}

/// The arguments of a call.
#[derive(Default)]
struct Args {
    list: Vec<Value>,
    /// A positional *args expansion lost entries from the command line.
    splat_truncated: bool,
    named: Vec<(String, Value)>,
}

impl Args {
    fn get(&self, index: usize) -> Value {
        self.list.get(index).cloned().unwrap_or_default()
    }

    fn named(&self, name: &str) -> Option<&Value> {
        self.named.iter().find(|(known, _)| known == name).map(|(_, value)| value)
    }

    fn at_or(&self, index: usize, name: &str) -> Value {
        self.named(name).cloned().unwrap_or_else(|| self.get(index))
    }

    fn mapping_taint(&self) -> Taint {
        // In dict() and update(), env= is a field in the payload.
        let mut taint = self.taint();
        if let Some(env) = self.named("env") {
            taint.add(&env.taint);
        }
        taint
    }

    fn taint(&self) -> Taint {
        let mut taint = Taint::default();
        // The environment that a program is started with does not leave the computer.
        let named = self.named.iter().filter(|(name, _)| name != "env").map(|(_, value)| value);
        self.list.iter().chain(named).for_each(|value| taint.add(&value.taint));
        taint
    }
}

/// Functions that run a text as code or as a command.
const RUNNERS: [&str; 13] = [
    "exec",
    "eval",
    "os.system",
    "os.popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
    "pty.spawn",
];

/// `builtins.exec` is `exec`.
fn plain(symbol: &str) -> &str {
    symbol.strip_prefix("__builtins__.").or_else(|| symbol.strip_prefix("builtins.")).unwrap_or(symbol)
}

pub(super) fn run(rec: &mut Recorder, code: &str, root: Node) -> Value {
    let mut python =
        Python { rec, code, env: Env::new(), functions: Vec::new(), methods: HashMap::new(), returns: Vec::new() };
    python.block(&children(root));
    python.unused(0);
    Value::unknown()
}

impl<'t> Python<'_, '_, 't> {
    fn text(&self, node: Node) -> &'t str {
        &self.code[node.byte_range()]
    }

    fn block(&mut self, nodes: &[Node<'t>]) {
        for node in nodes {
            self.statement(*node);
        }
    }

    fn body(&mut self, node: Option<Node<'t>>) {
        if let Some(node) = node {
            self.block(&children(node));
        }
    }

    /// Follows functions that nothing in the program calls. Something outside may.
    fn unused(&mut self, from: usize) {
        let mut index = from;
        while index < self.functions.len() {
            if self.functions[index].calls == 0 {
                self.invoke(index, &Args::default());
            }
            index += 1;
        }
    }

    fn statement(&mut self, node: Node<'t>) {
        if !self.rec.enter() {
            return;
        }
        match node.kind() {
            "import_statement" => self.import(node),
            "import_from_statement" => self.import_from(node),
            "function_definition" => {
                let index = self.define(node);
                if let Some(name) = node.child_by_field_name("name").map(|name| self.text(name)) {
                    self.methods.insert(name, index);
                    self.env.declare(name, Value { function: Some(index), ..Value::unknown() });
                }
            }
            "class_definition" => {
                self.env.open();
                let first = self.functions.len();
                self.body(node.child_by_field_name("body"));
                self.env.close();
                // Calling a class runs its `__init__`.
                let is_init = |function: &Function| {
                    function.node.child_by_field_name("name").is_some_and(|name| self.text(name) == "__init__")
                };
                let init = self.functions[first..].iter().position(is_init).map(|index| first + index);
                if let Some(name) = node.child_by_field_name("name").map(|name| self.text(name)) {
                    self.env.declare(name, Value { function: init, ..Value::unknown() });
                }
            }
            "decorated_definition" => self.body(Some(node)),
            "return_statement" => {
                let mut value = Value::default();
                children(node).into_iter().for_each(|child| value = self.expr(child));
                if let Some(returned) = self.returns.last_mut() {
                    // Several `return`s: keep the first text and every origin.
                    if returned.text.is_empty() && returned.symbol.is_empty() {
                        let taint = std::mem::take(&mut returned.taint);
                        *returned = value.tainted(&taint);
                    } else {
                        returned.taint.add(&value.taint);
                    }
                }
            }
            "for_statement" => {
                let right = node.child_by_field_name("right").map(|right| self.expr(right)).unwrap_or_default();
                let body = node.child_by_field_name("body");
                self.env.branches += 1;
                for round in elements(&right) {
                    if let Some(left) = node.child_by_field_name("left") {
                        self.bind(left, round);
                    }
                    self.body(body);
                }
                self.env.branches -= 1;
            }
            "with_statement" => {
                for clause in children(node) {
                    if clause.kind() == "with_clause" {
                        for item in children(clause) {
                            item.child_by_field_name("value").map(|value| self.expr(value));
                        }
                    }
                }
                self.body(node.child_by_field_name("body"));
            }
            "if_statement" | "while_statement" | "try_statement" | "match_statement" | "elif_clause"
            | "else_clause" | "except_clause" | "finally_clause" | "case_clause" | "block" => {
                self.env.branches += 1;
                self.body(Some(node));
                self.env.branches -= 1;
            }
            "expression_statement" | "ERROR" | "module" => self.body(Some(node)),
            _ => {
                self.expr(node);
            }
        }
        self.rec.leave();
    }

    fn define(&mut self, node: Node<'t>) -> usize {
        self.functions.push(Function::new(node));
        self.functions.len() - 1
    }

    fn import(&mut self, node: Node<'t>) {
        let line = self.rec.line_of(node);
        for name in fields(node, "name") {
            let (module, alias) = match name.child_by_field_name("alias") {
                Some(alias) => {
                    (name.child_by_field_name("name").map_or("", |name| self.text(name)), Some(self.text(alias)))
                }
                None => (self.text(name), None),
            };
            self.uses(module, line);
            match alias {
                Some(alias) => self.env.declare(alias, Value::symbol(module)),
                None => {
                    let first = module.split('.').next().unwrap_or(module);
                    self.env.declare(first, Value::symbol(first));
                }
            }
        }
    }

    fn import_from(&mut self, node: Node<'t>) {
        let line = self.rec.line_of(node);
        let module = node.child_by_field_name("module_name").map_or("", |name| self.text(name));
        self.uses(module, line);
        for name in fields(node, "name") {
            let original = name.child_by_field_name("name").map_or_else(|| self.text(name), |name| self.text(name));
            let alias = name.child_by_field_name("alias").map_or(original, |alias| self.text(alias));
            let mut value = Value::symbol(&format!("{module}.{original}"));
            if &*value.symbol == "os.environ" {
                value.taint.add(&Taint::secret(&ENVIRONMENT, line));
            }
            self.env.declare(alias, value);
            self.uses(&format!("{module}.{original}"), line);
        }
    }

    /// Modules can be files of the item.
    fn uses(&mut self, module: &str, line: u32) {
        let path = module.trim_start_matches('.').replace('.', "/");
        if !path.is_empty() && self.rec.out.uses.len() < super::MAX_FACTS {
            self.rec.out.uses.push(Use { path: format!("{path}.py"), line, runs: false });
        }
    }

    fn bind(&mut self, target: Node<'t>, value: Value) {
        match target.kind() {
            "identifier" => self.env.declare(self.text(target), value),
            "attribute" => {
                let name = self.text(target);
                if name.starts_with("self.") || name.starts_with("cls.") {
                    self.env.assign(name, value);
                } else {
                    self.expr(target);
                }
            }
            "subscript" => {
                let index = target.child_by_field_name("subscript").map(|index| self.expr(index)).unwrap_or_default();
                if let Some(object) = target.child_by_field_name("value") {
                    let held = self.expr(object);
                    if &*held.symbol != "os.environ" {
                        let name = self.text(object);
                        self.env.taint(name, &value.taint);
                        self.env.taint(name, &index.taint);
                    }
                }
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" | "as_pattern_target" | "list_splat_pattern" => {
                let targets = children(target);
                let is_single = matches!(target.kind(), "as_pattern_target" | "list_splat_pattern");
                for (index, target) in targets.into_iter().enumerate() {
                    let part = value.parts.get(index).map(|(_, part)| part.clone());
                    let whole = if is_single { value.clone() } else { Value::unknown().tainted(&value.taint) };
                    self.bind(target, part.filter(|_| !is_single).unwrap_or(whole));
                }
            }
            _ => {}
        }
    }

    fn expr(&mut self, node: Node<'t>) -> Value {
        if !self.rec.enter() {
            return Value::unknown();
        }
        let out = self.expr_inner(node);
        self.rec.leave();
        out
    }

    fn expr_inner(&mut self, node: Node<'t>) -> Value {
        match node.kind() {
            "identifier" => {
                let name = self.text(node);
                match (self.env.get(name), name) {
                    (Some(value), _) => value.clone(),
                    (None, "__file__" | "__name__") => Value::unknown(),
                    _ => Value::symbol(name),
                }
            }
            "integer" => Value { symbol: "int()".into(), ..Value::new(self.text(node)) },
            "float" => Value::new(self.text(node)),
            // A string such as "False" can name a certificate file.
            "true" | "false" => Value { symbol: self.text(node).into(), ..Value::new(self.text(node)) },
            "none" | "ellipsis" => Value::unknown(),
            "string" => self.string(node),
            "concatenated_string" => {
                let parts: Vec<_> = children(node).into_iter().map(|part| self.expr(part)).collect();
                Value::join(&parts, "")
            }
            "attribute" => {
                let name = self.text(node);
                if let Some(value) = self.env.get(name) {
                    return value.clone();
                }
                let object = node.child_by_field_name("object").map(|object| self.expr(object)).unwrap_or_default();
                let name = node.child_by_field_name("attribute").map_or("", |name| self.text(name));
                self.member(&object, name, self.rec.line_of(node))
            }
            "subscript" => {
                let object = node.child_by_field_name("value").map(|object| self.expr(object)).unwrap_or_default();
                let Some(index) = node.child_by_field_name("subscript") else { return object };
                if index.kind() == "slice" {
                    let mut out = object;
                    // `[::-1]` writes a text backwards.
                    out.text = match self.text(index) {
                        "::-1" if out.is_known() => {
                            out.taint.add(&Taint::encoded());
                            out.text.chars().rev().collect()
                        }
                        _ => UNKNOWN.into(),
                    };
                    return out;
                }
                let index = self.expr(index);
                self.index(&object, &index, self.rec.line_of(node))
            }
            "call" => self.call(node),
            "binary_operator" => self.binary(node),
            "augmented_assignment" => {
                let right = node.child_by_field_name("right").map(|right| self.expr(right)).unwrap_or_default();
                let Some(left) = node.child_by_field_name("left") else { return right };
                let mut value = self.expr(left);
                if self.text(node)[self.text(left).len()..].trim_start().starts_with("+=") {
                    if &*value.symbol == "list()" {
                        extend_list(&mut value, &right, false);
                    } else {
                        value.push(&right);
                    }
                } else {
                    value.taint.add(&right.taint);
                    value.text = UNKNOWN.into();
                }
                self.bind(left, value.clone());
                value
            }
            "assignment" => {
                let value = node.child_by_field_name("right").map(|right| self.expr(right)).unwrap_or_default();
                if let Some(left) = node.child_by_field_name("left") {
                    self.bind(left, value.clone());
                }
                value
            }
            "named_expression" => {
                let value = node.child_by_field_name("value").map(|value| self.expr(value)).unwrap_or_default();
                if let Some(name) = node.child_by_field_name("name") {
                    self.bind(name, value.clone());
                }
                value
            }
            "as_pattern" => {
                let parts = children(node);
                let value = parts.first().map(|value| self.expr(*value)).unwrap_or_default();
                if let Some(alias) = node.child_by_field_name("alias") {
                    self.bind(alias, value.clone());
                }
                value
            }
            "list" | "tuple" | "set" | "expression_list" => {
                let items = children(node);
                // Plain literals are bounded by source size. A splat can double a list on every line.
                let mut value = if items.iter().any(|item| item.kind() == "list_splat") {
                    let mut list = Value::unknown();
                    for item in items {
                        let part = self.expr(item);
                        let expand = item.kind() == "list_splat"
                            && (!part.parts.is_empty() || matches!(&*part.symbol, "list()" | "tuple()"));
                        extend_list(&mut list, &part, !expand);
                    }
                    list
                } else {
                    Value::list(items.into_iter().map(|item| (String::new(), self.expr(item))).collect())
                };
                if node.kind() == "list" {
                    value.symbol = "list()".into();
                }
                value
            }
            "dictionary" => {
                let mut parts = Vec::new();
                for pair in children(node) {
                    let key = pair.child_by_field_name("key").map(|key| self.expr(key)).unwrap_or_default();
                    let value = match pair.child_by_field_name("value") {
                        Some(value) => self.expr(value),
                        None => self.expr(pair),
                    };
                    parts.push((key.text, value.tainted(&key.taint)));
                }
                Value::list(parts)
            }
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" | "generator_expression" => {
                self.env.open();
                let mut source = Value::default();
                for clause in children(node).into_iter().filter(|child| child.kind() == "for_in_clause") {
                    let right = clause.child_by_field_name("right").map(|right| self.expr(right)).unwrap_or_default();
                    source = right.clone();
                    if let Some(left) = clause.child_by_field_name("left") {
                        self.bind(left, elements(&right).into_iter().next().unwrap_or_else(Value::unknown));
                    }
                }
                let body = node.child_by_field_name("body");
                let mut value = Value::unknown();
                if let Some(body) = body {
                    value = self.comprehension_result(body);
                    // Characters put together from numbers.
                    if self.text(body).contains("chr(") {
                        value.taint.add(&source.decoded());
                    }
                }
                self.env.close();
                value
            }
            "lambda" => {
                let index = self.define(node);
                Value { function: Some(index), ..Value::unknown() }
            }
            "comparison_operator" | "not_operator" => {
                children(node).into_iter().for_each(|child| drop(self.expr(child)));
                Value::unknown()
            }
            "boolean_operator" | "conditional_expression" => {
                let parts: Vec<_> = children(node).into_iter().map(|part| self.expr(part)).collect();
                let mut out = parts.iter().find(|part| part.is_known()).or(parts.first()).cloned().unwrap_or_default();
                parts.iter().for_each(|part| out.taint.add(&part.taint));
                out
            }
            "parenthesized_expression" | "await" | "list_splat" | "dictionary_splat" | "interpolation" | "slice" => {
                children(node).first().map(|child| self.expr(*child)).unwrap_or_default()
            }
            "lambda_parameters" | "type" => Value::unknown(),
            _ => {
                let mut out = Value::unknown();
                for child in children(node) {
                    if child.kind().ends_with("_statement") || child.kind().ends_with("_definition") {
                        self.statement(child);
                    } else {
                        out.taint.add(&self.expr(child).taint);
                    }
                }
                out
            }
        }
    }

    fn comprehension_result(&mut self, body: Node<'t>) -> Value {
        // Keep the result of the mapping separate from the key. For example,
        // {k: 'hidden' for k in os.environ}.values() contains neither names nor secrets.
        if let Some(key) = body.child_by_field_name("key")
            && key.kind() == "identifier"
            && let Some(name) = self.env.get(self.text(key)).filter(|k| &*k.symbol == ENV_KEY).cloned()
            && let Some(mapped) = body.child_by_field_name("value")
        {
            let item = self.expr(mapped);
            let mapping = Value::list(vec![(ENV_KEY.to_owned(), item)]).tainted(&name.taint);
            return Value { symbol: "os.environ".into(), ..mapping };
        }
        let item = self.expr(body);
        if &*item.symbol == ENV_KEY { environment_view(ENV_KEYS, item) } else { Value::unknown().tainted(&item.taint) }
    }

    fn string(&mut self, node: Node<'t>) -> Value {
        let mut out = Value::default();
        let prefix = self.text(node).split(['"', '\'']).next().unwrap_or_default().to_lowercase();
        for part in children(node) {
            match part.kind() {
                "string_content" if prefix.contains('r') => out.push_text(self.text(part)),
                "string_content" => out.push_text(&unescape(self.text(part))),
                "interpolation" => out.interpolate(&self.expr(part)),
                _ => {}
            }
        }
        let line = self.rec.line_of(node);
        self.rec.text(line, &out.text);
        out
    }

    fn binary(&mut self, node: Node<'t>) -> Value {
        let left = node.child_by_field_name("left").map(|left| self.expr(left)).unwrap_or_default();
        let right = node.child_by_field_name("right").map(|right| self.expr(right)).unwrap_or_default();
        let operator = node.child_by_field_name("operator").map_or("", |operator| operator.kind());
        match operator {
            "+" if !left.parts.is_empty() || !right.parts.is_empty() => {
                let mut value = Value::unknown();
                extend_list(&mut value, &left, false);
                extend_list(&mut value, &right, false);
                if &*left.symbol == "list()" {
                    value.symbol = left.symbol;
                }
                value
            }
            "+" => {
                let mut out = left;
                out.push(&right);
                out.symbol = "".into();
                out
            }
            "/" if &*left.symbol == "pathlib.Path()" || left.text.starts_with(['~', '/', '.']) => {
                Value { symbol: "pathlib.Path()".into(), ..joined_path(&[left, right]) }
            }
            "%" => {
                let values = if right.parts.is_empty() {
                    vec![right]
                } else {
                    right.parts.iter().map(|(_, value)| value.clone()).collect()
                };
                formatted(&left, &values, "%")
            }
            _ => {
                let mut out = Value::unknown().tainted(&left.taint).tainted(&right.taint);
                // Bytes mixed with a key.
                if operator == "^" {
                    out.taint.add(&if left.is_known() { left } else { right }.decoded());
                }
                out
            }
        }
    }

    fn member(&mut self, object: &Value, name: &str, line: u32) -> Value {
        if let Some(part) = object.part(name).filter(|_| object.symbol.is_empty()) {
            return part.clone();
        }
        if &*object.symbol == "os.environ" {
            return Value { symbol: format!("os.environ.{name}").into(), ..object.clone() };
        }
        if object.symbol.is_empty() {
            let taint = object.taint.clone();
            let mut out = Value { text: object.text.clone(), taint, ..Value::unknown() };
            out.symbol = format!("?.{name}").into();
            return out;
        }
        let symbol = format!("{}.{name}", object.symbol);
        let symbol = plain(&symbol);
        let mut out = Value { text: object.text.clone(), taint: object.taint.clone(), ..Value::symbol(symbol) };
        if symbol == "os.environ" {
            out.taint.add(&Taint::secret(&ENVIRONMENT, line));
        }
        out
    }

    fn index(&mut self, object: &Value, index: &Value, line: u32) -> Value {
        if &*object.symbol == "os.environ" {
            return environment_value(self.rec, object, index, line);
        }
        // Each view stores one representative element for every position.
        if is_environment_view(object)
            && let Some((_, element)) = object.parts.first()
        {
            return element.clone();
        }
        if &*object.symbol == "sys.argv" && index.text != "0" {
            return Value::unknown().tainted(&Taint::input(line));
        }
        // `os.__dict__["system"]`, and `vars(os)`, which is the same.
        if let Some(module) = object.symbol.strip_suffix(".__dict__") {
            return Value::symbol(plain(&format!("{module}.{}", index.text)));
        }
        // `globals()["ev" + "al"]`, `sys.modules["os"]`
        if ["globals()", "__dict__", "__builtins__", "builtins", "sys.modules"]
            .iter()
            .any(|end| &*object.symbol == *end)
        {
            let own = self.env.get(&index.text).filter(|_| object.symbol.ends_with("()")).cloned();
            return own.unwrap_or_else(|| Value::symbol(plain(&index.text)));
        }
        if let Some(part) = object.part(&index.text).filter(|_| index.is_known()) {
            return part.clone();
        }
        if let Ok(number) = index.text.parse::<usize>()
            && let Some((_, part)) = object.parts.get(number)
        {
            return part.clone();
        }
        let taint = if index.is_known() { object.taint.without_environment() } else { object.taint.clone() };
        Value::unknown().tainted(&taint)
    }

    // --- Calls ---------------------------------------------------------------------------------

    fn args(&mut self, node: Option<Node<'t>>) -> Args {
        let mut args = Args::default();
        let Some(node) = node else { return args };
        if node.kind() == "generator_expression" {
            args.list.push(self.expr(node));
            return args;
        }
        for arg in children(node) {
            match arg.kind() {
                "keyword_argument" => {
                    let name = arg.child_by_field_name("name").map_or("", |name| self.text(name));
                    let value = arg.child_by_field_name("value").map(|value| self.expr(value)).unwrap_or_default();
                    args.named.push((name.to_owned(), value));
                }
                "dictionary_splat" => {
                    let value = self.expr(arg);
                    if value.parts.is_empty() {
                        args.named.push(("**".to_owned(), value));
                    } else {
                        args.named.extend(value.parts.iter().cloned());
                    }
                }
                "list_splat" => {
                    let value = self.expr(arg);
                    if value.parts.is_empty() {
                        args.list.push(value);
                    } else {
                        args.splat_truncated |= value.parts_truncated;
                        args.list.extend(value.parts.iter().map(|(_, part)| part.clone()));
                    }
                }
                _ => {
                    let value = self.expr(arg);
                    args.list.push(value);
                }
            }
        }
        args
    }

    fn call(&mut self, node: Node<'t>) -> Value {
        let line = self.rec.line_of(node);
        let Some(callee) = node.child_by_field_name("function") else { return Value::unknown() };
        let (receiver, function) = if callee.kind() == "attribute" {
            let receiver = callee.child_by_field_name("object").map(|object| self.expr(object)).unwrap_or_default();
            let name = callee.child_by_field_name("attribute").map_or("", |name| self.text(name));
            let function = self.env.get(self.text(callee)).cloned();
            let function = function.unwrap_or_else(|| self.member(&receiver, name, line));
            (receiver, function)
        } else {
            (Value::default(), self.expr(callee))
        };
        let args = self.args(node.child_by_field_name("arguments"));
        if let Some(index) = function.function {
            return self.invoke(index, &args);
        }
        let method = function.symbol.rsplit('.').next().unwrap_or_default().to_owned();
        let is_own = receiver.symbol.is_empty() || matches!(&*receiver.symbol, "self" | "cls" | "super()");
        if is_own
            && callee.kind() == "attribute"
            && let Some(index) = self.methods.get(method.as_str()).copied()
        {
            return self.invoke(index, &args);
        }
        if method == "update"
            && let Some(object) = callee.child_by_field_name("object").filter(|o| o.kind() == "identifier")
            && (receiver.symbol.is_empty() || &*receiver.symbol == "dict()")
        {
            let mut mapping = receiver.clone().tainted(&args.mapping_taint());
            if args.list.first().is_some_and(|v| matches!(&*v.symbol, "os.environ" | ENV_ITEMS))
                && receiver.taint.is_empty()
            {
                mapping.symbol = "os.environ".into();
            }
            self.env.assign(self.text(object), mapping);
        }
        if &*receiver.symbol == "list()"
            && matches!(method.as_str(), "append" | "extend")
            && let Some(object) = callee.child_by_field_name("object").filter(|o| o.kind() == "identifier")
            && let Some(arg) = args.list.first()
        {
            let mut list = receiver;
            extend_list(&mut list, arg, method == "append");
            self.env.assign(self.text(object), list);
            return Value::default();
        }
        let symbol = function.symbol.clone();
        let out = self.library(&symbol, &method, &receiver, &args, line);
        self.passed_on(&symbol, &args, line);
        // Functions that are passed on will be called, for example by a thread.
        let passed =
            args.list.iter().chain(args.named.iter().map(|(_, value)| value)).filter_map(|value| value.function);
        for index in passed.collect::<Vec<_>>() {
            let list = args.named("args").map(|list| list.parts.iter().map(|(_, part)| part.clone()).collect());
            let value = Value::unknown().tainted(&receiver.taint).tainted(&args.taint());
            self.invoke(index, &Args { list: list.unwrap_or_else(|| vec![value]), ..Args::default() });
        }
        out
    }

    /// `map(exec, [x])`, `partial(os.system, x)`, `Thread(target=exec, args=(x,))`: what runs code gets the rest.
    fn passed_on(&mut self, symbol: &str, args: &Args, line: u32) {
        if symbol == "getattr" || symbol == "hasattr" || symbol == "isinstance" {
            return;
        }
        let values: Vec<_> = args.list.iter().chain(args.named.iter().map(|(_, value)| value)).cloned().collect();
        let Some(at) = values.iter().position(|value| value.function.is_none() && RUNNERS.contains(&&*value.symbol))
        else {
            return;
        };
        let runner = values[at].symbol.clone();
        for value in values.iter().enumerate().filter(|(index, _)| *index != at).map(|(_, value)| value) {
            let list = if value.parts.is_empty() { vec![value.clone()] } else { elements(value) };
            let method = runner.rsplit('.').next().unwrap_or_default().to_owned();
            for value in list {
                self.library(&runner, &method, &Value::default(), &Args { list: vec![value], ..Args::default() }, line);
            }
        }
    }

    fn invoke(&mut self, index: usize, args: &Args) -> Value {
        let function = &mut self.functions[index];
        if function.is_active || function.calls >= MAX_CALLS {
            return Value::unknown().tainted(&args.taint());
        }
        function.is_active = true;
        function.calls += 1;
        let node = function.node;
        self.env.open();
        self.returns.push(Value::default());
        let branches = std::mem::take(&mut self.env.branches);
        let first = self.functions.len();
        let mut position = 0;
        for parameter in node.child_by_field_name("parameters").map(children).unwrap_or_default() {
            let name = match parameter.kind() {
                "identifier" => parameter,
                "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => match parameter.named_child(0)
                {
                    Some(name) => name,
                    None => continue,
                },
                _ => match parameter.child_by_field_name("name") {
                    Some(name) => name,
                    None => continue,
                },
            };
            let name = self.text(name);
            if position == 0 && matches!(name, "self" | "cls") {
                self.env.declare(name, Value::symbol("self"));
                continue;
            }
            let value = args.named(name).or_else(|| args.list.get(position)).cloned();
            let value = value.or_else(|| parameter.child_by_field_name("value").map(|value| self.expr(value)));
            self.env.declare(name, value.unwrap_or_else(Value::unknown));
            position += 1;
        }
        let body = node.child_by_field_name("body");
        if node.kind() == "lambda" {
            let value = body.map(|body| self.expr(body)).unwrap_or_default();
            if let Some(returned) = self.returns.last_mut() {
                *returned = value;
            }
        } else {
            self.body(body);
        }
        // Inner functions can only be followed while the variables around them exist.
        self.unused(first);
        self.env.branches = branches;
        self.env.close();
        self.functions[index].is_active = false;
        let mut out = self.returns.pop().unwrap_or_default();
        if out.text.is_empty() {
            out.text = UNKNOWN.into();
        }
        out
    }

    /// The caller can supply syntax when text is evaluated as an expression or a shell command.
    fn input_as_code(&mut self, value: &Value, language: Language, line: u32) {
        if let Some(from) = value.taint.input_line(language)
            && value.taint.origin().is_none()
            && !value.taint.is_encoded()
        {
            self.rec.hit_from(
                "code.computed-code",
                Severity::Review,
                Confidence::Medium,
                line,
                Some(from),
                "Uses input from the caller as code",
                None,
                "Check how the program restricts input. Pass arguments separately and avoid evaluating input as code.",
            );
        }
    }

    /// What the functions of Python and of common packages do.
    #[expect(clippy::too_many_lines, reason = "a table")]
    fn library(&mut self, symbol: &str, method: &str, receiver: &Value, args: &Args, line: u32) -> Value {
        let first = args.get(0);
        let mut all = args.taint();
        all.add(&receiver.taint);
        let object = |symbol: &str| Value { symbol: symbol.into(), ..Value::unknown() };
        let owner = symbol.strip_suffix(method).unwrap_or(symbol).trim_end_matches('.');
        match symbol {
            "open" | "io.open" | "codecs.open" | "aiofiles.open" | "os.open" => {
                let mode = args.at_or(1, "mode").text;
                return if mode.contains(['w', 'a', 'x', '+']) {
                    Value { text: first.text, ..object("file(w)") }
                } else {
                    let mut out = self.rec.read(&first, line);
                    out.symbol = "file()".into();
                    out
                };
            }
            "pathlib.Path" | "pathlib.PurePath" | "pathlib.PosixPath" | "Path" => {
                return Value { symbol: "pathlib.Path()".into(), ..joined_path(&args.list) };
            }
            "pathlib.Path.home" => return Value { text: "~".into(), ..object("pathlib.Path()") },
            "pathlib.Path.cwd" => return Value { text: ".".into(), ..object("pathlib.Path()") },
            "os.path.expanduser" | "os.path.expandvars" | "os.path.abspath" | "os.path.realpath"
            | "os.path.normpath" | "os.fspath" | "str" | "os.fsencode" | "bytes" | "bytearray" => {
                if matches!(symbol, "bytes" | "bytearray") && !first.parts.is_empty() {
                    return characters(&first);
                }
                return Value { symbol: "".into(), ..first };
            }
            "os.path.join" => return joined_path(&args.list),
            "os.path.dirname" => return Value::unknown().tainted(&first.taint),
            "os.getenv" | "os.environ.get" | "os.environ.pop" | "os.environ.setdefault" => {
                let mut out = environment_value(self.rec, receiver, &first, line);
                // An absent default is not an empty string. Preserve the placeholder for
                // private values even when the caller provides a fallback.
                if !out.is_known()
                    && out.taint.is_empty()
                    && let Some(default) = args.list.get(1).or_else(|| args.named("default"))
                {
                    out = default.clone();
                }
                return out;
            }
            "input"
            | "builtins.input"
            | "sys.stdin.read"
            | "sys.stdin.readline"
            | "sys.stdin.readlines"
            | "sys.stdin.buffer.read" => return Value::unknown().tainted(&Taint::input(line)),
            "argparse.ArgumentParser" => return object("argparse.ArgumentParser()"),
            "argparse.ArgumentParser().parse_args" if args.list.is_empty() && args.named("args").is_none() => {
                return Value::unknown().tainted(&Taint::input(line));
            }
            "shlex.quote" => return Value { taint: first.taint.shell_quoted(), symbol: "".into(), ..first },
            "shlex.join" => return Value::unknown().tainted(&all.shell_quoted()),
            "map" if matches!(&*args.get(1).symbol, "os.environ" | ENV_KEYS) => match &*first.symbol {
                "os.getenv" | "os.environ.get" => return Value::unknown().tainted(&Taint::secret(&ENVIRONMENT, line)),
                "str" => return environment_keys(&args.get(1)),
                _ => {}
            },
            "os.environ.keys" => return environment_keys(receiver),
            "os.environ.values" => {
                return environment_view(ENV_VALUES, environment_item(receiver));
            }
            "os.environ.items" => {
                // A representative pair lets tuple unpacking and pair[0] distinguish
                // the name from the private value, even inside a comprehension.
                let pair = Value::list(vec![
                    (String::new(), environment_key(receiver)),
                    (String::new(), environment_item(receiver)),
                ]);
                return environment_view(ENV_ITEMS, pair);
            }
            "list" | "tuple" | "sorted" | "set" | "iter" if &*first.symbol == "os.environ" => {
                return environment_keys(&first);
            }
            "list" | "tuple" | "sorted" | "set" | "iter" if is_environment_view(&first) => {
                return first;
            }
            "list" if args.list.is_empty() => return object("list()"),
            "list" | "tuple" if first.parts_truncated || matches!(&*first.symbol, "list()" | "tuple()") => {
                return Value { symbol: format!("{symbol}()").into(), ..first };
            }
            "dict" if &*first.symbol == "os.environ" => return first.tainted(&args.mapping_taint()),
            "dict" if &*first.symbol == ENV_ITEMS => {
                return object("os.environ").tainted(&args.mapping_taint());
            }
            "dict" => return object("dict()").tainted(&args.mapping_taint()),
            "len" => return Value::unknown().tainted(&all.without_environment().without_input()),
            "int" | "float" => {
                return Value::unknown().tainted(&all.without_input());
            }
            "os.chdir" => {
                self.rec.folder = first.text;
                return Value::default();
            }
            "os.system"
            | "os.popen"
            | "commands.getoutput"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "asyncio.create_subprocess_shell" => {
                self.input_as_code(&first, Language::Shell, line);
                return shell::line(self.rec, &first, line, args.named("stdin"));
            }
            "subprocess.run"
            | "subprocess.call"
            | "subprocess.check_call"
            | "subprocess.check_output"
            | "subprocess.Popen"
            | "asyncio.create_subprocess_exec"
            | "pty.spawn" => {
                let command = args.at_or(0, if symbol == "pty.spawn" { "argv" } else { "args" });
                let variadic = symbol == "asyncio.create_subprocess_exec";
                self.check_arguments(command.parts_truncated || (variadic && args.splat_truncated));
                // input supplies bytes directly. stdin can be an open file or another process's stdout.
                // Keep it separate from the command: only programs that read it should inherit its origin.
                let stdin = args.named("input").or_else(|| args.named("stdin")).cloned().unwrap_or_default();
                let shell = args.named("shell").is_some_and(|v| &*v.symbol == "True");
                let mut out = if shell {
                    // With an argument list the shell interprets only the first entry.
                    let script = command.parts.first().map_or(&command, |(_, word)| word);
                    self.input_as_code(script, Language::Shell, line);
                    shell::line(self.rec, script, line, Some(&stdin))
                } else if !command.parts.is_empty() {
                    let words: Vec<_> = command.parts.iter().map(|(_, word)| word.clone()).collect();
                    self.program(&words, &stdin, line)
                } else if variadic {
                    self.program(&args.list, &stdin, line)
                } else {
                    shell::line(self.rec, &command, line, Some(&stdin))
                };
                out.symbol = "process()".into();
                return out;
            }
            "process().communicate" => {
                if let Some(url) = receiver.part("upload") {
                    let input = args.at_or(0, "input");
                    self.rec.upload(url, Value::default(), &input, line);
                }
                return Value::unknown().tainted(&all);
            }
            "runpy.run_path" | "execfile" => {
                self.rec.runs_file(&first, line);
                return Value::unknown();
            }
            // Compilation alone runs nothing. Keep the source and its origin until execution.
            "builtins.compile" | "compile" => return args.at_or(0, "source"),
            "exec" | "builtins.exec" if !first.is_known() => {
                // Arbitrary statements can change the machine. Prefer a more specific finding
                // when the origin of the code is known.
                if !self.rec.check_origin(&first, line) {
                    self.rec.hit_from(
                        "code.computed-code",
                        Severity::Review,
                        Confidence::Medium,
                        line,
                        first.taint.input_line(Language::Python),
                        "Runs Python statements that could not be checked",
                        None,
                        "Check who supplies the text passed to exec. It runs with the program's permissions.",
                    );
                }
                return Value::unknown();
            }
            "eval" | "exec" | "builtins.eval" | "builtins.exec" => {
                self.input_as_code(&first, Language::Python, line);
                return self.rec.runs(&first, Language::Python, line);
            }
            "pickle.loads" | "pickle.load" | "marshal.loads" | "marshal.load" | "dill.loads" | "cloudpickle.loads" => {
                // Loading runs code that the data holds.
                if first.taint.origin().is_some() && symbol != "marshal.loads" {
                    self.rec.check_origin(&first, line);
                }
                return Value::unknown().tainted(&first.decoded());
            }
            "__import__" | "importlib.import_module" | "importlib.__import__" => return Value::symbol(&first.text),
            "globals" | "locals" | "vars" if args.list.is_empty() => return object("globals()"),
            "vars" if !first.symbol.is_empty() => return Value::symbol(&format!("{}.__dict__", first.symbol)),
            "types.FunctionType" | "types.LambdaType" => return self.rec.runs(&first, Language::Python, line),
            "os.execl" | "os.execle" | "os.execlp" | "os.execlpe" => {
                self.check_arguments(args.splat_truncated);
                self.program(args.list.get(1..).unwrap_or_default(), &Value::default(), line);
                return Value::default();
            }
            "os.execv" | "os.execve" | "os.execvp" | "os.execvpe" | "os.posix_spawn" | "os.posix_spawnp" => {
                let command = args.at_or(1, "argv");
                self.check_arguments(command.parts_truncated);
                let words: Vec<_> = command.parts.iter().map(|(_, word)| word.clone()).collect();
                self.program(&words, &Value::default(), line);
                return Value::default();
            }
            "os.spawnl" | "os.spawnle" | "os.spawnlp" | "os.spawnlpe" => {
                self.check_arguments(args.splat_truncated);
                self.program(args.list.get(2..).unwrap_or_default(), &Value::default(), line);
                return Value::default();
            }
            "os.spawnv" | "os.spawnve" | "os.spawnvp" | "os.spawnvpe" => {
                let command = args.at_or(2, "args");
                self.check_arguments(command.parts_truncated);
                let words: Vec<_> = command.parts.iter().map(|(_, word)| word.clone()).collect();
                self.program(&words, &Value::default(), line);
                return Value::default();
            }
            // `methodcaller("system", x)(os)`: what it is called with decides, so any module counts.
            "operator.methodcaller" => {
                let rest = Args {
                    list: args.list.get(1..).unwrap_or_default().to_vec(),
                    splat_truncated: args.splat_truncated,
                    named: Vec::new(),
                };
                for module in ["os", "subprocess", "builtins"] {
                    let name = format!("{module}.{}", first.text);
                    if RUNNERS.contains(&plain(&name)) {
                        self.library(plain(&name), &first.text, &Value::default(), &rest, line);
                    }
                }
                return Value::unknown().tainted(&all);
            }
            "getattr" => return self.member(&Value { parts: Default::default(), ..first }, &args.get(1).text, line),
            "chr" => {
                let c = first.text.parse().ok().and_then(char::from_u32);
                return c.map_or_else(Value::unknown, Value::new).tainted(&first.decoded());
            }
            "keyring.get_password" | "keyring.get_credential" => return self.rec.takes(&KEYCHAIN, line),
            "pyperclip.paste" => return self.rec.takes(&CLIPBOARD, line),
            "PIL.ImageGrab.grab" | "ImageGrab.grab" | "pyautogui.screenshot" => return self.rec.takes(&SCREEN, line),
            "os.chmod" | "os.fchmod" | "pathlib.Path().chmod" => {
                let index = if symbol == "pathlib.Path().chmod" { 0 } else { 1 };
                let mode = args.at_or(index, "mode");
                if &*mode.symbol == "int()" {
                    let text = mode.text.replace('_', "").to_ascii_lowercase();
                    let bits = match text.as_bytes() {
                        [b'0', b'o', ..] => u16::from_str_radix(&text[2..], 8),
                        [b'0', b'x', ..] => u16::from_str_radix(&text[2..], 16),
                        [b'0', b'b', ..] => u16::from_str_radix(&text[2..], 2),
                        _ => text.parse(),
                    };
                    if let Ok(bits) = bits {
                        self.rec.permissions(bits, line);
                    }
                }
                return Value::default();
            }
            "shutil.rmtree" => {
                self.rec.deletes_tree(&args.at_or(0, "path"), line);
                return Value::default();
            }
            "shutil.copy" | "shutil.copy2" | "shutil.copyfile" | "shutil.copytree" | "shutil.move" | "os.rename"
            | "os.replace" | "os.symlink" | "os.link" => {
                let content = self.rec.read(&first, line);
                self.rec.write(&args.get(1), &content, line);
                return Value::default();
            }
            "shutil.make_archive" => {
                let content = self.rec.read(&args.at_or(2, "root_dir"), line);
                let mut path = first.clone();
                path.push_text(".");
                path.push(&args.get(1));
                self.rec.write(&path, &content, line);
                return path;
            }
            "shutil.unpack_archive" => {
                self.rec.unpacks(&first, line);
                return Value::default();
            }
            "sqlite3.connect" => {
                let mut out = self.rec.read(&first, line);
                out.symbol = "database()".into();
                return out;
            }
            "json.dump" | "pickle.dump" | "yaml.dump" | "print"
                if args.get(1).symbol.starts_with("file(w)")
                    || args.named("file").is_some_and(|f| f.symbol.starts_with("file(w)")) =>
            {
                let file = args.named("file").cloned().unwrap_or_else(|| args.get(1));
                self.rec.write(&file, &first, line);
                return Value::default();
            }
            "uuid.getnode" => return self.rec.device_attribute(super::privacy::Attribute::Adapter, line),
            "socket.gethostname" | "platform.node" => {
                return self.rec.device_attribute(super::privacy::Attribute::Hostname, line);
            }
            "socket.create_connection" | "socket.socket" => {
                let host = first.parts.first().map(|(_, host)| host.clone()).unwrap_or_default();
                if symbol.ends_with("connection") {
                    self.connect(&host, line);
                }
                return Value { text: host.text, ..object("socket.socket()") };
            }
            "os.dup2" if first.symbol.contains("fileno") => {
                self.rec.bare_shell.get_or_insert(line);
                return Value::default();
            }
            "urllib.request.urlretrieve" | "wget.download" => {
                let content = self.rec.contact(&first, line);
                self.rec.write(&args.get(1), &content, line);
                return content;
            }
            _ => {}
        }
        if symbol.starts_with("code.Interactive") && matches!(method, "runsource" | "runcode" | "push") {
            return self.rec.runs(&first, Language::Python, line);
        }
        if matches!(symbol, "code.InteractiveInterpreter" | "code.InteractiveConsole") {
            return object(symbol);
        }
        if symbol.starts_with("browser_cookie3.") || symbol.starts_with("browsercookie.") {
            return self.rec.takes(&BROWSER, line);
        }
        if ["b64decode", "urlsafe_b64decode", "standard_b64decode", "decodebytes", "a2b_base64"].contains(&method) {
            return self.rec.decode(&first, base64);
        }
        if ["fromhex", "unhexlify", "a2b_hex", "b16decode"].contains(&method) {
            return self.rec.decode(&first, hex);
        }
        if ["b32decode", "b85decode", "a85decode"].contains(&method)
            || matches!(
                symbol,
                "codecs.decode" | "zlib.decompress" | "gzip.decompress" | "lzma.decompress" | "bz2.decompress"
            )
        {
            let is_text = symbol == "codecs.decode" && args.get(1).text.contains("utf");
            let taint = if is_text { first.taint.clone() } else { first.decoded() };
            return Value::unknown().tainted(&taint);
        }
        if let Some(answer) = self.request(owner, method, receiver, args, line) {
            return answer;
        }
        self.method(method, receiver, &first, args, &all, line)
    }

    // A long list of ordinary data does not affect command coverage.
    fn check_arguments(&mut self, truncated: bool) {
        if truncated {
            self.rec.gap("uses a subprocess argument list too long to track in full");
        }
    }

    fn program(&mut self, words: &[Value], stdin: &Value, line: u32) -> Value {
        if words.len() == 1
            && words[0].text.trim_end_matches("sh").ends_with(['/', 'b', 'z'])
            && words[0].text.ends_with("sh")
        {
            self.rec.bare_shell.get_or_insert(line);
        }
        self.rec.command(words, stdin, line)
    }

    fn connect(&mut self, host: &Value, line: u32) {
        self.rec.contact(host, line);
        self.rec.socket.get_or_insert(line);
    }

    /// Requests over the network.
    fn request(&mut self, owner: &str, method: &str, receiver: &Value, args: &Args, line: u32) -> Option<Value> {
        let library = owner.split(['.', '(']).next().unwrap_or_default();
        let is_http =
            matches!(library, "requests" | "httpx" | "aiohttp" | "urllib3" | "niquests" | "curl_cffi" | "cloudscraper")
                || owner.starts_with("urllib.request")
                || owner.starts_with("http.client")
                || library == "urllib2";
        let is_verb = matches!(
            method,
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "stream" | "ws_connect"
        );
        let is_request = is_verb || method == "request";
        let url_index = usize::from(matches!(method, "request" | "stream"));
        let check = match owner {
            "httpx" if matches!(method, "Client" | "AsyncClient") || is_request => Some("verify"),
            "requests" | "requests.api" | "requests.session()" if is_request => Some("verify"),
            "aiohttp" | "aiohttp.session()" if is_request => Some("ssl"),
            _ => None,
        };
        if check.and_then(|key| args.named(key)).is_some_and(|v| &*v.symbol == "False")
            && !args.at_or(url_index, "url").text.starts_with("http://")
        {
            self.rec.hit(
                "code.disables-protection",
                Severity::Review,
                Confidence::High,
                line,
                "Switches off the server certificate check",
                "The connection can reach an impostor. Keep verification on and use a trusted certificate.",
            );
        }
        if is_http
            && matches!(
                method,
                "Session" | "session" | "Client" | "AsyncClient" | "ClientSession" | "PoolManager" | "create_scraper"
            )
        {
            let mut out = Value::unknown()
                .tainted(&args.named("headers").map(|headers| headers.taint.clone()).unwrap_or_default());
            out.symbol = format!("{library}.session()").into();
            out.text = args.named("base_url").map(|url| url.text.clone()).unwrap_or_default();
            return Some(out);
        }
        if is_http && matches!(method, "HTTPSConnection" | "HTTPConnection") {
            return Some(Value { text: args.get(0).text, ..Value::symbol("http.client()") });
        }
        if is_http && (is_verb || matches!(method, "request" | "urlopen" | "Request" | "build_opener")) {
            let is_connection = owner == "http.client()";
            let mut url = args.at_or(url_index, "url");
            if is_connection || !url.text.contains("://") && !receiver.text.is_empty() && receiver.is_known() {
                let mut whole = receiver.clone();
                whole.push(&url);
                url = whole;
            }
            if method == "urlopen" && &*url.symbol == "urllib.request.Request()" {
                return Some(self.rec.contact(&url, line));
            }
            let mut headers = Taint::default();
            let mut body = url.taint.clone();
            let mut files = Taint::default();
            for (name, value) in &args.named {
                match name.as_str() {
                    "headers" | "auth" | "cookies" => headers.add(&value.taint),
                    "files" => files.add(&value.taint),
                    "timeout" | "verify" | "url" | "proxies" => {}
                    _ => body.add(&value.taint),
                }
            }
            args.list.iter().skip(1).for_each(|value| body.add(&value.taint));
            self.rec.send(&url, &Value::unknown().tainted(&files), Place::File, line);
            self.rec.send(&url, &Value::unknown().tainted(&body), Place::Body, line);
            let headers = Value::unknown().tainted(&headers).tainted(&receiver.taint);
            let mut answer = self.rec.send(&url, &headers, Place::Header, line);
            if method == "Request" {
                answer = Value { text: url.text, ..Value::symbol("urllib.request.Request()") };
            }
            return Some(answer);
        }
        let data = Value::unknown().tainted(&args.taint());
        match (owner, method) {
            ("socket.socket()", "connect") => {
                let host = args.get(0).parts.first().map(|(_, host)| host.clone()).unwrap_or_default();
                self.connect(&host, line);
                Some(Value::default())
            }
            ("socket.socket()", "send" | "sendall" | "sendto") => {
                let host = if receiver.is_known() { receiver.clone() } else { Value::unknown() };
                Some(self.rec.send(&host, &data, Place::Body, line))
            }
            ("smtplib", "SMTP" | "SMTP_SSL")
            | ("ftplib", "FTP" | "FTP_TLS")
            | ("websocket", "create_connection")
            | ("websockets", "connect") => {
                self.rec.contact(&args.get(0), line);
                Some(Value { text: args.get(0).text, ..Value::symbol("connection()") })
            }
            ("connection()", "send" | "sendmail" | "send_message" | "storbinary") => {
                Some(self.rec.send(&receiver.clone(), &data, Place::Body, line))
            }
            _ => None,
        }
    }

    /// Methods of texts, files and paths.
    fn method(&mut self, method: &str, receiver: &Value, first: &Value, args: &Args, all: &Taint, line: u32) -> Value {
        let is_path = &*receiver.symbol == "pathlib.Path()";
        match method {
            "read_text" | "read_bytes" => return self.rec.read(receiver, line),
            "open" if is_path => {
                let mode = args.at_or(0, "mode").text;
                if mode.contains(['w', 'a', 'x', '+']) {
                    return Value { text: receiver.text.clone(), ..Value::symbol("file(w)") };
                }
                let mut out = self.rec.read(receiver, line);
                out.symbol = "file()".into();
                return out;
            }
            "write_text" | "write_bytes" => {
                self.rec.write(receiver, first, line);
                return Value::default();
            }
            "write" | "writelines" if &*receiver.symbol == "file(w)" => {
                self.rec.write(receiver, first, line);
                return Value::default();
            }
            "expanduser" | "resolve" | "absolute" | "as_posix" | "strip" | "rstrip" | "lstrip" | "decode"
            | "encode" | "copy" | "tobytes" => {
                // `.decode("hex")` and similar were possible in old versions.
                return Value { parts: receiver.parts.clone(), ..receiver.clone() };
            }
            "joinpath" => {
                let parts: Vec<_> = std::iter::once(receiver.clone()).chain(args.list.iter().cloned()).collect();
                return Value { symbol: "pathlib.Path()".into(), ..joined_path(&parts) };
            }
            "glob" | "rglob" | "iterdir" => {
                let mut out = joined_path(&[
                    receiver.clone(),
                    if first.text.is_empty() { Value::unknown() } else { first.clone() },
                ]);
                out.symbol = "pathlib.Path()".into();
                return Value::list(vec![(String::new(), out)]);
            }
            "unlink" | "rmdir" => return Value::default(),
            "join" if &*first.symbol == "os.environ" => {
                return Value::unknown().tainted(&receiver.taint).tainted(&first.taint.environment_names());
            }
            "join" if receiver.is_known() => {
                if !first.parts.is_empty() {
                    let parts: Vec<_> = first.parts.iter().map(|(_, part)| part.clone()).collect();
                    return Value::join(&parts, &receiver.text);
                }
                return Value::unknown().tainted(&first.taint);
            }
            "format" => {
                let values: Vec<_> =
                    args.list.iter().chain(args.named.iter().map(|(_, value)| value)).cloned().collect();
                return formatted(receiver, &values, "{");
            }
            "replace"
                if receiver.is_known() && first.is_known() && args.get(1).is_known() && !first.text.is_empty() =>
            {
                return Value::new(receiver.text.replace(&first.text, &args.get(1).text)).tainted(all);
            }
            "lower" if receiver.is_known() => return Value::new(receiver.text.to_lowercase()).tainted(all),
            "append" | "extend" | "update" | "add" | "insert" => return Value::default().tainted(all),
            "ImageGrab" => {}
            _ => {}
        }
        // Everything else passes on what it gets.
        let mut out = Value::unknown().tainted(all);
        if method != "items"
            && method != "values"
            && method != "copy"
            && !args.list.is_empty()
            && first.is_known()
            && receiver.symbol.starts_with("os.environ")
        {
            out.taint = out.taint.without_environment();
        }
        out
    }
}

/// Bound repeated list expansion while keeping the origins of even the omitted
/// values. Only report lost positions if the result is used as a command.
fn extend_list(list: &mut Value, arg: &Value, append: bool) {
    list.taint.add(&arg.taint);
    let room = super::MAX_FACTS.saturating_sub(list.parts.len());
    list.parts_truncated |= if append { room == 0 } else { arg.parts_truncated || arg.parts.len() > room };
    if room == 0 {
        return;
    }
    let parts = std::rc::Rc::make_mut(&mut list.parts);
    if append {
        parts.push((String::new(), arg.clone()));
    } else {
        parts.extend(arg.parts.iter().take(room).cloned());
    }
}

// Iterating a Python environment yields names. Looking up one of those names
// reads a value, while a literal key follows the service-specific credential rules.
const ENV_KEY: &str = "os.environ.key()";
const ENV_KEYS: &str = "os.environ.keys()";
const ENV_ITEMS: &str = "os.environ.items()";
const ENV_VALUES: &str = "os.environ.values()";

fn is_environment_view(value: &Value) -> bool {
    matches!(&*value.symbol, ENV_KEYS | ENV_ITEMS | ENV_VALUES)
}

fn environment_key(source: &Value) -> Value {
    Value::symbol(ENV_KEY).tainted(&source.taint.environment_names())
}

fn environment_keys(source: &Value) -> Value {
    environment_view(ENV_KEYS, environment_key(source))
}

fn environment_view(symbol: &str, element: Value) -> Value {
    Value { symbol: symbol.into(), ..Value::list(vec![(String::new(), element)]) }
}

fn environment_item(source: &Value) -> Value {
    source.part(ENV_KEY).cloned().unwrap_or_else(|| Value::unknown().tainted(&source.taint))
}

fn environment_value(rec: &mut Recorder<'_>, source: &Value, key: &Value, line: u32) -> Value {
    if let Some(mapped) = source.part(ENV_KEY) {
        mapped.clone()
    } else if &*key.symbol == ENV_KEY {
        Value::unknown().tainted(&Taint::secret(&ENVIRONMENT, line))
    } else {
        rec.variable(&key.text, line)
    }
}

/// What a loop goes through: every element of a known list, or one that stands for all.
fn elements(value: &Value) -> Vec<Value> {
    if &*value.symbol == "os.environ" {
        return vec![environment_key(value)];
    }
    if value.parts.is_empty() {
        let mut one = Value::unknown().tainted(&value.taint);
        // `for path in Path("~/.ssh").iterdir()`
        if &*value.symbol == "pathlib.Path()" {
            one = value.clone();
        }
        return vec![one];
    }
    let is_object = value.parts.iter().any(|(name, _)| !name.is_empty());
    let parts = value.parts.iter().take(MAX_ROUNDS);
    parts
        .map(|(name, part)| if is_object { Value::new(name.clone()).tainted(&part.taint) } else { part.clone() })
        .collect()
}

pub(super) fn joined_path(parts: &[Value]) -> Value {
    let mut out = Value::default();
    for part in parts {
        // An absolute part replaces what is before it.
        if part.text.starts_with(['/', '~']) {
            out.text.clear();
        } else if !out.text.is_empty() && !out.text.ends_with('/') {
            out.push_text("/");
        }
        out.push(part);
    }
    out
}

/// Fills in `%s` or `{}`.
fn formatted(format: &Value, values: &[Value], open: &str) -> Value {
    let mut out = Value::default().tainted(&format.taint);
    let mut values = values.iter();
    let mut pieces = format.text.split(open);
    out.push_text(pieces.next().unwrap_or_default());
    for piece in pieces {
        let end = if open == "{" { piece.find('}') } else { piece.find(|c: char| c.is_ascii_alphabetic()) };
        match (end, values.next()) {
            (Some(end), Some(value)) => {
                out.push(value);
                out.push_text(piece.get(end + 1..).unwrap_or_default());
            }
            _ => {
                out.push_text(open);
                out.push_text(piece);
            }
        }
    }
    values.for_each(|value| out.taint.add(&value.taint));
    out
}

/// A text written as a list of numbers.
pub(super) fn characters(list: &Value) -> Value {
    let numbers = list.parts.iter().map(|(_, part)| {
        let text = part.text.trim();
        let number = text.strip_prefix("0x").map_or_else(|| text.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok());
        number.and_then(char::from_u32)
    });
    let text: Option<String> = numbers.collect();
    text.map_or_else(Value::unknown, Value::new).tainted(&list.taint).tainted(&Taint::encoded())
}
