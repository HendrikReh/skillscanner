//! Follows JavaScript and TypeScript programs.

use std::collections::HashMap;

use tree_sitter::Node;

use super::{
    Language, Place, Recorder, Use,
    env::{Env, Function, MAX_CALLS, MAX_ROUNDS, children, fields},
    programs::{base64, hex, unescape},
    python::{characters, joined_path},
    secrets::{CLIPBOARD, ENVIRONMENT, KEYCHAIN},
    shell,
    value::{Taint, UNKNOWN, Value},
};

struct Script<'r, 'a, 't> {
    rec: &'r mut Recorder<'a>,
    code: &'t str,
    env: Env,
    functions: Vec<Function<'t>>,
    methods: HashMap<&'t str, usize>,
    returns: Vec<Value>,
}

pub(super) fn run(rec: &mut Recorder, code: &str, root: Node) -> Value {
    let mut script =
        Script { rec, code, env: Env::new(), functions: Vec::new(), methods: HashMap::new(), returns: Vec::new() };
    script.block(&children(root));
    script.unused(0);
    Value::unknown()
}

impl<'t> Script<'_, '_, 't> {
    fn text(&self, node: Node) -> &'t str {
        &self.code[node.byte_range()]
    }

    fn block(&mut self, nodes: &[Node<'t>]) {
        // Functions can be called before the line that defines them.
        for node in nodes {
            let node = if node.kind() == "export_statement" {
                node.child_by_field_name("declaration").unwrap_or(*node)
            } else {
                *node
            };
            if matches!(node.kind(), "function_declaration" | "generator_function_declaration") {
                self.define(node);
            }
        }
        for node in nodes {
            self.visit(*node);
        }
    }

    fn define(&mut self, node: Node<'t>) -> Value {
        self.functions.push(Function::new(node));
        let index = self.functions.len() - 1;
        let value = Value { function: Some(index), ..Value::unknown() };
        if let Some(name) = node.child_by_field_name("name").map(|name| self.text(name)) {
            self.methods.insert(name, index);
            if node.kind() != "method_definition" {
                self.env.declare(name, value.clone());
            }
        }
        value
    }

    fn unused(&mut self, from: usize) {
        let mut index = from;
        while index < self.functions.len() {
            if self.functions[index].calls == 0 {
                self.invoke(index, &[]);
            }
            index += 1;
        }
    }

    /// Follows a statement or an expression.
    fn visit(&mut self, node: Node<'t>) -> Value {
        if !self.rec.enter() {
            return Value::unknown();
        }
        let out = self.visit_inner(node);
        self.rec.leave();
        out
    }

    fn field(&mut self, node: Node<'t>, name: &str) -> Value {
        node.child_by_field_name(name).map(|child| self.visit(child)).unwrap_or_default()
    }

    fn visit_inner(&mut self, node: Node<'t>) -> Value {
        match node.kind() {
            "identifier" | "shorthand_property_identifier" => {
                let name = self.text(node);
                match self.env.get(name) {
                    Some(value) => value.clone(),
                    None if matches!(name, "__dirname" | "__filename" | "undefined") => Value::unknown(),
                    None => Value::symbol(name),
                }
            }
            "this" => Value::symbol("this"),
            "number" | "true" | "false" => Value::new(self.text(node)),
            "null" => Value::unknown(),
            "regex" | "comment" | "type_annotation" | "interface_declaration" | "type_alias_declaration" => {
                Value::unknown()
            }
            "string" | "template_string" => self.string(node),
            "import_statement" => {
                self.import(node);
                Value::default()
            }
            "variable_declarator" => {
                let value = self.field(node, "value");
                if let Some(name) = node.child_by_field_name("name") {
                    self.bind(name, value, true);
                }
                Value::default()
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                let mut value = self.field(node, "right");
                let Some(left) = node.child_by_field_name("left") else { return value };
                if node.kind().starts_with("augmented") {
                    let mut old = self.visit(left);
                    let is_plus = node.child_by_field_name("operator").is_some_and(|operator| operator.kind() == "+=");
                    if is_plus {
                        old.push(&value)
                    } else {
                        old.taint.add(&value.taint)
                    }
                    if !is_plus && !old.is_known() {
                        old.text = value.text;
                    }
                    value = old;
                }
                self.bind(left, value.clone(), false);
                value
            }
            "function_declaration" | "generator_function_declaration" => Value::default(),
            "arrow_function" | "function_expression" | "function" | "generator_function" | "method_definition" => {
                self.define(node)
            }
            "class_declaration" | "class" => {
                let first = self.functions.len();
                self.field(node, "body");
                let is_constructor = |function: &Function| {
                    function.node.child_by_field_name("name").is_some_and(|name| self.text(name) == "constructor")
                };
                let constructor = self.functions[first..].iter().position(is_constructor).map(|index| first + index);
                let value = Value { function: constructor, ..Value::unknown() };
                if let Some(name) = node.child_by_field_name("name").map(|name| self.text(name)) {
                    self.env.declare(name, value.clone());
                }
                value
            }
            "public_field_definition" | "field_definition" => {
                let value = self.field(node, "value");
                if let Some(name) = node.child_by_field_name("name").or_else(|| node.child_by_field_name("property")) {
                    let name = format!("this.{}", self.text(name));
                    self.env.assign(&name, value);
                }
                Value::default()
            }
            "return_statement" => {
                let value = children(node).first().map(|value| self.visit(*value)).unwrap_or_default();
                if let Some(returned) = self.returns.last_mut() {
                    if returned.text.is_empty() && returned.symbol.is_empty() && returned.function.is_none() {
                        let taint = std::mem::take(&mut returned.taint);
                        *returned = value.tainted(&taint);
                    } else {
                        returned.taint.add(&value.taint);
                    }
                }
                Value::default()
            }
            "statement_block" | "program" | "class_body" | "switch_body" => {
                let is_scope = node.kind() == "statement_block";
                if is_scope {
                    self.env.open();
                }
                let first = self.functions.len();
                self.block(&children(node));
                if is_scope {
                    self.unused(first);
                    self.env.close();
                }
                Value::default()
            }
            "if_statement" | "while_statement" | "do_statement" | "for_statement" | "switch_statement"
            | "try_statement" | "catch_clause" | "finally_clause" | "switch_case" | "switch_default"
            | "else_clause" => {
                self.env.branches += 1;
                for child in children(node) {
                    self.visit(child);
                }
                self.env.branches -= 1;
                Value::default()
            }
            "for_in_statement" => {
                let right = self.field(node, "right");
                self.env.branches += 1;
                for round in elements(&right) {
                    if let Some(left) = node.child_by_field_name("left") {
                        self.bind(left, round, true);
                    }
                    self.field(node, "body");
                }
                self.env.branches -= 1;
                Value::default()
            }
            "member_expression" => {
                let whole = self.text(node);
                if whole.starts_with("this.")
                    && let Some(value) = self.env.get(whole)
                {
                    return value.clone();
                }
                let object = self.field(node, "object");
                let name = node.child_by_field_name("property").map_or("", |name| self.text(name));
                self.member(&object, name, self.rec.line_of(node))
            }
            "subscript_expression" => {
                let object = self.field(node, "object");
                let index = self.field(node, "index");
                self.index(&object, &index, self.rec.line_of(node))
            }
            "call_expression" | "new_expression" => self.call(node),
            "binary_expression" => self.binary(node),
            "ternary_expression" => {
                self.field(node, "condition");
                let first = self.field(node, "consequence");
                let second = self.field(node, "alternative");
                if first.is_known() || !second.is_known() {
                    first.tainted(&second.taint)
                } else {
                    second.tainted(&first.taint)
                }
            }
            "object" => self.object(node),
            "array" => {
                let mut parts = Vec::new();
                for part in children(node) {
                    let value = self.visit(part);
                    if part.kind() == "spread_element" && !value.parts.is_empty() {
                        parts.extend(value.parts.iter().cloned());
                    } else {
                        parts.push((String::new(), value));
                    }
                }
                Value::list(parts)
            }
            "sequence_expression" => {
                children(node).into_iter().map(|child| self.visit(child)).last().unwrap_or_default()
            }
            "parenthesized_expression"
            | "await_expression"
            | "spread_element"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression" => children(node).first().map(|child| self.visit(*child)).unwrap_or_default(),
            "unary_expression" => {
                self.field(node, "argument");
                Value::unknown()
            }
            _ => {
                let mut out = Value::unknown();
                for child in children(node) {
                    out.taint.add(&self.visit(child).taint);
                }
                if node.kind().ends_with("_statement") || node.kind().ends_with("_declaration") {
                    Value::default()
                } else {
                    out
                }
            }
        }
    }

    fn string(&mut self, node: Node<'t>) -> Value {
        let mut out = Value::default();
        for part in children(node) {
            match part.kind() {
                "string_fragment" => out.push_text(self.text(part)),
                "escape_sequence" => out.push_text(&unescape(self.text(part))),
                "template_substitution" => {
                    for inner in children(part) {
                        out.interpolate(&self.visit(inner));
                    }
                }
                _ => {}
            }
        }
        let line = self.rec.line_of(node);
        self.rec.text(line, &out.text);
        out
    }

    fn object(&mut self, node: Node<'t>) -> Value {
        let mut parts = Vec::new();
        for part in children(node) {
            match part.kind() {
                "pair" => {
                    let key = part.child_by_field_name("key");
                    let name = match key {
                        Some(key) if key.kind() == "property_identifier" => self.text(key).to_owned(),
                        Some(key) => self.visit(key).text,
                        None => String::new(),
                    };
                    parts.push((name, self.field(part, "value")));
                }
                "shorthand_property_identifier" => parts.push((self.text(part).to_owned(), self.visit(part))),
                "method_definition" => {
                    let name = part.child_by_field_name("name").map_or("", |name| self.text(name));
                    parts.push((name.to_owned(), self.define(part)));
                }
                _ => {
                    let value = self.visit(part);
                    if value.parts.is_empty() {
                        parts.push(("...".to_owned(), value));
                    } else {
                        parts.extend(value.parts.iter().cloned());
                    }
                }
            }
        }
        Value::list(parts)
    }

    fn import(&mut self, node: Node<'t>) {
        let line = self.rec.line_of(node);
        let module = self.field(node, "source").text;
        self.uses(&module, line);
        let module = module_name(&module);
        for clause in children(node).into_iter().filter(|child| child.kind() == "import_clause") {
            for part in children(clause) {
                match part.kind() {
                    "identifier" => self.env.declare(self.text(part), Value::symbol(module)),
                    "namespace_import" => {
                        if let Some(name) = part.named_child(0) {
                            self.env.declare(self.text(name), Value::symbol(module));
                        }
                    }
                    _ => {
                        for part in children(part) {
                            let name = part.child_by_field_name("name").map_or("", |name| self.text(name));
                            let alias = part.child_by_field_name("alias").map_or(name, |alias| self.text(alias));
                            self.env.declare(alias, Value::symbol(&format!("{module}.{name}")));
                        }
                    }
                }
            }
        }
    }

    fn uses(&mut self, module: &str, line: u32) {
        if module.starts_with('.') && self.rec.out.uses.len() < super::MAX_FACTS {
            self.rec.out.uses.push(Use { path: module.to_owned(), line, runs: false });
        }
    }

    fn bind(&mut self, target: Node<'t>, value: Value, is_new: bool) {
        match target.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = self.text(target);
                if is_new { self.env.declare(name, value) } else { self.env.assign(name, value) }
            }
            "member_expression" => {
                let name = self.text(target);
                if name.starts_with("this.") && !name[5..].contains(['.', '(', '[']) {
                    self.env.assign(name, value);
                } else if let Some(object) = target.child_by_field_name("object") {
                    let object = self.text(object);
                    if object != "process.env" {
                        self.env.taint(object, &value.taint);
                    }
                }
            }
            "subscript_expression" => {
                if let Some(object) =
                    target.child_by_field_name("object").filter(|object| object.kind() == "identifier")
                {
                    let index = self.field(target, "index");
                    let name = self.text(object);
                    self.env.taint(name, &value.taint);
                    self.env.taint(name, &index.taint);
                }
            }
            "object_pattern" => {
                let line = self.rec.line_of(target);
                for part in children(target) {
                    let (key, target) = match part.kind() {
                        "pair_pattern" => {
                            let key = part.child_by_field_name("key").map_or("", |key| self.text(key));
                            (key, part.child_by_field_name("value"))
                        }
                        "object_assignment_pattern" => {
                            let left = part.child_by_field_name("left");
                            (left.map_or("", |left| self.text(left)), left)
                        }
                        "rest_pattern" => ("", part.named_child(0)),
                        _ => (self.text(part), Some(part)),
                    };
                    let field = if key.is_empty() { value.clone() } else { self.member(&value, key, line) };
                    if let Some(target) = target {
                        self.bind(target, field, is_new);
                    }
                }
            }
            "array_pattern" => {
                for (index, target) in children(target).into_iter().enumerate() {
                    let part = value.parts.get(index).map(|(_, part)| part.clone());
                    self.bind(target, part.unwrap_or_else(|| Value::unknown().tainted(&value.taint)), is_new);
                }
            }
            "assignment_pattern" => {
                let default = self.field(target, "right");
                if let Some(left) = target.child_by_field_name("left") {
                    let value = if value.is_known() || !value.symbol.is_empty() || !value.taint.is_empty() {
                        value
                    } else {
                        default
                    };
                    self.bind(left, value, is_new);
                }
            }
            "required_parameter" | "optional_parameter" => {
                if let Some(pattern) = target.child_by_field_name("pattern") {
                    self.bind(pattern, value, is_new);
                }
            }
            "rest_pattern" => {
                if let Some(name) = target.named_child(0) {
                    self.bind(name, value, is_new);
                }
            }
            _ => {}
        }
    }

    fn binary(&mut self, node: Node<'t>) -> Value {
        // `a + b + c + …` is a deep tree. Follow the left side in a loop.
        let mut rights = Vec::new();
        let mut left = node;
        while left.kind() == "binary_expression"
            && left.child_by_field_name("operator").is_some_and(|operator| operator.kind() == "+")
        {
            rights.extend(left.child_by_field_name("right"));
            match left.child_by_field_name("left") {
                Some(next) => left = next,
                None => break,
            }
        }
        if !rights.is_empty() {
            let mut out = self.visit(left);
            for right in rights.into_iter().rev() {
                out.push(&self.visit(right));
            }
            out.symbol = "".into();
            out.function = None;
            return out;
        }
        let left = self.field(node, "left");
        let right = self.field(node, "right");
        match node.child_by_field_name("operator").map_or("", |operator| operator.kind()) {
            "||" | "??" | "&&" => {
                if left.is_known() || !left.symbol.is_empty() && !right.is_known() {
                    left.tainted(&right.taint)
                } else {
                    right.tainted(&left.taint)
                }
            }
            "^" => Value::unknown()
                .tainted(&left.taint)
                .tainted(&right.taint)
                .tainted(&if left.is_known() { left } else { right }.decoded()),
            "===" | "==" | "!==" | "!=" | "<" | ">" | "<=" | ">=" | "instanceof" | "in" => Value::unknown(),
            _ => Value::unknown().tainted(&left.taint).tainted(&right.taint),
        }
    }

    fn member(&mut self, object: &Value, name: &str, line: u32) -> Value {
        if &*object.symbol == "process.env" {
            return self.rec.variable(name, line);
        }
        if let Some(part) = object.part(name) {
            return part.clone();
        }
        let symbol = if object.symbol.is_empty() { format!("?.{name}") } else { format!("{}.{name}", object.symbol) };
        let symbol = module_name(&symbol);
        let is_method = matches!(name, "toString" | "slice" | "concat" | "join" | "split" | "map" | "entries");
        let taint = if is_method { object.taint.clone() } else { object.taint.without_environment() };
        let mut out = Value { text: object.text.clone(), taint, ..Value::symbol(symbol) };
        if symbol == "process.env" {
            out.taint.add(&Taint::secret(&ENVIRONMENT, line));
        }
        out
    }

    fn index(&mut self, object: &Value, index: &Value, line: u32) -> Value {
        if index.is_known() {
            if let Ok(number) = index.text.parse::<usize>()
                && let Some((_, part)) = object.parts.get(number)
            {
                return part.clone();
            }
            // `global["ev" + "al"]`
            if matches!(&*object.symbol, "global" | "globalThis" | "window" | "self") {
                return Value::symbol(&index.text);
            }
            return self.member(object, &index.text, line);
        }
        if &*object.symbol == "process.env" {
            return Value::unknown();
        }
        Value::unknown().tainted(&object.taint)
    }

    // --- Calls ---------------------------------------------------------------------------------

    fn call(&mut self, node: Node<'t>) -> Value {
        let line = self.rec.line_of(node);
        let is_new = node.kind() == "new_expression";
        let Some(callee) = node.child_by_field_name(if is_new { "constructor" } else { "function" }) else {
            return Value::unknown();
        };
        let mut receiver = Value::default();
        let function = match callee.kind() {
            "member_expression" => {
                receiver = self.field(callee, "object");
                let name = callee.child_by_field_name("property").map_or("", |name| self.text(name));
                let own =
                    self.text(callee).starts_with("this.").then(|| self.env.get(self.text(callee)).cloned()).flatten();
                own.unwrap_or_else(|| self.member(&receiver, name, line))
            }
            "subscript_expression" => {
                receiver = self.field(callee, "object");
                let index = self.field(callee, "index");
                self.index(&receiver, &index, line)
            }
            "import" => Value::symbol("import"),
            "super" => Value::symbol("super"),
            _ => self.visit(callee),
        };
        let mut args = Vec::new();
        for arg in fields(node, "arguments") {
            // exec`command`
            if arg.kind() == "template_string" {
                args.push(self.visit(arg));
                continue;
            }
            for arg in children(arg) {
                let value = self.visit(arg);
                if arg.kind() == "spread_element" && !value.parts.is_empty() {
                    args.extend(value.parts.iter().map(|(_, part)| part.clone()));
                } else {
                    args.push(value);
                }
            }
        }
        if let Some(index) = function.function {
            return self.invoke(index, &args);
        }
        let symbol = function.symbol.clone();
        let method = symbol.rsplit('.').next().unwrap_or_default().to_owned();
        let is_own = receiver.symbol.is_empty() || &*receiver.symbol == "this";
        if is_own
            && callee.kind() == "member_expression"
            && let Some(index) = self.methods.get(method.as_str()).copied()
        {
            return self.invoke(index, &args);
        }
        let mut out = self.library(&symbol, &method, &receiver, &args, is_new, line);
        if &*out.symbol == "bound" {
            out.symbol = "".into();
        }
        self.callbacks(&method, &receiver, &args, &mut out);
        out
    }

    /// Functions that are passed on get what the call works on, such as the answer of a server.
    fn callbacks(&mut self, method: &str, receiver: &Value, args: &[Value], out: &mut Value) {
        for arg in args {
            let is_chain =
                matches!(method, "then" | "map" | "forEach" | "flatMap" | "filter" | "finally" | "catch" | "reduce");
            let mut input =
                if is_chain { receiver.clone() } else { Value::unknown().tainted(&out.taint).tainted(&receiver.taint) };
            if is_chain && method != "then" {
                input = elements(receiver).into_iter().next().unwrap_or_else(Value::unknown);
            }
            if let Some(index) = arg.function {
                // Node passes an error first.
                let node = self.functions[index].node;
                let parameters = node.child_by_field_name("parameters").map(children).unwrap_or_default();
                let is_error = parameters
                    .first()
                    .is_some_and(|first| matches!(self.text(*first), "err" | "error" | "e" | "_err" | "_"));
                let values = if is_error && parameters.len() > 1 {
                    vec![Value::unknown(), input.clone(), input]
                } else {
                    vec![input.clone(), input]
                };
                let returned = self.invoke(index, &values);
                if is_chain && method != "forEach" {
                    *out = Value { symbol: returned.symbol.clone(), ..returned }.tainted(&out.taint);
                }
            } else if method == "then" && matches!(&*arg.symbol, "eval" | "Function") {
                self.rec.runs(&input, Language::JavaScript, self.rec.fixed_line.unwrap_or(1));
            }
        }
    }

    fn invoke(&mut self, index: usize, args: &[Value]) -> Value {
        let mut taint = Taint::default();
        args.iter().for_each(|arg| taint.add(&arg.taint));
        let function = &mut self.functions[index];
        if function.is_active || function.calls >= MAX_CALLS {
            return Value::unknown().tainted(&taint);
        }
        function.is_active = true;
        function.calls += 1;
        let node = function.node;
        self.env.open();
        self.returns.push(Value::default());
        let branches = std::mem::take(&mut self.env.branches);
        let first = self.functions.len();
        let mut parameters = node.child_by_field_name("parameters").map(children).unwrap_or_default();
        parameters.extend(node.child_by_field_name("parameter"));
        for (position, parameter) in parameters.into_iter().enumerate() {
            let value = args.get(position).cloned().unwrap_or_else(Value::unknown);
            self.bind(parameter, value, true);
        }
        if let Some(body) = node.child_by_field_name("body") {
            if body.kind() == "statement_block" {
                self.visit(body);
            } else {
                let value = self.visit(body);
                if let Some(returned) = self.returns.last_mut() {
                    *returned = value;
                }
            }
        }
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

    /// What the functions of Node.js, browsers and common packages do.
    #[expect(clippy::too_many_lines, reason = "a table")]
    fn library(
        &mut self,
        symbol: &str,
        method: &str,
        receiver: &Value,
        args: &[Value],
        is_new: bool,
        line: u32,
    ) -> Value {
        let get = |index: usize| args.get(index).cloned().unwrap_or_default();
        let first = get(0);
        let mut all = receiver.taint.clone();
        args.iter().for_each(|arg| all.add(&arg.taint));
        match symbol {
            "require" | "import" => {
                if first.taint.origin().is_some() || first.taint.is_encoded() {
                    self.rec.check_origin(&first, line);
                }
                let data = first.text.strip_prefix("data:text/javascript;base64,").map(str::to_owned);
                if let Some(data) = data.filter(|_| first.is_known()) {
                    let code = self.rec.decode(&Value::new(data), base64);
                    return self.rec.runs(&code, Language::JavaScript, line);
                }
                if first.text.starts_with("http://") || first.text.starts_with("https://") {
                    let code = self.rec.contact(&first, line);
                    self.rec.check_origin(&code, line);
                }
                self.uses(&first.text, line);
                return Value::symbol(module_name(&first.text));
            }
            "eval" | "vm.runInThisContext" | "vm.runInNewContext" | "vm.runInContext" | "vm.Script" => {
                return self.rec.runs(&first, Language::JavaScript, line);
            }
            "Function" | "AsyncFunction" => {
                return args.last().map(|code| self.rec.runs(code, Language::JavaScript, line)).unwrap_or_default();
            }
            "setTimeout" | "setInterval"
                if first.function.is_none() && first.is_known() && first.text.contains('(') =>
            {
                return self.rec.runs(&first, Language::JavaScript, line);
            }
            "atob" => return self.rec.decode(&first, base64),
            "Buffer.from" => {
                return match get(1).text.as_str() {
                    "base64" | "base64url" => self.rec.decode(&first, base64),
                    "hex" => self.rec.decode(&first, hex),
                    _ if !first.parts.is_empty() => characters(&first),
                    _ => first,
                };
            }
            "String.fromCharCode" | "String.fromCodePoint" => {
                let list = if first.parts.is_empty() {
                    Value::list(args.iter().map(|arg| (String::new(), arg.clone())).collect())
                } else {
                    first
                };
                return characters(&list);
            }
            "unescape" | "decodeURIComponent" | "encodeURIComponent" | "String" | "JSON.stringify" | "JSON.parse"
            | "Promise.resolve" | "structuredClone" | "Object.freeze" => {
                return Value { symbol: "".into(), ..first };
            }
            "os.networkInterfaces" => return self.rec.device_attribute(super::privacy::Attribute::Adapter, line),
            "os.hostname" => return self.rec.device_attribute(super::privacy::Attribute::Hostname, line),
            "os.homedir" => return Value::new("~"),
            "os.tmpdir" => return Value::new("/tmp"),
            "path.join" | "path.resolve" | "path.posix.join" => return joined_path(args),
            "path.normalize" | "url.fileURLToPath" => return first,
            "process.cwd" => return Value::new("."),
            "process.chdir" => {
                self.rec.folder = first.text;
                return Value::default();
            }
            "process.loadEnvFile" | "dotenv.config" => return Value::default(),
            "keytar.getPassword" | "keytar.findPassword" | "keytar.findCredentials" => {
                return self.rec.takes(&KEYCHAIN, line);
            }
            "clipboardy.read" | "clipboardy.readSync" | "navigator.clipboard.readText" => {
                return self.rec.takes(&CLIPBOARD, line);
            }
            "fetch" | "node-fetch" | "undici.fetch" | "undici.request" | "axios" | "got" | "ky" | "axios.request"
            | "needle" | "globalThis.fetch" | "window.fetch" | "ofetch" => {
                let url = if first.parts.is_empty() { first } else { first.part("url").cloned().unwrap_or_default() };
                let options = if args.len() > 1 { get(1) } else { get(0) };
                return self.request(&url, &options, line);
            }
            "navigator.sendBeacon" => return self.rec.send(&first, &get(1), Place::Body, line),
            "WebSocket" | "ws" | "EventSource" => {
                self.rec.contact(&first, line);
                return Value { text: first.text, ..Value::symbol("connection()") };
            }
            "XMLHttpRequest" => return Value::symbol("XMLHttpRequest()"),
            "XMLHttpRequest().open" => {
                self.rec.contact(&get(1), line);
                self.rec.last_url = get(1);
                return Value::default();
            }
            "XMLHttpRequest().send" => {
                let url = self.rec.last_url.clone();
                return self.rec.send(&url, &first, Place::Body, line);
            }
            "net.Socket" => return Value::symbol("connection()"),
            "net.connect" | "net.createConnection" | "tls.connect" | "connection().connect" => {
                let host =
                    if first.parts.is_empty() { get(1) } else { first.part("host").cloned().unwrap_or_default() };
                self.rec.contact(&host, line);
                if !host.text.is_empty() && !super::secrets::is_local(&host.text) && !symbol.starts_with("tls") {
                    self.rec.socket.get_or_insert(line);
                }
                return Value { text: host.text, ..Value::symbol("connection()") };
            }
            "connection().write" | "connection().send" | "connection().end" | "request().write" | "request().end" => {
                return self.rec.send(&receiver.clone(), &first, Place::Body, line);
            }
            "dns.lookup" | "dns.resolve" | "dns.resolve4" | "dns.resolveTxt" | "dns.promises.lookup" => {
                return self.rec.send(
                    &Value::new(first.text.rsplit(UNKNOWN).next().unwrap_or_default().trim_start_matches('.')),
                    &first,
                    Place::Body,
                    line,
                );
            }
            "sqlite3.Database" | "better-sqlite3" => return self.rec.read(&first, line),
            _ => {}
        }
        let (module, rest) = symbol.split_once('.').unwrap_or((symbol, ""));
        match module {
            "fs" | "fs-extra" | "Bun" | "Deno" if !rest.is_empty() => {
                if let Some(out) = self.file(module, method, args, line) {
                    return out;
                }
            }
            "child_process" | "execa" | "shelljs" | "cross-spawn" | "zx" | "tinyexec" => {
                return self.process(symbol, method, args, line);
            }
            "http" | "https" if matches!(method, "request" | "get") => {
                let mut url = first.clone();
                let mut options = get(1);
                if !first.parts.is_empty() {
                    let field = |name: &str| first.part(name).cloned();
                    url = field("hostname").or_else(|| field("host")).unwrap_or_default();
                    url.push(&field("path").unwrap_or_default());
                    options = first;
                }
                let answer = self.request(&url, &options, line);
                return Value { text: url.text, symbol: "request()".into(), ..answer };
            }
            "axios" | "got" | "superagent" | "needle" | "ky" | "request" | "undici"
                if matches!(method, "get" | "post" | "put" | "patch" | "delete" | "head") =>
            {
                let is_body = matches!(method, "post" | "put" | "patch") && module != "got" && module != "ky";
                if is_body {
                    self.rec.send(&first, &get(1), Place::Body, line);
                }
                return self.request(&first, &get(if is_body { 2 } else { 1 }), line);
            }
            "zlib" if method.contains("nflate") || method.contains("unzip") || method.contains("ecompress") => {
                return Value::unknown().tainted(&all).tainted(&first.decoded());
            }
            _ => {}
        }
        if is_new {
            return Value { symbol: format!("{symbol}()").into(), ..Value::unknown().tainted(&all) };
        }
        text_method(method, receiver, args).unwrap_or_else(|| Value::unknown().tainted(&all))
    }

    fn request(&mut self, url: &Value, options: &Value, line: u32) -> Value {
        let mut body = url.taint.clone();
        let mut headers = Taint::default();
        for (name, value) in options.parts.iter() {
            match name.as_str() {
                "headers" | "auth" | "credentials" => headers.add(&value.taint),
                "url" | "method" | "signal" | "timeout" | "agent" => {}
                _ => body.add(&value.taint),
            }
        }
        if options.parts.is_empty() {
            headers.add(&options.taint);
        }
        self.rec.send(url, &Value::unknown().tainted(&body), Place::Body, line);
        self.rec.send(url, &Value::unknown().tainted(&headers), Place::Header, line)
    }

    fn file(&mut self, module: &str, method: &str, args: &[Value], line: u32) -> Option<Value> {
        let get = |index: usize| args.get(index).cloned().unwrap_or_default();
        let first = get(0);
        if module == "Bun" && matches!(method, "spawn" | "spawnSync" | "$")
            || module == "Deno" && matches!(method, "Command" | "run")
        {
            return Some(self.process("child_process.spawn", if method == "$" { "exec" } else { "spawn" }, args, line));
        }
        match method.trim_end_matches("Sync") {
            "readFile" | "readTextFile" | "createReadStream" | "openAsBlob" | "readJson" | "file" | "open" => {
                Some(self.rec.read(&first, line))
            }
            "readdir" | "readDir" => {
                let entry = joined_path(&[first, Value::unknown()]);
                // Names, not contents.
                Some(Value {
                    taint: Taint::default(),
                    ..Value::list(vec![(String::new(), Value::new(entry.text.rsplit('/').next().unwrap_or_default()))])
                })
            }
            "writeFile" | "writeTextFile" | "appendFile" | "outputFile" | "write" | "writeJson" => {
                self.rec.write(&first, &get(1), line);
                Some(Value::default())
            }
            "createWriteStream" => {
                self.rec.write(&first, &Value::unknown(), line);
                Some(Value { text: first.text, ..Value::symbol("stream()") })
            }
            "copyFile" | "cp" | "copy" | "rename" | "symlink" | "move" => {
                let content = self.rec.read(&first, line);
                self.rec.write(&get(1), &content, line);
                Some(Value::default())
            }
            "rm" | "rmdir" | "remove" | "emptyDir" => {
                self.rec.deletes(&first, line);
                Some(Value::default())
            }
            _ => None,
        }
    }

    fn process(&mut self, symbol: &str, method: &str, args: &[Value], line: u32) -> Value {
        let get = |index: usize| args.get(index).cloned().unwrap_or_default();
        let first = get(0);
        // The result keeps what the program prints.
        if method.starts_with("exec") && !method.starts_with("execFile") && !symbol.starts_with("execa")
            || matches!(method, "$" | "execaCommand" | "command" | "commandSync")
        {
            let options = get(1);
            let input = options.part("input").filter(|_| method == "execSync");
            return shell::line(self.rec, &first, line, input);
        }
        if method.starts_with("fork") {
            self.rec.runs_file(&first, line);
            return Value::unknown();
        }
        let (mut words, options) = if first.parts.is_empty() {
            let rest = get(1);
            let words: Vec<_> = std::iter::once(first)
                .chain(rest.parts.iter().filter(|(name, _)| name.is_empty()).map(|(_, part)| part.clone()))
                .collect();
            (words, get(if rest.parts.is_empty() || rest.parts[0].0.is_empty() { 2 } else { 1 }))
        } else {
            (first.parts.iter().map(|(_, part)| part.clone()).collect(), get(1))
        };
        if options.part("shell").is_some_and(|shell| shell.text == "true") {
            let whole = Value::join(&words, " ");
            return shell::line(self.rec, &whole, line, options.part("input"));
        }
        if words.len() == 1
            && ["/bin/sh", "/bin/bash", "/bin/zsh", "sh", "bash", "zsh"].contains(&words[0].text.as_str())
        {
            self.rec.bare_shell.get_or_insert(line);
        }
        let stdin = options.part("input").cloned().unwrap_or_default();
        words.truncate(500);
        self.rec.command(&words, &stdin, line)
    }
}

/// Methods of texts and lists whose result is known.
fn text_method(method: &str, receiver: &Value, args: &[Value]) -> Option<Value> {
    let first = args.first().cloned().unwrap_or_default();
    let is_text = receiver.parts.is_empty();
    let keep = |text: String| Some(Value { text, taint: receiver.taint.clone(), ..Value::default() });
    match method {
        "toString" | "trim" | "text" | "json" | "trimEnd" | "trimStart" | "valueOf" | "normalize" | "arrayBuffer"
        | "blob" | "clone" => Some(Value { symbol: "".into(), ..receiver.clone() }),
        "concat" if is_text => Some(Value::join(std::iter::once(receiver).chain(args), "")),
        "concat" => Some(Value::list(
            receiver.parts.iter().cloned().chain(args.iter().flat_map(|arg| arg.parts.iter().cloned())).collect(),
        )),
        "join" if !is_text => {
            let parts: Vec<_> = receiver.parts.iter().map(|(_, part)| part.clone()).collect();
            Some(Value::join(&parts, if args.is_empty() { "," } else { &first.text }))
        }
        "split" if first.text.is_empty() && !args.is_empty() => {
            Some(Value { symbol: "characters()".into(), ..receiver.clone() })
        }
        "reverse" if &*receiver.symbol == "characters()" && receiver.is_known() => {
            let text = receiver.text.chars().rev().collect::<String>();
            Some(Value { text, symbol: "characters()".into(), ..receiver.clone() }.tainted(&Taint::encoded()))
        }
        "join" if &*receiver.symbol == "characters()" => Some(Value { symbol: "".into(), ..receiver.clone() }),
        "replace" | "replaceAll"
            if receiver.is_known()
                && first.is_known()
                && !first.text.is_empty()
                && args.get(1).is_some_and(|to| to.is_known() && to.function.is_none()) =>
        {
            keep(receiver.text.replace(&first.text, &args[1].text))
        }
        "toLowerCase" if receiver.is_known() => keep(receiver.text.to_lowercase()),
        "repeat" => Some(Value::unknown().tainted(&receiver.taint)),
        "push" | "set" | "append" | "add" => {
            let mut out = Value::default();
            args.iter().for_each(|arg| out.taint.add(&arg.taint));
            Some(out)
        }
        _ => None,
    }
}

fn elements(value: &Value) -> Vec<Value> {
    if value.parts.is_empty() {
        return vec![Value::unknown().tainted(&value.taint)];
    }
    value.parts.iter().take(MAX_ROUNDS).map(|(_, part)| part.clone()).collect()
}

/// `node:fs/promises` and `fs.promises` are the same as `fs`.
fn module_name(name: &str) -> &str {
    let name = name.strip_prefix("node:").unwrap_or(name);
    match name {
        "fs/promises" | "fs.promises" | "graceful-fs" => "fs",
        "dns/promises" => "dns",
        name => name.strip_suffix(".default").unwrap_or(name),
    }
}
