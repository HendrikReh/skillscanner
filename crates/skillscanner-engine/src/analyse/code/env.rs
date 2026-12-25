//! Variables and functions of the code that is evaluated.

use std::collections::HashMap;

use tree_sitter::Node;

use super::value::{Taint, Value};

/// How often a function is followed. Each call can pass other values.
pub(super) const MAX_CALLS: u8 = 6;
/// How many elements of a list a loop is followed for.
pub(super) const MAX_ROUNDS: usize = 12;

#[derive(Default)]
pub(super) struct Env {
    scopes: Vec<HashMap<String, Value>>,
    /// Inside a branch that may not run, an assignment does not remove what was there.
    pub branches: usize,
}

impl Env {
    pub fn new() -> Self {
        Self { scopes: vec![HashMap::new()], branches: 0 }
    }

    pub fn open(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub fn close(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    /// Sets a variable of the innermost scope.
    pub fn declare(&mut self, name: &str, mut value: Value) {
        let Some(scope) = self.scopes.last_mut() else { return };
        if self.branches > 0
            && let Some(old) = scope.get(name)
        {
            value.taint.add(&old.taint);
        }
        scope.insert(name.to_owned(), value);
    }

    /// Sets a variable where it was declared, or as a global one.
    pub fn assign(&mut self, name: &str, mut value: Value) {
        let known = self.scopes.iter().rposition(|scope| scope.contains_key(name)).unwrap_or(0);
        let Some(scope) = self.scopes.get_mut(known) else { return };
        if self.branches > 0
            && let Some(old) = scope.get(name)
        {
            value.taint.add(&old.taint);
        }
        scope.insert(name.to_owned(), value);
    }

    pub fn taint(&mut self, name: &str, taint: &Taint) {
        if let Some(value) = self.scopes.iter_mut().rev().find_map(|scope| scope.get_mut(name)) {
            value.taint.add(taint);
        }
    }
}

/// A function of the program itself.
#[derive(Clone, Copy)]
pub(super) struct Function<'t> {
    pub node: Node<'t>,
    pub calls: u8,
    pub is_active: bool,
}

impl<'t> Function<'t> {
    pub fn new(node: Node<'t>) -> Self {
        Self { node, calls: 0, is_active: false }
    }
}

/// The named children of a node. Collected, because the evaluators need `self` while they walk.
pub(super) fn children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).filter(|child| child.kind() != "comment").collect()
}

pub(super) fn fields<'t>(node: Node<'t>, name: &str) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.children_by_field_name(name, &mut cursor).filter(Node::is_named).collect()
}
