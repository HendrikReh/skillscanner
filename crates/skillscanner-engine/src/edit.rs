//! Changes single entries of settings files that belong to the user and to other programs.
//!
//! Comments, order and layout of everything else stay as they are. Every change is made twice: in
//! the text, and in the values that agents read. Unless both agree, the file is left alone.

use jsonc_parser::{
    ParseOptions,
    cst::{CstArray, CstContainerNode, CstInputValue, CstNode, CstObject, CstRootNode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value as TomlValue};

use crate::{compare::moves_lines, parse};

/// One part of the way to an entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Key {
    Name(String),
    Index(usize),
}

impl From<&str> for Key {
    fn from(name: &str) -> Self {
        Self::Name(name.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Change {
    /// Sets a value in an object. Objects on the way are created.
    Set { path: Vec<Key>, value: Value },
    /// Takes an entry out of an object or list. In a list, it can have moved.
    Cut { path: Vec<Key>, value: Value },
    /// Puts an entry into an object or list. In a short list, it becomes the last one.
    Insert { path: Vec<Key>, value: Value },
}

impl Change {
    pub fn path(&self) -> &[Key] {
        let (Self::Set { path, .. } | Self::Cut { path, .. } | Self::Insert { path, .. }) = self;
        path
    }
}

/// Takes one change back, but never a later one by someone else.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Undo {
    change: Change,
    /// What the change had set.
    was_set: Option<Value>,
    /// The rest of each list entry on the way, such as the matcher of a group of hooks. Entries can
    /// move, and this tells which one it is.
    beside: Vec<Value>,
}

/// A new text, and how to take its changes back even if the file changes in other ways.
#[derive(Debug)]
pub(crate) struct Edited {
    pub text: String,
    pub undo: Vec<Undo>,
}

/// # Errors
/// If the entry is not there or not as expected, or if this kind of file cannot be changed.
pub(crate) fn edit(name: &str, text: &str, changes: &[Change]) -> Result<Edited, String> {
    let mut undo = Vec::new();
    let text = apply(name, text, changes, |root, change| {
        let (change, back) = in_value(root, change, None)?;
        undo.insert(0, back);
        Ok(Some(change))
    })?;
    Ok(Edited { text, undo })
}

/// `is_unsure`: it is not known whether the changes were made, or taken back already.
///
/// # Errors
/// If an entry is not as the change had left it.
pub(crate) fn take_back(name: &str, text: &str, undo: &[Undo], is_unsure: bool) -> Result<String, String> {
    apply(name, text, undo, |root, undo| {
        // The same entry twice in a list would be of no use either way.
        let is_in_list =
            matches!(&undo.change, Change::Insert { path, .. } if matches!(path.last(), Some(Key::Index(_))));
        if (is_unsure || is_in_list) && is_back(root, undo) {
            return Ok(None);
        }
        in_value(root, &undo.change, Some(undo)).map(|(change, _)| Some(change))
    })
}

/// `step` makes a change in the values, and returns it with the present positions in lists.
fn apply<T>(
    name: &str,
    text: &str,
    changes: &[T],
    mut step: impl FnMut(&mut Value, &T) -> Result<Option<Change>, String>,
) -> Result<String, String> {
    let extension = name.rsplit('.').next().unwrap_or_default();
    if !["json", "toml"].contains(&extension) {
        return Err(format!("Skillscanner cannot change .{extension} files"));
    }
    let is_empty = text.trim().is_empty();
    let mut wanted = if is_empty { Value::Object(Map::new()) } else { parse::by_name(name, text)? };
    let mut found = Vec::new();
    for change in changes {
        found.extend(step(&mut wanted, change)?);
    }
    let text = match extension {
        "toml" => in_toml(text, &found),
        _ => in_json(if is_empty { "{}\n" } else { text }, &found),
    };
    let text = text.ok_or("it is written in a way that Skillscanner cannot change")?;
    if parse::by_name(name, &text).as_ref() != Ok(&wanted) {
        return Err("it is written in a way that Skillscanner cannot change".into());
    }
    Ok(text)
}

/// The object or list that holds the last part of a path.
struct Holder<'v> {
    value: &'v mut Value,
    /// The path with the present positions in lists.
    path: Vec<Key>,
    beside: Vec<Value>,
}

const GONE: &str = "the entry is no longer there";

/// `beside`: what the list entries on the way have to look like.
fn holder<'v>(
    root: &'v mut Value,
    path: &[Key],
    creates: bool,
    beside: Option<&[Value]>,
) -> Result<Holder<'v>, String> {
    let mut out = Holder { value: root, path: Vec::new(), beside: Vec::new() };
    for pair in path.windows(2) {
        let (key, next) = (&pair[0], &pair[1]);
        let new = || if matches!(next, Key::Index(_)) { Value::Array(Vec::new()) } else { Value::Object(Map::new()) };
        let (value, key) = match (out.value, key) {
            (Value::Object(map), Key::Name(name)) if creates || map.contains_key(name) => {
                (map.entry(name).or_insert_with(new), key.clone())
            }
            (Value::Array(list), Key::Index(index)) => {
                let index = match beside.map(|beside| beside.get(out.beside.len())) {
                    None => *index,
                    Some(wanted) => {
                        let is_it = |entry: &Value| Some(&without(entry, next)) == wanted;
                        let is_there = list.get(*index).is_some_and(is_it);
                        if is_there { *index } else { list.iter().position(is_it).ok_or(GONE)? }
                    }
                };
                let entry = list.get_mut(index).ok_or(GONE)?;
                out.beside.push(without(entry, next));
                (entry, Key::Index(index))
            }
            (Value::Object(_), Key::Name(_)) => return Err(GONE.into()),
            _ => return Err("the settings are not laid out as expected".into()),
        };
        out.value = value;
        out.path.push(key);
    }
    out.path.extend(path.last().cloned());
    Ok(out)
}

/// A list entry without the part that `key` leads to.
pub(crate) fn without(entry: &Value, key: &Key) -> Value {
    let mut entry = entry.clone();
    if let (Value::Object(map), Key::Name(name)) = (&mut entry, key) {
        map.shift_remove(name);
    }
    entry
}

/// Makes the change. Returns it with the present positions in lists, and how to take it back.
/// `undo` is set if this takes an earlier change back.
fn in_value(root: &mut Value, change: &Change, undo: Option<&Undo>) -> Result<(Change, Undo), String> {
    let creates = !matches!(change, Change::Cut { .. });
    let Holder { value: at, mut path, beside } =
        holder(root, change.path(), creates, undo.map(|undo| &undo.beside[..]))?;
    let last = path.pop().ok_or("no entry is named")?;
    let with = |key: Key| path.iter().cloned().chain([key]).collect::<Vec<_>>();
    let (key, value, back, was_set) = match (at, last, change) {
        (Value::Object(map), Key::Name(name), Change::Set { value, .. }) => {
            if let Some(undo) = undo
                && map.get(&name) != undo.was_set.as_ref()
            {
                return Err(if map.contains_key(&name) { "the entry has changed" } else { GONE }.into());
            }
            let old = map.insert(name.clone(), value.clone());
            let path = with(Key::Name(name.clone()));
            let back = match old {
                Some(value) => Change::Set { path, value },
                None => Change::Cut { path, value: value.clone() },
            };
            (Key::Name(name), value, back, Some(value.clone()))
        }
        (Value::Object(map), Key::Name(name), Change::Cut { value, .. }) => {
            match map.get(&name) {
                Some(found) if found == value => map.shift_remove(&name),
                Some(_) => return Err("the entry has changed".into()),
                None => return Err(GONE.into()),
            };
            let path = with(Key::Name(name.clone()));
            (Key::Name(name), value, Change::Insert { path, value: value.clone() }, None)
        }
        (Value::Object(map), Key::Name(name), Change::Insert { value, .. }) => {
            if map.contains_key(&name) {
                return Err(format!("there is a new entry named {name}"));
            }
            map.insert(name.clone(), value.clone());
            let path = with(Key::Name(name.clone()));
            (Key::Name(name), value, Change::Cut { path, value: value.clone() }, None)
        }
        (Value::Array(list), Key::Index(index), Change::Cut { value, .. }) => {
            // Preferably where it was.
            let is_there = list.get(index) == Some(value);
            let index = if is_there { Some(index) } else { list.iter().position(|entry| entry == value) };
            let index = index.ok_or("the entry is no longer there, or has changed")?;
            list.remove(index);
            let path = with(Key::Index(index));
            (Key::Index(index), value, Change::Insert { path, value: value.clone() }, None)
        }
        (Value::Array(list), Key::Index(index), Change::Insert { value, .. }) => {
            let index = index.min(list.len());
            list.insert(index, value.clone());
            let path = with(Key::Index(index));
            (Key::Index(index), value, Change::Cut { path, value: value.clone() }, None)
        }
        _ => return Err("the settings are not laid out as expected".into()),
    };
    let (path, value) = (with(key), value.clone());
    let found = match change {
        Change::Set { .. } => Change::Set { path, value },
        Change::Cut { .. } => Change::Cut { path, value },
        Change::Insert { .. } => Change::Insert { path, value },
    };
    Ok((found, Undo { change: back, was_set, beside }))
}

/// Whether everything is as if the change had never been made.
fn is_back(root: &mut Value, undo: &Undo) -> bool {
    let holder = holder(root, undo.change.path(), false, Some(&undo.beside));
    let holder = holder.ok().map(|holder| holder.value);
    let has = |wanted: &Value| match (&holder, undo.change.path().last()) {
        (Some(Value::Object(map)), Some(Key::Name(name))) => map.get(name) == Some(wanted),
        (Some(Value::Array(list)), Some(Key::Index(_))) => list.contains(wanted),
        _ => false,
    };
    match &undo.change {
        Change::Set { value, .. } | Change::Insert { value, .. } => has(value),
        Change::Cut { value, .. } => !has(value),
    }
}

// --- JSON, also with comments ----------------------------------------------------------------------

fn in_json(text: &str, changes: &[Change]) -> Option<String> {
    let root = CstRootNode::parse(text, &ParseOptions::default()).ok()?;
    for change in changes {
        let path = change.path();
        let (last, way) = path.split_last()?;
        let mut at = JsonPlace::Object(root.object_value()?);
        for (index, key) in way.iter().enumerate() {
            at = at.enter(key, matches!(path[index + 1], Key::Index(_)))?;
        }
        match (at, last, change) {
            (JsonPlace::Object(map), Key::Name(name), Change::Set { value, .. } | Change::Insert { value, .. }) => {
                match map.get(name) {
                    Some(entry) => entry.set_value(input(value)),
                    None => drop(map.append(name, input(value))),
                }
            }
            (JsonPlace::Object(map), Key::Name(name), Change::Cut { .. }) => map.get(name)?.remove(),
            (JsonPlace::Array(list), Key::Index(index), Change::Cut { .. }) => {
                list.elements().into_iter().nth(*index)?.remove();
            }
            (JsonPlace::Array(list), Key::Index(index), Change::Insert { value, .. }) => {
                list.insert(*index, input(value));
            }
            _ => return None,
        }
    }
    Some(root.to_string())
}

enum JsonPlace {
    Object(CstObject),
    Array(CstArray),
}

impl JsonPlace {
    fn enter(self, key: &Key, is_list: bool) -> Option<Self> {
        let value = match (&self, key) {
            (Self::Object(map), Key::Name(name)) => match map.get(name) {
                Some(entry) => entry.value()?,
                None if is_list => return map.array_value_or_create(name).map(Self::Array),
                None => return map.object_value_or_create(name).map(Self::Object),
            },
            (Self::Array(list), Key::Index(index)) => list.elements().into_iter().nth(*index)?,
            _ => return None,
        };
        match value {
            CstNode::Container(CstContainerNode::Object(map)) => Some(Self::Object(map)),
            CstNode::Container(CstContainerNode::Array(list)) => Some(Self::Array(list)),
            _ => None,
        }
    }
}

fn input(value: &Value) -> CstInputValue {
    match value {
        Value::Null => CstInputValue::Null,
        Value::Bool(value) => CstInputValue::Bool(*value),
        Value::Number(value) => CstInputValue::Number(value.to_string()),
        Value::String(value) => CstInputValue::String(value.clone()),
        Value::Array(list) => CstInputValue::Array(list.iter().map(input).collect()),
        Value::Object(map) => {
            CstInputValue::Object(map.iter().map(|(key, value)| (key.clone(), input(value))).collect())
        }
    }
}

// --- TOML ------------------------------------------------------------------------------------------

fn in_toml(text: &str, changes: &[Change]) -> Option<String> {
    let mut document: DocumentMut = text.parse().ok()?;
    for change in changes {
        let path = change.path();
        let (last, way) = path.split_last()?;
        // Lists only occur as the last part of the way.
        let (names, list) = match last {
            Key::Index(index) => (&way[..way.len() - 1], Some((name(way.last()?)?, *index))),
            Key::Name(_) => (way, None),
        };
        let mut table: &mut dyn TableLike = document.as_table_mut();
        for key in names {
            let name = name(key)?;
            if !table.contains_key(name) {
                // Without this, an empty header would appear for each level.
                let mut new = Table::new();
                new.set_implicit(true);
                table.insert(name, Item::Table(new));
            }
            table = table.get_mut(name)?.as_table_like_mut()?;
        }
        match (list, last, change) {
            (None, Key::Name(name), Change::Set { value, .. } | Change::Insert { value, .. }) => {
                let mut value = toml_value(value)?;
                if let Some(old) = table.get(name).and_then(Item::as_value) {
                    *value.decor_mut() = old.decor().clone();
                }
                table.insert(name, Item::Value(value));
            }
            (None, Key::Name(name), Change::Cut { .. }) => drop(table.remove(name)?),
            (Some((name, index)), _, Change::Insert { value, .. }) => {
                let map = value.as_object()?;
                let list = table.entry(name).or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
                match list {
                    Item::ArrayOfTables(list) if index >= list.len() => {
                        let mut new = Table::new();
                        for (key, value) in map {
                            new.insert(key, Item::Value(toml_value(value)?));
                        }
                        list.push(new);
                    }
                    Item::Value(TomlValue::Array(list)) => list.insert(index.min(list.len()), toml_value(value)?),
                    _ => return None,
                }
            }
            (Some((name, index)), _, Change::Cut { .. }) => {
                let is_empty = match table.get_mut(name)? {
                    Item::ArrayOfTables(list) => {
                        list.remove(index);
                        list.is_empty()
                    }
                    Item::Value(TomlValue::Array(list)) => {
                        list.remove(index);
                        false
                    }
                    _ => return None,
                };
                if is_empty {
                    // Tables written as `[[name]]` cannot say that there are none.
                    table.insert(name, Item::Value(TomlValue::Array(Array::new())));
                }
            }
            _ => return None,
        }
    }
    let mut new = document.to_string();
    if text.contains("\r\n") {
        new = new.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    // Tables whose lines are spread over the file would be gathered in one place.
    if moves_lines(text, &new) { None } else { Some(new) }
}

fn name(key: &Key) -> Option<&str> {
    match key {
        Key::Name(name) => Some(name),
        Key::Index(_) => None,
    }
}

fn toml_value(value: &Value) -> Option<TomlValue> {
    Some(match value {
        Value::Bool(value) => (*value).into(),
        Value::String(value) => value.as_str().into(),
        Value::Number(value) => value.as_i64()?.into(),
        Value::Array(list) => TomlValue::Array(list.iter().map(toml_value).collect::<Option<_>>()?),
        Value::Object(map) => {
            let mut table = InlineTable::new();
            for (key, value) in map {
                table.insert(key, toml_value(value)?);
            }
            TomlValue::InlineTable(table)
        }
        Value::Null => return None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn path(keys: &[&str]) -> Vec<Key> {
        keys.iter().map(|key| key.parse().map_or_else(|_| Key::from(*key), Key::Index)).collect()
    }

    fn set(keys: &[&str], value: Value) -> Change {
        Change::Set { path: path(keys), value }
    }

    fn cut(keys: &[&str], value: Value) -> Change {
        Change::Cut { path: path(keys), value }
    }

    /// Applies the change, and then its opposite.
    fn there_and_back(name: &str, text: &str, change: Change) -> (String, String) {
        let is_list = matches!(change.path().last(), Some(Key::Index(_)));
        let there = edit(name, text, &[change]).unwrap();
        let back = take_back(name, &there.text, &there.undo, false).unwrap();
        assert_eq!(parse::by_name(name, &back), parse::by_name(name, text));
        // After a crash, nobody knows whether this was done.
        assert_eq!(take_back(name, &there.text, &there.undo, true).as_ref(), Ok(&back));
        assert_eq!(take_back(name, &back, &there.undo, true).as_ref(), Ok(&back));
        assert_eq!(take_back(name, text, &there.undo, true).as_deref(), Ok(text));
        assert!(take_back(name, text, &there.undo, false).is_ok_and(|same| same == text) == is_list);
        (there.text, back)
    }

    #[test]
    fn json_keeps_its_layout() {
        let text =
            "{\n  // mine\n  \"b\": [1,2],\n  \"enabledPlugins\": {\n    \"x@y\": true\n  },\n  \"a\": 1.50\n}\n";
        let (there, back) = there_and_back("s.json", text, set(&["enabledPlugins", "x@y"], json!(false)));
        assert_eq!(there, text.replace("true", "false"));
        assert_eq!(back, text);
        let (there, _) = there_and_back_loose("s.json", text, set(&["skillOverrides", "n"], json!("off")));
        assert!(there.contains("\"n\": \"off\"") && there.contains("// mine") && there.contains("1.50"), "{there}");
    }

    #[test]
    fn entries_are_cut_even_if_they_moved() {
        let hook = |n: u8| json!({"hooks": [{"type": "command", "command": format!("c{n}")}]});
        let text = serde_json::to_string_pretty(&json!({"hooks": {"Stop": [hook(1), hook(2), hook(3)]}})).unwrap();
        let change = cut(&["hooks", "Stop", "1"], hook(2));
        let (there, back) = there_and_back("s.json", &text, change.clone());
        assert!(!there.contains("c2") && there.contains("c1") && there.contains("c3"), "{there}");
        assert!(back.find("c1") < back.find("c2") && back.find("c2") < back.find("c3"), "{back}");
        let moved = serde_json::to_string(&json!({"hooks": {"Stop": [hook(2), hook(3)]}})).unwrap();
        assert!(!edit("s.json", &moved, std::slice::from_ref(&change)).unwrap().text.contains("c2"));
        let error = edit("s.json", &there, &[change]).unwrap_err();
        assert!(error.contains("no longer there"), "{error}");
    }

    #[test]
    fn an_entry_that_has_changed_is_left_alone() {
        let text = r#"{"mcpServers": {"a": {"command": "new"}}}"#;
        let error = edit("s.json", text, &[cut(&["mcpServers", "a"], json!({"command": "old"}))]).unwrap_err();
        assert!(error.contains("has changed"), "{error}");
        let insert = Change::Insert { path: path(&["mcpServers", "a"]), value: json!({"command": "old"}) };
        assert!(edit("s.json", text, &[insert]).unwrap_err().contains("new entry named a"));
    }

    #[test]
    fn undo_leaves_later_choices_alone() {
        let off = edit("s.json", r#"{"on": {"a": true}}"#, &[set(&["on", "a"], json!(false))]).unwrap();
        for (later, why) in [(r#"{"on": {}}"#, "no longer there"), (r#"{"on": {"a": "maybe"}}"#, "has changed")] {
            for is_unsure in [false, true] {
                let error = take_back("s.json", later, &off.undo, is_unsure).unwrap_err();
                assert!(error.contains(why), "{error}");
            }
        }
    }

    #[test]
    fn a_hook_returns_to_its_own_group() {
        let hook = |n: u8| json!({"type": "command", "command": format!("c{n}")});
        let group = |matcher: &str, hooks: &[Value]| json!({"matcher": matcher, "hooks": hooks});
        let file = |groups: &[Value]| serde_json::to_string(&json!({"hooks": {"PreToolUse": groups}})).unwrap();
        let change = cut(&["hooks", "PreToolUse", "0", "hooks", "1"], hook(2));
        let there = edit("s.json", &file(&[group("Bash", &[hook(1), hook(2)])]), &[change]).unwrap();
        let read = group("Read", &[hook(1)]);
        let back = take_back("s.json", &file(&[read.clone(), group("Bash", &[hook(1)])]), &there.undo, false).unwrap();
        let expected = file(&[read.clone(), group("Bash", &[hook(1), hook(2)])]);
        assert_eq!(parse::json(&back), parse::json(&expected));
        assert!(take_back("s.json", &file(&[read]), &there.undo, false).unwrap_err().contains("no longer there"));
    }

    #[test]
    fn missing_files_and_lists_are_created() {
        let guard = json!({"matcher": "Skill"});
        let insert = Change::Insert { path: path(&["hooks", "PreToolUse", "99"]), value: guard.clone() };
        let there = edit("s.json", "", &[insert]).unwrap();
        assert_eq!(parse::json(&there.text), Ok(json!({"hooks": {"PreToolUse": [guard]}})));
        assert!(!take_back("s.json", &there.text, &there.undo, false).unwrap().contains("Skill"));
    }

    #[test]
    fn ambiguous_files_are_refused() {
        // Programs disagree about which of two equal names counts.
        let text = r#"{"a": {"on": true}, "a": {"on": true, "b": 1}}"#;
        assert!(edit("s.json", text, &[set(&["a", "on"], json!(false))]).is_err());
        assert!(edit("s.yaml", "a: 1", &[set(&["a"], json!(2))]).is_err());
        assert!(edit("s.json", "{oops", &[set(&["a"], json!(2))]).is_err());
        assert!(edit("s.json", "[1]", &[set(&["a"], json!(2))]).is_err());
    }

    #[test]
    fn toml_keeps_its_layout() {
        let text =
            "# mine\nmodel = \"x\"\n\n[plugins.\"a@b\"]\nenabled = true # yes\n\n[mcp_servers.s]\ncommand = 'c'\n";
        let (there, back) = there_and_back("c.toml", text, set(&["plugins", "a@b", "enabled"], json!(false)));
        assert_eq!(there, text.replace("true", "false"));
        assert_eq!(back, text);
        let (there, back) = there_and_back("c.toml", text, set(&["mcp_servers", "s", "enabled"], json!(false)));
        assert_eq!(there, format!("{text}enabled = false\n"));
        assert_eq!(back, text);
        let key = "/h.json:stop:0:0";
        let (there, _) = there_and_back_loose("c.toml", text, set(&["hooks", "state", key, "enabled"], json!(false)));
        assert!(there.contains("[hooks.state.\"/h.json:stop:0:0\"]\nenabled = false"), "{there}");
    }

    /// Empty tables that were created on the way may stay.
    fn there_and_back_loose(name: &str, text: &str, change: Change) -> (String, String) {
        let there = edit(name, text, &[change]).unwrap();
        let back = take_back(name, &there.text, &there.undo, false).unwrap();
        (there.text, back)
    }

    #[test]
    fn toml_keeps_its_line_ends_and_its_order() {
        let off = |text: &str| edit("c.toml", text, &[set(&["mcp_servers", "s", "enabled"], json!(false))]);
        let text = "# mine\r\n[mcp_servers.s]\r\ncommand = 'c'\r\n\r\n[other]\r\na = 1\r\n";
        assert_eq!(off(text).unwrap().text, text.replace("'c'\r\n", "'c'\r\nenabled = false\r\n"));
        let mixed = "[mcp_servers.s]\r\ncommand = 'c'\n\n[other]\na = 1\n";
        assert!(off(mixed).unwrap_err().contains("cannot change"));
        let spread = "mcp_servers.s.command = 'c'\nmodel = 'x'\nmcp_servers.s.args = ['a']\nother = 1\n";
        match off(spread) {
            Ok(edited) => {
                assert!(edited.text.starts_with("mcp_servers.s.command = 'c'\nmodel = 'x'\nmcp"), "{edited:?}")
            }
            Err(error) => assert!(error.contains("cannot change"), "{error}"),
        }
    }

    #[test]
    fn toml_lists_of_tables() {
        let entry = |n: u8| json!({"path": format!("/s{n}"), "enabled": false});
        let insert = |n| Change::Insert { path: path(&["skills", "config", "99"]), value: entry(n) };
        let first = edit("c.toml", "model = \"x\"\n", &[insert(1)]).unwrap();
        assert!(first.text.contains("[[skills.config]]\npath = \"/s1\"\nenabled = false"), "{}", first.text);
        let second = edit("c.toml", &first.text, &[insert(2)]).unwrap();
        let without_first = take_back("c.toml", &second.text, &first.undo, false).unwrap();
        assert!(without_first.contains("/s2") && !without_first.contains("/s1"), "{without_first}");
        assert!(!take_back("c.toml", &without_first, &second.undo, false).unwrap().contains("/s2"));
        let inline = "skills = { config = [{ path = \"/s1\", enabled = false }] }\n";
        assert!(edit("c.toml", inline, &[insert(2)]).unwrap().text.contains("/s2"));
    }
}
