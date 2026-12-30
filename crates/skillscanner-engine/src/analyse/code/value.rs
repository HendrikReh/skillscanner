//! What is known about a value without running the program.

use std::rc::Rc;

use skillscanner_api::DeviceAttribute;

use super::secrets::{ENVIRONMENT, Secret};

/// Stands for a part of a text that is only known when the program runs.
pub(in crate::analyse) const UNKNOWN: char = '\u{fffc}';
/// Longer texts are cut. Joining a text with itself again and again would fill the memory.
const MAX_TEXT: usize = 256 << 10;
const MAX_SECRETS: usize = 6;

#[derive(Clone, Debug, Default)]
pub(super) struct Value {
    pub text: String,
    pub taint: Taint,
    /// Byte positions of unresolved values inserted into a formatted string.
    pub interpolations: Option<Rc<Vec<(usize, Taint)>>>,
    /// What a function, module or object is, such as `os.path` or `requests.Session()`.
    pub symbol: Rc<str>,
    /// Elements of a list, or fields of an object with their names.
    pub parts: Rc<Vec<(String, Value)>>,
    /// Some list positions were omitted to bound expansion. Only relevant when order matters.
    pub parts_truncated: bool,
    /// The position of a function of the program itself in the evaluator's table.
    pub function: Option<usize>,
}

/// Where a value comes from. Shared, because most values have no taint and many share one.
#[derive(Clone, Debug, Default)]
pub(super) struct Taint(Option<Rc<Origin>>);

#[derive(Clone, Debug, Default)]
struct Origin {
    /// Secrets, with the line that reads each.
    secrets: Vec<(&'static Secret, u32)>,
    /// One source line per device category, in the order values were combined.
    device: Vec<(DeviceAttribute, u32)>,
    /// An inventory can reveal configured services without disclosing their credentials.
    environment_names: Option<u32>,
    /// The address it was downloaded from.
    remote: Option<Rc<str>>,
    /// First line where the program took text from its caller.
    input: Option<u32>,
    /// Shell quoting protects one argument, but does not validate Python expressions.
    shell_quoted: Option<u32>,
    encoded: Encoded,
}

/// Whether a text was written in a form that a reader cannot understand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Encoded {
    #[default]
    No,
    /// It comes from a file or from whoever calls the program.
    Elsewhere,
    /// The encoded text is part of the program.
    Here,
}

impl Taint {
    pub fn secret(secret: &'static Secret, line: u32) -> Self {
        Self(Some(Rc::new(Origin { secrets: vec![(secret, line)], ..Origin::default() })))
    }

    pub fn environment_names(&self) -> Self {
        let line = self.secrets().iter().find(|(secret, _)| **secret == ENVIRONMENT).map(|(_, line)| *line);
        let environment_names = line.or_else(|| self.environment_names_line());
        Self::remaining(Origin { environment_names, ..Origin::default() })
    }

    pub fn environment_names_line(&self) -> Option<u32> {
        self.0.as_ref()?.environment_names
    }

    pub fn device(attribute: DeviceAttribute, line: u32) -> Self {
        Self(Some(Rc::new(Origin { device: vec![(attribute, line)], ..Origin::default() })))
    }

    pub fn device_sources(&self) -> &[(DeviceAttribute, u32)] {
        self.0.as_ref().map_or(&[], |origin| &origin.device)
    }

    pub fn remote(address: &str) -> Self {
        Self(Some(Rc::new(Origin { remote: Some(address.into()), ..Origin::default() })))
    }

    pub fn input(line: u32) -> Self {
        Self(Some(Rc::new(Origin { input: Some(line), ..Origin::default() })))
    }

    pub fn input_line(&self, language: super::Language) -> Option<u32> {
        match language {
            super::Language::Shell => self.0.as_ref()?.input,
            _ => self.caller_line(),
        }
    }

    pub fn caller_line(&self) -> Option<u32> {
        let origin = self.0.as_ref()?;
        origin.input.or(origin.shell_quoted)
    }

    pub fn shell_quoted(mut self) -> Self {
        if let Some(origin) = &mut self.0
            && origin.input.is_some()
        {
            let origin = Rc::make_mut(origin);
            origin.shell_quoted = origin.input.take();
        }
        self
    }

    pub fn encoded() -> Self {
        Self(Some(Rc::new(Origin { encoded: Encoded::Here, ..Origin::default() })))
    }

    pub fn secrets(&self) -> &[(&'static Secret, u32)] {
        self.0.as_ref().map_or(&[], |origin| &origin.secrets)
    }

    pub fn origin(&self) -> Option<&str> {
        self.0.as_ref()?.remote.as_deref()
    }

    pub fn encoding(&self) -> Encoded {
        self.0.as_ref().map_or(Encoded::No, |origin| origin.encoded)
    }

    pub fn is_encoded(&self) -> bool {
        self.encoding() != Encoded::No
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub fn add(&mut self, other: &Self) {
        let Some(theirs) = &other.0 else { return };
        let Some(ours) = &mut self.0 else {
            self.0 = Some(theirs.clone());
            return;
        };
        if Rc::ptr_eq(ours, theirs) {
            return;
        }
        let ours = Rc::make_mut(ours);
        for secret in &theirs.secrets {
            if ours.secrets.len() < MAX_SECRETS && !ours.secrets.iter().any(|(known, _)| *known == secret.0) {
                ours.secrets.push(*secret);
            }
        }
        if ours.remote.is_none() {
            ours.remote.clone_from(&theirs.remote);
        }
        for &(attribute, line) in &theirs.device {
            if !ours.device.iter().any(|(known, _)| *known == attribute) {
                ours.device.push((attribute, line));
            }
        }
        ours.environment_names = ours.environment_names.or(theirs.environment_names);
        ours.input = ours.input.or(theirs.input);
        ours.shell_quoted = ours.shell_quoted.or(theirs.shell_quoted);
        ours.encoded = ours.encoded.max(theirs.encoded);
    }

    /// One variable of the environment is not the whole environment.
    pub fn without_environment(&self) -> Self {
        let Some(origin) = &self.0 else { return Self::default() };
        if origin.environment_names.is_none() && !origin.secrets.iter().any(|(secret, _)| *secret == &ENVIRONMENT) {
            return self.clone();
        }
        let mut origin = (**origin).clone();
        origin.environment_names = None;
        origin.secrets.retain(|(secret, _)| *secret != &ENVIRONMENT);
        Self::remaining(origin)
    }

    /// A numeric conversion removes caller-supplied syntax, while preserving other origins.
    pub fn without_input(&self) -> Self {
        let Some(origin) = &self.0 else { return Self::default() };
        if origin.input.is_none() && origin.shell_quoted.is_none() {
            return self.clone();
        }
        Self::remaining(Origin { input: None, shell_quoted: None, ..(**origin).clone() })
    }

    fn remaining(origin: Origin) -> Self {
        let is_empty = origin.secrets.is_empty()
            && origin.device.is_empty()
            && origin.environment_names.is_none()
            && origin.remote.is_none()
            && origin.input.is_none()
            && origin.shell_quoted.is_none()
            && origin.encoded == Encoded::No;
        Self((!is_empty).then(|| Rc::new(origin)))
    }
}

impl Value {
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into(), ..Self::default() }
    }

    pub fn unknown() -> Self {
        Self::new(UNKNOWN)
    }

    /// The origin of what this text decodes to.
    pub fn decoded(&self) -> Taint {
        let is_here = (self.is_known() && !self.text.is_empty()) || self.parts.iter().any(|(_, part)| part.is_known());
        let encoded = if is_here { Encoded::Here } else { Encoded::Elsewhere };
        let mut out = self.taint.clone();
        out.add(&Taint(Some(Rc::new(Origin { encoded, ..Origin::default() }))));
        out
    }

    pub fn symbol(symbol: &str) -> Self {
        Self { symbol: symbol.into(), ..Self::unknown() }
    }

    pub fn list(parts: Vec<(String, Self)>) -> Self {
        let mut out = Self::unknown();
        for (_, part) in &parts {
            out.taint.add(&part.taint);
        }
        out.parts = Rc::new(parts);
        out
    }

    pub fn is_known(&self) -> bool {
        !self.text.contains(UNKNOWN)
    }

    pub fn tainted(mut self, taint: &Taint) -> Self {
        self.taint.add(taint);
        self
    }

    /// Keep a bounded map for shell arguments. Without it an interpolated output
    /// path and an unrelated request body would both inherit the same origin.
    pub fn interpolate(&mut self, value: &Self) {
        const MAX_INTERPOLATIONS: usize = 64;
        for (at, _) in value.text.match_indices(UNKNOWN) {
            let entries = self.interpolations.get_or_insert_with(Default::default);
            if entries.len() >= MAX_INTERPOLATIONS {
                break;
            }
            Rc::make_mut(entries).push((self.text.len() + at, value.taint.clone()));
        }
        self.push(value);
    }

    pub fn push(&mut self, other: &Self) {
        self.push_text(&other.text);
        self.taint.add(&other.taint);
    }

    pub fn push_text(&mut self, text: &str) {
        if self.text.len() + text.len() <= MAX_TEXT {
            self.text.push_str(text);
        } else if !self.text.ends_with(UNKNOWN) {
            self.text.push(UNKNOWN);
        }
    }

    pub fn join<'a>(values: impl IntoIterator<Item = &'a Self>, between: &str) -> Self {
        let mut out = Self::default();
        for (index, value) in values.into_iter().enumerate() {
            if index > 0 {
                out.push_text(between);
            }
            out.push(value);
        }
        out
    }

    /// A field of an object, or an element of a list.
    pub fn part(&self, name: &str) -> Option<&Self> {
        self.parts.iter().rev().find(|(known, _)| known == name).map(|(_, value)| value)
    }
}
