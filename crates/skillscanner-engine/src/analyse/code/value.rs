//! What is known about a value without running the program.

use std::rc::Rc;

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
    /// What a function, module or object is, such as `os.path` or `requests.Session()`.
    pub symbol: Rc<str>,
    /// Elements of a list, or fields of an object with their names.
    pub parts: Rc<Vec<(String, Value)>>,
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
    /// The address it was downloaded from.
    remote: Option<Rc<str>>,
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

    pub fn remote(address: &str) -> Self {
        Self(Some(Rc::new(Origin { remote: Some(address.into()), ..Origin::default() })))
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
        ours.encoded = ours.encoded.max(theirs.encoded);
    }

    /// One variable of the environment is not the whole environment.
    pub fn without_environment(&self) -> Self {
        let Some(origin) = &self.0 else { return Self::default() };
        if !origin.secrets.iter().any(|(secret, _)| *secret == &ENVIRONMENT) {
            return self.clone();
        }
        let mut origin = (**origin).clone();
        origin.secrets.retain(|(secret, _)| *secret != &ENVIRONMENT);
        let is_empty = origin.secrets.is_empty() && origin.remote.is_none() && origin.encoded == Encoded::No;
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
