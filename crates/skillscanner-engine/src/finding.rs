//! Builds findings and abilities whose text is safe to show.

use skillscanner_api::{Ability, AbilityKind, Confidence, Finding, Location, Severity, visible};

use crate::mask::mask;

const MAX_EXCERPT: usize = 240;

/// Masks secrets, writes invisible characters out and shortens the text.
pub(crate) fn excerpt(text: &str) -> String {
    // Mask before shortening, or a cut could leave half a secret unrecognised.
    let text = visible(&mask(text.trim()));
    match text.char_indices().nth(MAX_EXCERPT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
}

pub(crate) fn at(path: &str, line: Option<u32>) -> Location {
    Location { path: path.to_owned(), line }
}

pub(crate) fn finding(
    (rule, severity, confidence): (&str, Severity, Confidence),
    title: impl AsRef<str>,
    location: Location,
    evidence: &str,
    advice: &str,
) -> Finding {
    Finding {
        rule: rule.to_owned(),
        severity,
        confidence,
        title: excerpt(title.as_ref()),
        locations: vec![location],
        count: 1,
        evidence: excerpt(evidence),
        advice: advice.to_owned(),
        entries: Vec::new(),
        policy: None,
    }
}

pub(crate) fn ability(kind: AbilityKind, detail: &str, location: &Location) -> Ability {
    Ability { kind, detail: excerpt(detail), location: location.clone() }
}
