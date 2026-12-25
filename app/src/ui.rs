//! Small pieces that several views use.

use gpui_kit::{
    component::{ActiveTheme as _, h_flex, v_flex},
    *,
};
use skillscanner_api::{Ability, AbilityKind, Decision, Finding, Grade, Severity, visible};

use crate::model::{Paths, count, lines};

pub const MONO: &str = "Menlo";

/// Always shown together with a word, never colour alone.
pub fn decision_color(decision: Decision, cx: &App) -> Hsla {
    let hex = match (decision, cx.theme().is_dark()) {
        (Decision::Pass, false) => 0x18794e,
        (Decision::Pass, true) => 0x5fd49b,
        (Decision::Review, false) => 0x8f5300,
        (Decision::Review, true) => 0xffb454,
        (Decision::Block, false) => 0xb3261e,
        (Decision::Block, true) => 0xff8f86,
        (Decision::Incomplete, false) => 0x4b5b67,
        (Decision::Incomplete, true) => 0xa9bac6,
    };
    rgb(hex).into()
}

pub fn decision_text(decision: Decision) -> String {
    let sign = match decision {
        Decision::Pass => "✓",
        Decision::Review => "?",
        Decision::Block => "✕",
        Decision::Incomplete => "…",
    };
    format!("{sign} {}", decision.label())
}

pub fn tag(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .flex_none()
        .px_2()
        .rounded_md()
        .bg(color.opacity(0.12))
        .text_color(color)
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

pub fn decision_tag(decision: Decision, cx: &App) -> Div {
    tag(decision_text(decision), decision_color(decision, cx))
}

/// Not the same signs as for decisions, because this is not about safety.
pub fn grade_tag(grade: Grade, cx: &App) -> Div {
    let color = match grade {
        Grade::Good => Decision::Pass,
        Grade::Improve => Decision::Review,
        Grade::Poor => Decision::Block,
    };
    tag(grade.label(), decision_color(color, cx))
}

fn severity_tag(severity: Severity, cx: &App) -> Div {
    let (text, decision) = match severity {
        Severity::Block => ("✕ block", Decision::Block),
        Severity::Review => ("? review", Decision::Review),
        Severity::Info => ("i info", Decision::Incomplete),
    };
    tag(text, decision_color(decision, cx)).text_sm()
}

pub fn title(text: impl Into<SharedString>) -> Div {
    div().text_2xl().font_weight(FontWeight::BOLD).child(text.into())
}

pub fn section(text: impl Into<SharedString>) -> Div {
    div().text_lg().font_weight(FontWeight::SEMIBOLD).child(text.into())
}

pub fn note(text: impl Into<SharedString>, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().muted_foreground).child(text.into())
}

pub fn panel(cx: &App) -> Div {
    v_flex().p_3().gap_2().rounded_lg().border_1().border_color(cx.theme().border)
}

/// Something that the user must not miss.
pub fn warning(text: impl Into<SharedString>, cx: &App) -> Div {
    let color = decision_color(Decision::Review, cx);
    div().px_3().py_2().rounded_md().text_sm().bg(color.opacity(0.12)).text_color(color).child(text.into())
}

/// Something did not work, or will not be done.
pub fn error(text: impl Into<SharedString>, cx: &App) -> Div {
    let color = decision_color(Decision::Block, cx);
    div().px_3().py_2().rounded_md().text_sm().bg(color.opacity(0.12)).text_color(color).child(text.into())
}

/// Changed lines of a file.
pub fn patch(text: &str, most: usize, cx: &App) -> Div {
    let (plus, minus) = (decision_color(Decision::Pass, cx), decision_color(Decision::Block, cx));
    let (lines, hidden) = lines(text, most);
    let lines = lines.into_iter().map(|line| {
        let color = match line.as_bytes().first() {
            Some(b'+') => plus,
            Some(b'-') => minus,
            _ => cx.theme().muted_foreground,
        };
        div().text_color(color).child(line)
    });
    let code = v_flex().p_2().rounded_md().bg(cx.theme().muted).font_family(MONO).text_xs();
    v_flex()
        .gap_1()
        .child(code.children(lines))
        .children((hidden > 0).then(|| note(format!("+ {}", count(hidden, "more line")), cx)))
}

pub fn code(text: impl Into<SharedString>, cx: &App) -> Div {
    div().p_2().rounded_md().bg(cx.theme().muted).font_family(MONO).text_sm().child(text.into())
}

pub fn ability(ability: &Ability, paths: &Paths, cx: &App) -> Div {
    let label = ability_label(ability.kind, cx);
    let text = v_flex()
        .flex_1()
        .min_w_0()
        .child(div().text_sm().child(visible(&ability.detail)))
        .child(note(paths.location(&ability.location), cx).text_xs());
    h_flex().items_start().gap_2().child(label).child(text)
}

fn ability_label(kind: AbilityKind, cx: &App) -> Div {
    note(kind.label(), cx).w(px(150.)).flex_none()
}

/// `about`: the button that explains the rule.
pub fn finding(finding: &Finding, about: impl IntoElement, paths: &Paths, cx: &App) -> Div {
    let times = if finding.count > 1 { format!(" ({}×)", finding.count) } else { String::new() };
    let mut places: Vec<_> = finding.locations.iter().map(|location| paths.location(location)).collect();
    if finding.count > places.len() {
        places.push("…".into());
    }
    let policy = finding.policy.as_ref().map(|change| {
        let original = match change.severity {
            Severity::Block => "block",
            Severity::Review => "review",
            Severity::Info => "info",
        };
        match &change.reason {
            Some(reason) => format!("Accepted by you, otherwise {original}: {}", visible(reason)),
            None => format!("Changed by your policy, otherwise {original}."),
        }
    });
    let heading =
        div().flex_1().min_w_0().font_weight(FontWeight::SEMIBOLD).child(format!("{}{times}", visible(&finding.title)));
    let mut out = panel(cx)
        .child(h_flex().items_start().gap_2().child(severity_tag(finding.severity, cx)).child(heading))
        .child(note(places.join(", "), cx));
    if !finding.evidence.is_empty() {
        out = out.child(code(visible(&finding.evidence), cx));
    }
    out.child(div().text_sm().child(finding.advice.clone())).children(policy.map(|text| note(text, cx))).child(about)
}
