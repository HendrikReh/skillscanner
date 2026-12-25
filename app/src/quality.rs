//! How good one item is, and what it has in common with others. Nothing here is about safety.

use gpui_kit::{
    component::{h_flex, v_flex},
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{Evaluation, Grade, ItemEvaluation, Note, Overlap, visible};

use crate::{
    model::{Paths, agent_label, count},
    ui,
};

/// Nobody reads more in a window. The command-line tool shows everything.
const MOST: usize = 8;

pub fn evaluation(evaluation: &Evaluation, paths: &Paths, cx: &App) -> Div {
    let heading = ui::section("Quality");
    match evaluation.items.first() {
        Some(item) => {
            let heading = h_flex().gap_3().child(heading.flex_1()).child(ui::grade_tag(item.grade(), cx));
            shown(ui::panel(cx).child(heading), item, paths, cx)
        }
        None => {
            let text = if evaluation.skipped > 0 {
                "It has no skill, command or subagent, so there is nothing to evaluate."
            } else {
                "It is no longer there. Check again."
            };
            ui::panel(cx).child(heading).child(ui::note(text, cx))
        }
    }
}

fn shown(panel: Div, item: &ItemEvaluation, paths: &Paths, cx: &App) -> Div {
    let aspects = item.quality.iter().map(|quality| {
        let label = div().w(px(100.)).flex_none().text_sm().child(quality.aspect.label());
        let summary = div().flex_1().min_w_0().text_sm().child(visible(&quality.summary));
        let is_worse = quality.grade > Grade::Good;
        let tag = is_worse.then(|| ui::grade_tag(quality.grade, cx).text_xs());
        let notes = quality.notes.iter().take(MOST).map(|note| shown_note(note, paths, cx));
        let hidden = quality.notes.len().saturating_sub(MOST);
        v_flex()
            .gap_1()
            .child(h_flex().items_start().gap_2().child(label).child(summary).children(tag))
            .children(notes)
            .when(hidden > 0, |this| this.child(more(hidden, cx)))
    });
    // The others are no trouble, because no agent has to choose between them.
    let (close, far): (Vec<_>, Vec<_>) = item.overlaps.iter().partition(|overlap| overlap.same_agent);
    let hidden = close.len().saturating_sub(MOST) + item.more_overlaps;
    let is_alone = close.is_empty() && far.is_empty();
    let gaps = item.gaps.len();
    panel
        .children(aspects)
        .when(!close.is_empty(), |this| {
            this.child(div().pt_2().font_weight(FontWeight::SEMIBOLD).child("An agent could mix it up"))
                .children(close.iter().take(MOST).map(|overlap| shown_overlap(overlap, paths, cx)))
                .when(hidden > 0, |this| this.child(more(hidden, cx)))
        })
        .when(!far.is_empty(), |this| {
            let names: Vec<_> = far.iter().take(MOST).map(|overlap| with(overlap)).collect();
            this.child(ui::note(format!("Other agents have something like it: {}.", names.join("; ")), cx))
        })
        .when(is_alone, |this| this.child(ui::note("No installed skill is like it.", cx)))
        .when(gaps > 0, |this| this.child(ui::warning(format!("{} could not be read.", count(gaps, "part")), cx)))
        .child(ui::note("This says nothing about safety.", cx).text_xs())
}

fn shown_note(note: &Note, paths: &Paths, cx: &App) -> Div {
    let times = if note.count > 1 { format!(" ({}×)", note.count) } else { String::new() };
    let mut places: Vec<_> = note.locations.iter().map(|location| paths.location(location)).collect();
    if note.count > places.len() {
        places.push("…".into());
    }
    v_flex()
        .pl(px(108.))
        .gap_1()
        .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(format!("{}{times}", visible(&note.title))))
        .child(ui::note(places.join(", "), cx).text_xs())
        .when(!note.evidence.is_empty(), |this| this.child(ui::code(visible(&note.evidence), cx).text_xs()))
        .child(ui::note(visible(&note.advice), cx))
}

fn with(overlap: &Overlap) -> String {
    let with = &overlap.with;
    let part = if with.name == with.item_name { String::new() } else { format!(" in {}", visible(&with.item_name)) };
    format!("{}{part}, {}", visible(&with.name), agent_label(with.agent))
}

fn shown_overlap(overlap: &Overlap, paths: &Paths, cx: &App) -> Div {
    let likeness = if overlap.likeness > 0 { format!(" ({} %)", overlap.likeness) } else { String::new() };
    let shared = overlap.shared.join(", ");
    v_flex()
        .gap_1()
        .child(div().text_sm().child(format!("{}{likeness}: {}", overlap.kind.label(), with(overlap))))
        .child(ui::note(paths.short(&overlap.with.path), cx).text_xs())
        .when(!shared.is_empty(), |this| this.child(ui::note(format!("Both mention: {}", visible(&shared)), cx)))
        .child(ui::note(visible(&overlap.explanation), cx))
}

fn more(number: usize, cx: &App) -> Div {
    ui::note(format!("+ {number} more"), cx)
}
