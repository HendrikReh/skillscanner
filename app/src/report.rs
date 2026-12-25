//! Everything the scanner found out about one item.

use std::{collections::HashSet, path::Path, rc::Rc, sync::Arc};

use gpui_kit::{
    component::{
        Sizable as _,
        button::{Button, ButtonVariants as _},
        clipboard::Clipboard,
        h_flex, v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{ActionKind, Decision, Finding, Item, ItemKind, ItemReport, Report, Rule, Severity, visible};

use crate::{
    model::{Paths, agent_label, count},
    ui,
};

/// Longer lists start folded.
const SHORT: usize = 12;
/// Nobody reads more in a window. The command-line tool shows everything.
const MOST: usize = 300;

/// Shows one item of a report.
pub struct ReportPane {
    shown: Option<Shown>,
    /// What the user has opened.
    open: HashSet<SharedString>,
    rules: Rc<Vec<Rule>>,
    paths: Paths,
}

struct Shown {
    report: Arc<Report>,
    /// Positions in the report. The first one stands for all.
    items: Vec<usize>,
}

/// The user wants to compare this item with its repository.
pub struct Compare(pub Item);

/// The user wants to do this with these items, which are the same folder for each of their agents.
pub struct Act(pub ActionKind, pub Vec<Item>);

impl EventEmitter<Compare> for ReportPane {}
impl EventEmitter<Act> for ReportPane {}

impl ReportPane {
    pub fn new(rules: Rc<Vec<Rule>>, paths: Paths) -> Self {
        Self { shown: None, open: HashSet::new(), rules, paths }
    }

    pub fn show(&mut self, report: Arc<Report>, items: Vec<usize>, cx: &mut Context<Self>) {
        self.open.clear();
        self.shown = Some(Shown { report, items });
        cx.notify();
    }

    fn toggle(&self, key: &SharedString, closed: String, cx: &mut Context<Self>) -> Button {
        let is_open = self.open.contains(key);
        let label = if is_open { "Show less".into() } else { closed };
        let name = key.clone();
        Button::new(key.clone()).ghost().small().label(label).aria_expanded(is_open).on_click(cx.listener(
            move |this, _, _, cx| {
                if !this.open.remove(&name) {
                    this.open.insert(name.clone());
                }
                cx.notify();
            },
        ))
    }

    /// The first entries, and a button for the others.
    fn folded<T, E: IntoElement>(
        &self,
        name: &str,
        all: &[T],
        short: usize,
        cx: &mut Context<Self>,
        draw: impl Fn(&T, &mut Context<Self>) -> E,
    ) -> Div {
        let key = SharedString::from(name.to_owned());
        let shown = if self.open.contains(&key) { MOST } else { short };
        let mut out = v_flex().gap_2();
        for entry in all.iter().take(shown) {
            out = out.child(draw(entry, cx));
        }
        if all.len() > short {
            out = out.child(h_flex().child(self.toggle(&key, format!("Show {} more", all.len() - short), cx)));
        }
        if all.len() > shown && shown == MOST {
            out = out.child(ui::note(format!("+ {} more", all.len() - shown), cx));
        }
        out
    }

    fn finding(&self, index: usize, finding: &Finding, cx: &mut Context<Self>) -> Div {
        let key = SharedString::from(format!("rule-{index}-{}", finding.rule));
        let rule = self.rules.iter().find(|rule| rule.id == finding.rule).filter(|_| self.open.contains(&key));
        let about = v_flex()
            .gap_1()
            .child(h_flex().child(self.toggle(&key, format!("About {}", finding.rule), cx)))
            .children(rule.map(|rule| ui::note(rule.explanation.clone(), cx)));
        ui::finding(finding, about, &self.paths, cx)
    }

    fn places(&self, items: &[&Item], cx: &mut Context<Self>) -> Div {
        v_flex().gap_1().children(items.iter().enumerate().map(|(index, item)| {
            let mut text = format!("{} · {}", agent_label(item.agent), visible(&item.reason));
            if item.path != "." {
                text += &format!(" · {}", self.paths.short(&item.path));
            }
            if let Some(target) = &item.linked_to {
                text += &format!(" → {}", self.paths.short(target));
            }
            let path = Path::new(&item.path).to_owned();
            h_flex().gap_2().child(ui::note(text, cx).flex_1().min_w_0()).when(path.is_absolute(), |this| {
                let reveal = Button::new(("reveal", index)).ghost().xsmall().label("Show in Finder");
                this.child(reveal.on_click(move |_, _, cx| cx.reveal_path(&path)))
            })
        }))
    }

    /// What can be done with it.
    fn buttons(items: &[&Item], decision: Decision, cx: &mut Context<Self>) -> Vec<Button> {
        let button = |id: &'static str, label, kind: ActionKind, chosen: Vec<Item>, cx: &mut Context<Self>| {
            let button = Button::new(id).small().outline().label(label);
            (!chosen.is_empty())
                .then(|| button.on_click(cx.listener(move |_, _, _, cx| cx.emit(Act(kind, chosen.clone())))))
        };
        let with = |kind| {
            let chosen = items.iter().filter(|item| item.actions.contains(&kind));
            chosen.map(|item| Item::clone(item)).collect::<Vec<_>>()
        };
        let mut approved = with(ActionKind::Approve);
        approved.retain(|_| decision >= Decision::Review);
        let mut new: Vec<_> = items.iter().map(|item| Item::clone(item)).collect();
        // The engine would refuse it.
        new.retain(|item| !item.install_for.is_empty() && decision != Decision::Block);
        [
            button("install", "Install…", ActionKind::Install, new, cx),
            button("quarantine", "Quarantine…", ActionKind::Quarantine, with(ActionKind::Quarantine), cx),
            button("disable", "Switch off…", ActionKind::Disable, with(ActionKind::Disable), cx),
            button("approve", "Approve…", ActionKind::Approve, approved, cx),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn coverage(&self, report: &ItemReport, cx: &mut Context<Self>) -> Div {
        let coverage = &report.coverage;
        let unread = coverage.files - coverage.analysed - coverage.identified;
        let files = format!(
            "{}: {} read, {} recognised as images, fonts or similar, {unread} not read",
            count(coverage.files, "file"),
            coverage.analysed,
            coverage.identified,
        );
        let missing: Vec<_> = coverage.missing_checks.iter().map(|check| check.label()).collect();
        let gaps = self.folded("gaps", &coverage.gaps, SHORT, cx, |gap, cx| {
            v_flex()
                .child(div().text_sm().child(self.paths.short(&gap.path)))
                .child(ui::note(visible(&gap.reason), cx).text_xs())
        });
        let hash = h_flex()
            .gap_1()
            .child(ui::note(format!("Content {}…", report.content_hash.get(..16).unwrap_or_default()), cx))
            .child(
                Clipboard::new("copy-hash")
                    .value(report.content_hash.clone())
                    .accessibility_label("Copy the content hash")
                    .tooltip("Copy the whole hash, for example for your policy"),
            );
        ui::panel(cx)
            .child(ui::section(if coverage.is_complete() { "Everything was checked" } else { "Not checked" }))
            .children((!missing.is_empty()).then(|| ui::note(missing.join(", "), cx)))
            .child(gaps)
            .child(ui::note(files, cx))
            .child(hash)
    }
}

impl Render for ReportPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(Shown { report: whole, items }) = &self.shown else { return div() };
        let whole = whole.clone();
        let report = &whole.items[items[0]];
        let item = &report.item;
        let places: Vec<_> = items.iter().map(|index| &whole.items[*index].item).collect();
        let can_compare = item.agent.is_some() && matches!(item.kind, ItemKind::Plugin | ItemKind::Skill);

        let mut abilities: Vec<_> = report.abilities.iter().collect();
        abilities.sort_by_key(|ability| ability.kind);
        let (serious, notes): (Vec<_>, Vec<_>) =
            report.findings.iter().enumerate().partition(|(_, finding)| finding.severity > Severity::Info);

        let heading = h_flex()
            .gap_3()
            .child(ui::title(visible(&item.name)).flex_1().min_w_0())
            .child(ui::decision_tag(report.decision, cx));
        let origin = item.origin.as_ref().map(|origin| format!("From {}", visible(origin)));
        let compare = item.clone();
        let mut buttons = Self::buttons(&places, report.decision, cx);
        if can_compare {
            let label = "Compare with its repository…";
            buttons.push(
                Button::new("compare")
                    .small()
                    .outline()
                    .label(label)
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(Compare(compare.clone())))),
            );
        }
        let is_refused = report.decision == Decision::Block && !item.install_for.is_empty();
        v_flex()
            .gap_3()
            .child(heading)
            .child(div().child(sentence(report.decision.meaning())))
            .child(ui::note(sentence(item.kind.label()), cx).children(origin))
            .child(self.places(&places, cx))
            .when(report.acceptance_expired, |this| {
                let text = "You accepted an earlier version of this item. Its content has changed since.";
                this.child(ui::warning(text, cx))
            })
            .when(!buttons.is_empty(), |this| this.child(h_flex().gap_2().flex_wrap().children(buttons)))
            .when(is_refused, |this| {
                this.child(ui::note("Skillscanner does not install items with strong evidence of harm.", cx))
            })
            .child(ui::panel(cx).child(ui::section("What it can do")).map(|this| {
                if abilities.is_empty() {
                    this.child(ui::note("Nothing found that acts outside the conversation.", cx))
                } else {
                    this.child(self.folded("abilities", &abilities, SHORT, cx, |ability, cx| {
                        ui::ability(ability, &self.paths, cx)
                    }))
                }
            }))
            .when(!serious.is_empty(), |this| {
                this.child(ui::section("Why it needs attention")).child(self.folded(
                    "findings",
                    &serious,
                    SHORT,
                    cx,
                    |(index, finding), cx| self.finding(*index, finding, cx),
                ))
            })
            .when(!notes.is_empty(), |this| {
                this.child(ui::section("Also worth knowing")).child(self.folded(
                    "notes",
                    &notes,
                    3,
                    cx,
                    |(index, finding), cx| self.finding(*index, finding, cx),
                ))
            })
            .child(self.coverage(report, cx))
    }
}

/// With a capital letter.
pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}
