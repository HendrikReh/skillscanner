//! Everything the scanner found out about one item.

use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    rc::Rc,
    sync::Arc,
};

use gpui_kit::{
    component::{
        Sizable as _,
        button::{Button, ButtonVariants as _},
        clipboard::Clipboard,
        h_flex,
        spinner::Spinner,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{
    ActionKind, Benefit, Decision, Evaluation, EvaluationRequest, Finding, Item, ItemKind, ItemReport, Lookup,
    PluginMap, PluginPartKind, Report, Rule, ScanRequest, Severity, Source, Trial, TrialRequest, visible,
};

use crate::{
    engine::{Running, Shared},
    model::{Paths, agent_label, count, request_for},
    online::Ask,
    quality,
    trial::{self, Tried, Try},
    ui,
};

/// Longer lists start folded.
const SHORT: usize = 12;
/// Nobody reads more in a window. The command-line tool shows everything.
const MOST: usize = 300;

/// Shows one item of a report.
pub struct ReportPane {
    engine: Shared,
    shown: Option<Shown>,
    quality: Option<Quality>,
    trial: Option<Box<Trial>>,
    benefit: Option<Box<Benefit>>,
    /// What the user has opened.
    open: HashSet<SharedString>,
    rules: Rc<Vec<Rule>>,
    paths: Paths,
}

struct Shown {
    report: Arc<Report>,
    /// Positions in the report. The first one stands for all.
    items: Vec<usize>,
    /// How to look at them again. `None` if that is not possible.
    request: Option<ScanRequest>,
}

impl Shown {
    fn first(&self) -> &ItemReport {
        &self.report.items[self.items[0]]
    }
}

/// How good the item is, once the user wants to know.
enum Quality {
    Running(#[allow(dead_code)] Running),
    Done(Box<Evaluation>),
    Failed(SharedString),
}

/// These items have changed, because a trial has found something.
pub struct Changed {
    pub base: Arc<Report>,
    pub report: Report,
}

/// The user wants to compare this item with its repository.
pub struct Compare(pub Item);

/// The user wants to do this with these items, which are the same folder for each of their agents.
pub struct Act(pub ActionKind, pub Vec<Item>);

impl EventEmitter<Compare> for ReportPane {}
impl EventEmitter<Act> for ReportPane {}
impl EventEmitter<Ask> for ReportPane {}
impl EventEmitter<Try> for ReportPane {}
impl EventEmitter<Changed> for ReportPane {}

impl ReportPane {
    pub fn new(engine: Shared, rules: Rc<Vec<Rule>>, paths: Paths) -> Self {
        Self { engine, shown: None, quality: None, trial: None, benefit: None, open: HashSet::new(), rules, paths }
    }

    pub fn show(&mut self, source: &Source, report: Arc<Report>, items: Vec<usize>, cx: &mut Context<Self>) {
        let all: Vec<_> = items.iter().map(|index| &report.items[*index].item).collect();
        let request = request_for(source, &report, &all);
        let new = Shown { report, items, request };
        let is_same = self.shown.as_ref().is_some_and(|old| {
            let (old, new) = (old.first(), new.first());
            old.item.id == new.item.id && old.content_hash == new.content_hash && old.item.origin == new.item.origin
        });
        if !is_same {
            self.open.clear();
            (self.quality, self.trial, self.benefit) = (None, None, None);
        }
        self.shown = Some(new);
        cx.notify();
    }

    /// Shows what came out of a trial, unless the user is looking at something else by now.
    pub fn show_tried(&mut self, ask: &Try, tried: Tried, cx: &mut Context<Self>) {
        let Some(shown) = &self.shown else { return };
        match tried {
            Tried::Benefit(benefit) => {
                if ask.version.matches(shown.first()) && ask.version.matches(&benefit.report) {
                    self.benefit = Some(benefit);
                }
            }
            Tried::Trial(trial) => {
                let current = shown.items.iter().map(|&i| &shown.report.items[i].item);
                if !ask.version.matches(shown.first()) || !ask.version.matches(&trial.report) || !current.eq(&ask.items)
                {
                    return;
                }
                let new = |item: &Item| ItemReport { item: item.clone(), ..trial.report.clone() };
                let items = ask.items.iter().map(new).collect();
                let report = Report { items, ..Report::clone(&shown.report) };
                cx.emit(Changed { base: shown.report.clone(), report });
                self.trial = Some(trial);
            }
        }
        cx.notify();
    }

    #[cfg(test)]
    pub fn benefit(&self) -> Option<&Benefit> {
        self.benefit.as_deref()
    }

    #[cfg(test)]
    pub fn trial(&self) -> Option<&Trial> {
        self.trial.as_deref()
    }

    fn evaluate(&mut self, cx: &mut Context<Self>) {
        let request = self.shown.as_ref().and_then(|shown| shown.request.clone());
        let Some(ScanRequest { source, items, .. }) = request else { return };
        let running = Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_evaluation(EvaluationRequest { source, items }),
            |engine, job| engine.evaluation(job),
            |_: &mut Self, _, _| {},
            |this, result, _| {
                this.quality = Some(match result {
                    Ok(evaluation) => Quality::Done(Box::new(evaluation)),
                    Err(error) => Quality::Failed(this.paths.in_text(&error.to_string()).into()),
                });
            },
        );
        self.quality = Some(Quality::Running(running));
        cx.notify();
    }

    #[cfg(test)]
    pub fn evaluation(&self) -> Option<&Evaluation> {
        match &self.quality {
            Some(Quality::Done(evaluation)) => Some(evaluation),
            _ => None,
        }
    }

    fn quality(&self, cx: &App) -> Option<Div> {
        Some(match self.quality.as_ref()? {
            Quality::Running(_) => {
                h_flex().gap_2().child(Spinner::new()).child(ui::note("Comparing it with your other skills…", cx))
            }
            Quality::Done(evaluation) => quality::evaluation(evaluation, &self.paths, cx),
            Quality::Failed(error) => ui::error(error.clone(), cx),
        })
    }

    pub(crate) fn lookups(lookups: &[Lookup], cx: &App) -> Div {
        ui::panel(cx).child(ui::section("Checked online")).children(lookups.iter().map(|lookup| {
            let sent = format!("Sent {} ({}).", visible(&lookup.sent), visible(&lookup.server));
            v_flex()
                .gap_1()
                .child(div().text_sm().child(sentence(lookup.check.label())))
                .child(ui::note(sent, cx))
                .children(lookup.model_calls.iter().map(|call| ui::note(call.description(), cx)))
                .children(
                    lookup.problem.as_ref().map(|text| ui::warning(format!("Not complete: {}", visible(text)), cx)),
                )
        }))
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

    fn plugin_map(&self, map: &PluginMap, cx: &mut Context<Self>) -> impl IntoElement {
        let mut groups = BTreeMap::new();
        for part in &map.parts {
            groups.entry(part.kind).or_insert_with(Vec::new).push(part);
        }
        let mut panel = ui::panel(cx).child(ui::section("Plugin components"));
        if map.parts.is_empty() {
            panel = panel.child(ui::note("No plugin components were identified.", cx));
        }
        for (kind, parts) in groups {
            let key = format!("parts-{kind:?}");
            let heading = count(parts.len(), part_label(kind));
            let rows = self.folded(&key, &parts, 3, cx, |part, cx| {
                let mut row = v_flex().min_w_0();
                let mut label = part.name.as_deref().map(visible).unwrap_or_default();
                if let Some(enabled) = part.enabled {
                    if !label.is_empty() {
                        label.push_str(" · ");
                    }
                    label.push_str(if enabled { "Enabled" } else { "Disabled" });
                }
                if !label.is_empty() {
                    row = row.child(div().text_sm().child(label));
                }
                row.child(ui::note(self.paths.location(&part.location), cx).text_xs()).children(
                    part.references
                        .iter()
                        .map(|path| ui::note(format!("↳ {}", self.paths.short(path)), cx).text_xs().pl_3()),
                )
            });
            panel = panel.child(
                v_flex().gap_1().child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(heading)).child(rows),
            );
        }
        if map.limited {
            panel = panel.child(ui::note("Some components or references were left out of this view.", cx));
        }
        panel.id("plugin-map")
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
        let Some(Shown { report: whole, items, request }) = &self.shown else { return div() };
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
        if let Some(request) = request {
            let quality = Button::new("quality").small().outline().label("Check quality");
            buttons.push(quality.on_click(cx.listener(|this, _, _, cx| this.evaluate(cx))));
            let ask = Ask { name: item.name.clone(), request: request.clone() };
            let online = Button::new("online").small().outline().label("Check online…");
            buttons.push(online.on_click(cx.listener(move |_, _, _, cx| cx.emit(ask.clone()))));
            let ask = Try {
                items: places.iter().map(|item| Item::clone(item)).collect(),
                decision: report.decision,
                request: trial_request(request.clone()),
                version: report.into(),
            };
            buttons.push(trial::button().on_click(cx.listener(move |_, _, _, cx| cx.emit(ask.clone()))));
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
            .when(!report.lookups.is_empty(), |this| this.child(Self::lookups(&report.lookups, cx)))
            .children(self.trial.as_ref().map(|trial| trial::trial(trial, cx)))
            .children(self.benefit.as_ref().map(|benefit| trial::benefit(benefit, cx)))
            .children(self.quality(cx))
            .child(ui::panel(cx).child(ui::section("What it can do")).map(|this| {
                if abilities.is_empty() {
                    let text = if report.privacy.is_empty() {
                        "Nothing found that acts outside the conversation."
                    } else {
                        "Reads device details. See Device privacy below."
                    };
                    this.child(ui::note(text, cx))
                } else {
                    this.child(self.folded("abilities", &abilities, SHORT, cx, |ability, cx| {
                        ui::ability(ability, &self.paths, cx)
                    }))
                }
            }))
            .when(!report.privacy.is_empty(), |this| {
                let rows = report.privacy.iter().map(|(attribute, usage)| {
                    v_flex()
                        .min_w_0()
                        .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(attribute.label()))
                        .child(ui::note(usage.description(), cx))
                });
                this.child(
                    ui::panel(cx)
                        .id("device-privacy")
                        .child(ui::section("Device privacy"))
                        .children(rows)
                        .test_support(),
                )
            })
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
            .children(report.plugin_map.as_ref().map(|map| self.plugin_map(map, cx)))
            .child(self.coverage(report, cx))
    }
}

fn part_label(kind: PluginPartKind) -> &'static str {
    use PluginPartKind::*;
    match kind {
        Hook => "hook",
        McpServer => "MCP server",
        RemoteMcpServer => "remote MCP server",
        McpBundle => "MCP bundle",
        LanguageServer => "language server",
        Monitor => "monitor",
        Background => "background program",
        Helper => "helper",
        Module => "module",
        InlineCommand => "inline command",
        Skill => "skill",
        Command => "command",
        Subagent => "subagent",
        Script => "script",
        Binary => "compiled program",
        DependencyFile => "dependency file",
    }
}

/// The first item stands for all. They are the same folder.
fn trial_request(ScanRequest { source, mut items, .. }: ScanRequest) -> TrialRequest {
    items.truncate(1);
    match source {
        Source::Items { mut ids } => {
            ids.truncate(1);
            TrialRequest { source: Source::Items { ids }, item: None }
        }
        source => TrialRequest { source, item: items.pop() },
    }
}

/// With a capital letter.
pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}
