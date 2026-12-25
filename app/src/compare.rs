//! Compares an installed item with a version in a git repository.

use std::{collections::HashSet, rc::Rc};

use gpui_kit::{
    component::{
        ActiveTheme as _, Disableable as _, Selectable as _, Sizable as _,
        button::{Button, ButtonVariants as _},
        h_flex,
        scroll::ScrollableElement as _,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{
    Ability, CompareRequest, CompareWith, Comparison, Decision, Error, EventKind, FileChange, Finding, Item, Outcome,
    RemoteSource, Severity, visible,
};

use crate::{
    engine::{Running, Shared},
    model::{Paths, agent_label, commit, count, lines},
    scan::{failure, progress},
    ui,
    views::{Address, heading},
};

/// More is not drawn at once. The command-line tool shows everything.
const MOST: usize = 200;

pub struct Compare {
    engine: Shared,
    paths: Paths,
    item: Option<Item>,
    choice: Choice,
    address: Address,
    running: Option<Running>,
    step: SharedString,
    error: Option<SharedString>,
    result: Option<Rc<Comparison>>,
    /// Files whose changes are shown.
    open: HashSet<usize>,
    _events: Vec<Subscription>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Choice {
    Newest,
    Installed,
    Other,
}

/// The user wants to pick an item.
pub struct PickItem;

impl EventEmitter<PickItem> for Compare {}

impl Compare {
    pub fn new(engine: Shared, paths: Paths, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let address = Address::new(window, cx);
        let events = address.on_enter(cx, Self::start);
        Self {
            engine,
            paths,
            item: None,
            choice: Choice::Newest,
            address,
            running: None,
            step: SharedString::default(),
            error: None,
            result: None,
            open: HashSet::new(),
            _events: events,
        }
    }

    pub fn show(&mut self, item: Item, window: &mut Window, cx: &mut Context<Self>) {
        if self.item.as_ref() == Some(&item) {
            return;
        }
        self.address.set(&RemoteSource::default(), window, cx);
        self.choose(if item.upstream.is_some() { Choice::Newest } else { Choice::Other }, cx);
        self.item = Some(item);
    }

    fn choose(&mut self, choice: Choice, cx: &mut Context<Self>) {
        self.choice = choice;
        // This also stops a comparison that is still running.
        (self.running, self.error, self.result) = (None, None, None);
        cx.notify();
    }

    fn request(&self, cx: &App) -> Option<CompareRequest> {
        let with = match self.choice {
            Choice::Newest => CompareWith::Newest,
            Choice::Installed => CompareWith::Installed,
            Choice::Other => CompareWith::Remote(self.address.get(cx)?),
        };
        Some(CompareRequest { item: self.item.as_ref()?.id.clone(), with })
    }

    fn start(&mut self, cx: &mut Context<Self>) {
        let Some(request) = self.request(cx) else { return };
        self.choose(self.choice, cx);
        self.open.clear();
        self.step = "Asking the git server…".into();
        self.running = Some(Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_compare(request),
            |engine, job| engine.comparison(job),
            |this: &mut Self, events, _| {
                for event in events {
                    match event {
                        EventKind::Fetching { url } => this.step = format!("Reading {}…", visible(&url)).into(),
                        EventKind::Started { .. } => this.step = "Comparing…".into(),
                        _ => {}
                    }
                }
            },
            |this, result: Result<Comparison, Error>, _| {
                this.running = None;
                match result {
                    Ok(result) => this.result = Some(Rc::new(result)),
                    Err(error) => this.error = Some(visible(&error.to_string()).into()),
                }
            },
        ));
        cx.notify();
    }

    fn form(&self, item: &Item, cx: &mut Context<Self>) -> Div {
        let choice = |id: &'static str, label: &'static str, choice: Choice, is_known: bool, cx: &mut Context<Self>| {
            Button::new(id)
                .small()
                .outline()
                .label(label)
                .selected(self.choice == choice)
                .disabled(!is_known)
                .on_click(cx.listener(move |this, _, _, cx| this.choose(choice, cx)))
        };
        let upstream = item.upstream.as_ref();
        let installed = upstream.and_then(|upstream| upstream.installed.as_ref());
        let text = match (self.choice, upstream) {
            (Choice::Newest, Some(upstream)) => {
                format!("What would an update change? Reads {}.", visible(&upstream.newest.source.url))
            }
            (Choice::Installed, _) => "Was your copy changed since it was installed?".into(),
            (_, None) => "No record says where this item came from. Name a repository.".into(),
            (Choice::Other, _) => "Any version of your choice.".into(),
        };
        let what = [item.kind.label(), agent_label(item.agent), &self.paths.short(&item.path)].join(" · ");
        ui::panel(cx)
            .child(div().font_weight(FontWeight::SEMIBOLD).child(visible(&item.name)))
            .child(ui::note(what, cx))
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .child(choice("newest", "Newest version", Choice::Newest, upstream.is_some(), cx))
                    .child(choice("installed", "Version you installed", Choice::Installed, installed.is_some(), cx))
                    .child(choice("other", "Another address", Choice::Other, true, cx)),
            )
            .child(ui::note(text, cx))
            .when(self.choice == Choice::Other, |this| this.child(self.address.fields()))
            .child(
                h_flex().child(
                    Button::new("start-compare")
                        .primary()
                        .label("Compare")
                        .disabled(self.request(cx).is_none() || self.running.is_some())
                        .on_click(cx.listener(|this, _, _, cx| this.start(cx))),
                ),
            )
    }

    fn result(&self, result: &Comparison, cx: &mut Context<Self>) -> Div {
        let outcome = match result.outcome() {
            Outcome::Same => "✓ Both are the same.",
            Outcome::Different => "They are different.",
            Outcome::Incomplete => "No difference was found in the parts that could be compared.",
        };
        let decisions = h_flex()
            .gap_2()
            .child(ui::note("Your copy", cx))
            .child(ui::decision_tag(result.installed.decision, cx))
            .child(ui::note("The other version", cx))
            .child(ui::decision_tag(result.other.decision, cx));
        let abilities = |title: &'static str, sign: &'static str, all: &[Ability], cx: &App| {
            (!all.is_empty()).then(|| {
                let line = |ability: &Ability| {
                    let sign = div().w(px(12.)).flex_none().font_weight(FontWeight::BOLD).child(sign);
                    let ability = ui::ability(ability, &self.paths, cx).flex_1().min_w_0();
                    h_flex().items_start().gap_2().child(sign).child(ability)
                };
                ui::panel(cx)
                    .child(ui::section(title))
                    .children(all.iter().take(MOST).map(line))
                    .children(more(all, cx))
            })
        };
        let findings = |title: &'static str, all: &[Finding], cx: &App| {
            let mut all: Vec<_> = all.iter().collect();
            all.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
            all.retain(|finding| finding.severity > Severity::Info);
            (!all.is_empty()).then(|| {
                let shown = all.iter().take(MOST).map(|finding| ui::finding(finding, div(), &self.paths, cx));
                v_flex().gap_2().child(ui::section(title)).children(shown).children(more(&all, cx))
            })
        };
        let gaps = &result.not_compared;
        let not_compared = (!gaps.is_empty()).then(|| {
            let shown = gaps
                .iter()
                .take(MOST)
                .map(|gap| ui::note(format!("{}: {}", self.paths.short(&gap.path), visible(&gap.reason)), cx));
            ui::panel(cx).child(ui::section("Not compared")).children(shown).children(more(gaps, cx))
        });
        let files = &result.files;
        let changes = (!files.is_empty()).then(|| {
            let shown = files.iter().take(MOST).enumerate().map(|(index, file)| self.file(index, file, cx));
            let shown: Vec<_> = shown.collect();
            ui::panel(cx)
                .child(ui::section(format!("{} differ", count(files.len(), "file"))))
                .children(shown)
                .children(more(files, cx))
        });
        v_flex()
            .gap_3()
            .child(ui::section(outcome))
            .child(ui::note(format!("Compared with {}", commit(&result.commit)), cx))
            .child(decisions)
            .children(abilities("Only the other version can do this", "+", &result.new_abilities, cx))
            .children(abilities("Only your copy can do this", "−", &result.lost_abilities, cx))
            .children(findings("Findings only in the other version", &result.new_findings, cx))
            .children(findings("Findings only in your copy", &result.lost_findings, cx))
            .children(changes)
            .children(not_compared)
    }

    fn file(&self, index: usize, file: &FileChange, cx: &mut Context<Self>) -> Div {
        const LINES: usize = 400;
        let is_open = self.open.contains(&index);
        let toggle = Button::new(("patch", index))
            .ghost()
            .xsmall()
            .label(if is_open { "Hide" } else { "Show" })
            .aria_expanded(is_open)
            .on_click(cx.listener(move |this, _, _, cx| {
                if !this.open.remove(&index) {
                    this.open.insert(index);
                }
                cx.notify();
            }));
        let numbers = (file.added + file.removed > 0).then(|| format!("+{} −{}", file.added, file.removed));
        let row = h_flex()
            .gap_2()
            .child(ui::note(file.kind.label(), cx).w(px(130.)).flex_none())
            .child(div().flex_1().min_w_0().text_sm().child(visible(&file.path)))
            .children(numbers.map(|text| ui::note(text, cx).flex_none()))
            .when(!file.patch.is_empty(), |this| this.child(toggle));
        v_flex().gap_1().child(row).when(is_open, |this| {
            let (plus, minus) = (ui::decision_color(Decision::Pass, cx), ui::decision_color(Decision::Block, cx));
            let (lines, hidden) = lines(&file.patch, LINES);
            let lines = lines.into_iter().map(|line| {
                let color = match line.as_bytes().first() {
                    Some(b'+') => plus,
                    Some(b'-') => minus,
                    _ => cx.theme().muted_foreground,
                };
                div().text_color(color).child(line)
            });
            let code = v_flex().p_2().rounded_md().bg(cx.theme().muted).font_family(ui::MONO).text_xs();
            this.child(code.children(lines))
                .when(hidden > 0, |this| this.child(ui::note(format!("+ {}", count(hidden, "more line")), cx)))
        })
    }
}

fn more<T>(all: &[T], cx: &App) -> Option<Div> {
    (all.len() > MOST).then(|| ui::note(format!("+ {} more", all.len() - MOST), cx))
}

impl Render for Compare {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let text = "See what an update would bring, or whether your copy was changed.";
        let body = v_flex().gap_3().child(heading("Compare", text, cx));
        let Some(item) = self.item.clone() else {
            let pick = Button::new("pick-item")
                .outline()
                .label("Go to Installed")
                .on_click(cx.listener(|_, _, _, cx| cx.emit(PickItem)));
            let text = "Select a plugin or skill under Installed, then choose “Compare with its repository…” in its \
                        report.";
            return body.child(ui::note(text, cx)).child(h_flex().child(pick)).into_any_element();
        };
        let again = Button::new("again").on_click(cx.listener(|this, _, _, cx| this.start(cx)));
        let failure = self.error.clone().map(|error| failure(error, again, cx));
        let stop = Button::new("stop").on_click(cx.listener(|this, _, _, cx| this.choose(this.choice, cx)));
        let progress = self.running.is_some().then(|| progress(self.step.to_string(), None, stop));
        let result = self.result.clone().map(|result| self.result(&result, cx));
        let body = body.child(self.form(&item, cx)).children(failure).children(progress).children(result);
        div().id("compare").size_full().overflow_y_scrollbar().child(body.pr_3().pb_4()).into_any_element()
    }
}
