//! A list of items with the report of the selected one beside it.

use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash as _, Hasher as _},
    rc::Rc,
    sync::Arc,
};

use gpui_kit::{
    component::{
        ActiveTheme as _, Selectable as _, SelectionKey, Sizable as _,
        button::{Button, ButtonVariants as _},
        h_flex,
        input::{Input, InputEvent, InputState},
        scroll::ScrollableElement as _,
        table::{Column, ColumnSort, DataTable, TableDelegate, TableEvent, TableState},
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{Decision, Item, RemoteSource, Report, Rule, Source, visible};

use crate::{
    engine::Shared,
    model::{self, Order, Paths, Row, commit, count},
    online::Ask,
    report::{ReportPane, sentence},
    ui,
};

const DECISIONS: [Decision; 4] = [Decision::Block, Decision::Review, Decision::Incomplete, Decision::Pass];

pub struct ItemList {
    /// What was scanned.
    source: Option<Source>,
    items: Rc<Vec<Item>>,
    decisions: HashMap<String, Decision>,
    report: Option<Arc<Report>>,
    rows: Vec<Row>,
    only: Option<Decision>,
    search: Entity<InputState>,
    table: Entity<TableState<Lines>>,
    pane: Entity<ReportPane>,
    is_selected: bool,
    /// How often the right side has changed. Each report starts at its top.
    turns: usize,
    paths: Paths,
    _events: [Subscription; 2],
}

/// The user wants to check a repository that a marketplace names.
pub struct CheckRemote(pub RemoteSource);

impl EventEmitter<CheckRemote> for ItemList {}
impl EventEmitter<Ask> for ItemList {}

/// The lines that the search leaves over.
struct Lines {
    rows: Vec<Row>,
    order: Order,
    is_reversed: bool,
    items: Rc<Vec<Item>>,
    empty: SharedString,
}

const COLUMNS: [(&str, &str, f32, Order); 5] = [
    ("decision", "Decision", 120., Order::Decision),
    ("name", "Item", 158., Order::Name),
    ("kind", "Kind", 94., Order::Kind),
    ("agents", "Agent", 108., Order::Agents),
    ("starts", "Auto-run", 88., Order::Starts),
];

impl TableDelegate for Lines {
    fn columns_count(&self, _: &App) -> usize {
        COLUMNS.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col: usize, _: &App) -> Column {
        let (key, name, width, _) = COLUMNS[col];
        Column::new(key, name).width(px(width)).sortable()
    }

    fn perform_sort(&mut self, col: usize, sort: ColumnSort, _: &mut Window, cx: &mut Context<TableState<Self>>) {
        (self.order, self.is_reversed) = match sort {
            ColumnSort::Default => (Order::default(), false),
            ColumnSort::Ascending => (COLUMNS[col].3, false),
            ColumnSort::Descending => (COLUMNS[col].3, true),
        };
        model::sort(&mut self.rows, self.order, self.is_reversed);
        cx.notify();
    }

    fn row_key(&self, row: usize, _: &App) -> Option<SelectionKey> {
        let mut hash = DefaultHasher::new();
        // Rows can be joined and split again while decisions come in.
        self.items.get(*self.rows.get(row)?.items.first()?)?.id.hash(&mut hash);
        Some(hash.finish().into())
    }

    fn cell_label(&self, row: usize, col: usize, _: &App) -> Option<SharedString> {
        let row = self.rows.get(row)?;
        Some(match col {
            0 => row.decision.map_or("waiting".into(), |decision| ui::decision_text(decision).into()),
            1 => row.name.clone().into(),
            2 => row.kind.into(),
            3 => row.agents.clone().into(),
            _ if row.starts == 0 => SharedString::default(),
            _ => format!("{}×", row.starts).into(),
        })
    }

    fn render_td(
        &mut self,
        row: usize,
        col: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let text = self.cell_label(row, col, cx).unwrap_or_default();
        match (col, self.rows.get(row).and_then(|row| row.decision)) {
            (0, Some(decision)) => h_flex().child(ui::decision_tag(decision, cx)),
            (0, None) => ui::note(text, cx),
            (1, _) => div().truncate().font_weight(FontWeight::SEMIBOLD).child(text),
            _ => div().truncate().child(text),
        }
    }

    fn render_empty(&mut self, _: &mut Window, cx: &mut Context<TableState<Self>>) -> impl IntoElement {
        div().size_full().p_5().child(ui::note(self.empty.clone(), cx))
    }
}

impl ItemList {
    pub fn new(
        engine: Shared,
        rules: Rc<Vec<Rule>>,
        paths: Paths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let lines = Lines {
            rows: Vec::new(),
            order: Order::default(),
            is_reversed: false,
            items: Rc::default(),
            empty: SharedString::default(),
        };
        let table = cx.new(|cx| TableState::new(lines, window, cx).col_movable(false).col_selectable(false));
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search"));
        let pane = cx.new(|_| ReportPane::new(engine, rules, paths.clone()));
        let events = [
            cx.subscribe(&table, |this, _, event, cx| match event {
                TableEvent::SelectRow(row) => this.select(*row, cx),
                TableEvent::ClearSelection => {
                    this.is_selected = false;
                    cx.notify();
                }
                _ => {}
            }),
            cx.subscribe(&search, |this, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    this.refresh(cx);
                }
            }),
        ];
        Self {
            source: None,
            items: Rc::default(),
            decisions: HashMap::new(),
            report: None,
            rows: Vec::new(),
            only: None,
            search,
            table,
            pane,
            is_selected: false,
            turns: 0,
            paths,
            _events: events,
        }
    }

    pub fn pane(&self) -> &Entity<ReportPane> {
        &self.pane
    }

    pub fn search(&self) -> &Entity<InputState> {
        &self.search
    }

    /// `None` until everything is checked.
    pub fn report(&self) -> Option<Arc<Report>> {
        self.report.clone()
    }

    #[cfg(test)]
    pub fn row_of(&self, name: &str, cx: &App) -> Option<usize> {
        self.table.read(cx).delegate().rows.iter().position(|row| row.name == name)
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty() && self.report.is_none()
    }

    /// A new scan has started, so what is known so far does not count any more.
    pub fn begin(&mut self, source: &Source, keep_items: bool, cx: &mut Context<Self>) {
        self.source = Some(source.clone());
        if !keep_items {
            self.items = Rc::default();
        }
        self.decisions.clear();
        self.report = None;
        self.rebuild(cx);
        self.deselect(cx);
    }

    /// Shows items whose reports are not there yet.
    pub fn show_items(&mut self, items: Vec<Item>, cx: &mut Context<Self>) {
        // The scan may have been faster.
        if self.report.is_none() {
            self.items = Rc::new(items);
            self.rebuild(cx);
        }
    }

    /// Fills in decisions as they come.
    pub fn decide(&mut self, decisions: impl IntoIterator<Item = (String, Decision)>, cx: &mut Context<Self>) {
        self.decisions.extend(decisions);
        self.rebuild(cx);
    }

    pub fn show_report(&mut self, report: Report, cx: &mut Context<Self>) {
        self.items = Rc::new(report.items.iter().map(|report| report.item.clone()).collect());
        self.decisions = report.items.iter().map(|report| (report.item.id.clone(), report.decision)).collect();
        self.report = Some(Arc::new(report));
        self.rebuild(cx);
        let selected = self.table.read(cx).selected_row().filter(|_| self.is_selected);
        if let Some(row) = selected {
            self.select(row, cx);
        }
    }

    /// Some items were checked again, for example online.
    pub fn update_report(&mut self, base: &Arc<Report>, new: Report, ids: &[String], cx: &mut Context<Self>) {
        // The same IDs can now refer to different content, including after a complete rescan.
        if !self.report.as_ref().is_some_and(|current| Arc::ptr_eq(current, base)) {
            return;
        }
        let updated = model::updated(base, new, ids);
        if updated.items.len() != base.items.len() || updated.cancelled || !updated.problems.is_empty() {
            self.deselect(cx);
        }
        self.show_report(updated, cx);
    }

    fn deselect(&mut self, cx: &mut Context<Self>) {
        self.is_selected = false;
        self.table.update(cx, |table, cx| table.clear_selection(cx));
    }

    fn rebuild(&mut self, cx: &mut Context<Self>) {
        self.rows = match &self.report {
            Some(report) => model::rows_of_report(report, &self.paths),
            None => model::rows_of_items(&self.items, &self.decisions, &self.paths),
        };
        self.refresh(cx);
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let search = self.search.read(cx).value().to_string();
        let mut rows: Vec<_> = self.rows.iter().filter(|row| row.matches(&search, self.only)).cloned().collect();
        let is_done = self.report.is_some();
        let items = self.items.clone();
        let empty = if self.rows.is_empty() { "Nothing to show." } else { "Nothing matches." };
        self.table.update(cx, |table, cx| {
            let lines = table.delegate_mut();
            // Lines should not jump around while the results come in.
            if is_done || lines.order != Order::Decision {
                model::sort(&mut rows, lines.order, lines.is_reversed);
            }
            (lines.rows, lines.items, lines.empty) = (rows, items, empty.into());
            table.refresh(cx);
        });
        cx.notify();
    }

    fn select(&mut self, row: usize, cx: &mut Context<Self>) {
        let Some(row) = self.table.read(cx).delegate().rows.get(row).cloned() else { return };
        self.is_selected = true;
        self.turns += 1;
        if let (Some(report), Some(source)) = (&self.report, &self.source) {
            self.pane.update(cx, |pane, cx| pane.show(source, report.clone(), row.items, cx));
        }
        cx.notify();
    }

    fn filters(&self, cx: &mut Context<Self>) -> Div {
        let numbers = model::summary(&self.items, &self.decisions);
        let button = |id: &'static str, label: String, only: Option<Decision>, cx: &mut Context<Self>| {
            Button::new(id).small().outline().label(label).selected(self.only == only).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.only = only;
                    this.refresh(cx);
                },
            ))
        };
        let all = button("filter-all", format!("All {}", self.items.len()), None, cx);
        h_flex().gap_1().flex_wrap().child(all).children(DECISIONS.map(|decision| {
            let number = numbers.get(&decision).copied().unwrap_or_default();
            button(decision.label(), format!("{} {number}", ui::decision_text(decision)), Some(decision), cx)
        }))
    }

    fn overview(&self, report: &Report, cx: &mut Context<Self>) -> Div {
        let list = |title: &'static str, lines: Vec<String>, cx: &App| {
            (!lines.is_empty()).then(|| {
                ui::panel(cx).child(ui::section(title)).children(lines.into_iter().map(|line| ui::note(line, cx)))
            })
        };
        let decision = report.decision();
        let problems = report
            .problems
            .iter()
            .map(|problem| format!("{}: {}", self.paths.short(&problem.path), visible(&problem.message)));
        let moved = report.moved.iter().map(|moved| {
            let short = |path: &str| self.paths.short(path);
            format!(
                "{}: looked in {} instead of {}, set by {}",
                moved.agent.label(),
                short(&moved.path),
                short(&moved.usual_path),
                short(&moved.set_by)
            )
        });
        let left_out = report.left_out.iter().map(|(status, number)| format!("{}: {number}", status.label()));
        let policy = report.policy.as_ref().map(|file| {
            let changes = report.items.iter().flat_map(|item| &item.findings).filter(|f| f.policy.is_some()).count();
            format!("{} changed {}.", self.paths.short(file), count(changes, "finding"))
        });
        let summary = DECISIONS.iter().filter_map(|decision| {
            let number = report.summary.get(decision)?;
            Some(
                h_flex()
                    .gap_2()
                    .child(ui::decision_tag(*decision, cx))
                    .child(ui::note(format!("{number} · {}", sentence(decision.meaning())), cx).flex_1().min_w_0()),
            )
        });
        v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_3()
                    .child(ui::title(format!("{} checked", count(report.items.len(), "item"))).flex_1())
                    .child(ui::decision_tag(decision, cx)),
            )
            .children(report.commit.as_ref().map(|source| ui::note(format!("Read from {}", commit(source)), cx)))
            .when(report.cancelled, |this| {
                this.child(ui::warning("You stopped the scan. Only the items in the list were checked.", cx))
            })
            .child(v_flex().gap_2().children(summary))
            .child(ui::note("Select an item to see what it can do.", cx))
            .children(self.source.as_ref().filter(|_| !report.items.is_empty()).map(|source| {
                let request = model::request_for_all(source, report);
                let ask = Ask { name: count(report.items.len(), "item"), request };
                let button = Button::new("online-all").small().outline().label("Check all online…");
                h_flex().child(button.on_click(cx.listener(move |_, _, _, cx| cx.emit(ask.clone()))))
            }))
            .when(self.rows.iter().any(|row| row.items.len() > 1), |this| {
                this.child(ui::note("Agents that use the same folder share a line.", cx))
            })
            .children(list("Items may be missing", problems.collect(), cx))
            .children(self.elsewhere(report, cx))
            .children(list("Not in the usual place", moved.collect(), cx))
            .children(list("Not included", left_out.collect(), cx))
            .children(list("Your policy", policy.into_iter().collect(), cx))
    }

    fn elsewhere(&self, report: &Report, cx: &mut Context<Self>) -> Option<Div> {
        const MOST: usize = 50;
        let lines = report.elsewhere.iter().take(MOST).enumerate().map(|(index, pointer)| {
            let text = format!("{}: {}", visible(&pointer.name), visible(&pointer.location));
            let source = pointer.source.clone();
            h_flex().gap_2().child(ui::note(text, cx).flex_1().min_w_0()).children(source.map(|source| {
                Button::new(("elsewhere", index))
                    .small()
                    .outline()
                    .label("Check it…")
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(CheckRemote(source.clone()))))
            }))
        });
        let lines: Vec<_> = lines.collect();
        let more = report.elsewhere.len().saturating_sub(MOST);
        (!lines.is_empty()).then(|| {
            ui::panel(cx)
                .child(ui::section("Not checked: offered from somewhere else"))
                .children(lines)
                .when(more > 0, |this| this.child(ui::note(format!("+ {more} more"), cx)))
        })
    }
}

impl Render for ItemList {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let detail = match &self.report {
            Some(_) if self.is_selected => self.pane.clone().into_any_element(),
            Some(report) => {
                let report = report.clone();
                self.overview(&report, cx).into_any_element()
            }
            None => ui::note("The reports open here as soon as everything is checked.", cx).into_any_element(),
        };
        let gaps =
            self.report.as_ref().map(|report| report.problems.len() + report.elsewhere.len()).unwrap_or_default();
        let list = v_flex()
            .w(relative(0.55))
            .max_w(px(572.))
            .h_full()
            .min_w_0()
            .gap_2()
            .child(Input::new(&self.search).small().cleanable(true).aria_label("Search the list"))
            .child(self.filters(cx))
            .when(gaps > 0, |this| {
                let show =
                    Button::new("show-gaps").ghost().small().label("Show").on_click(cx.listener(|this, _, _, cx| {
                        this.deselect(cx);
                        cx.notify();
                    }));
                let text = format!("{} could not be checked.", count(gaps, "place"));
                this.child(h_flex().gap_2().child(ui::warning(text, cx).flex_1()).child(show))
            })
            .child(
                div().flex_1().min_h_0().child(DataTable::new(&self.table).stripe(true).accessibility_label("Items")),
            );
        h_flex().size_full().items_start().gap_4().child(list).child(
            div().flex_1().min_w_0().h_full().border_l_1().border_color(cx.theme().border).child(
                div()
                    .id(("detail", self.turns))
                    .size_full()
                    .overflow_y_scrollbar()
                    .child(div().pl_4().pr_3().pb_4().child(detail)),
            ),
        )
    }
}
