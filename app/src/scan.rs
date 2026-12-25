//! A scan with its progress and results. Every view that scans something has one.

use std::{collections::HashMap, rc::Rc};

use gpui_kit::{
    component::{ActiveTheme as _, Sizable as _, button::Button, h_flex, progress::Progress, v_flex},
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{Decision, Error, EventKind, Item, OnlineCheck, Report, Rule, ScanRequest, Source, visible};

use crate::{
    engine::{self, Running, Shared},
    items::ItemList,
    model::{self, Paths},
    ui,
};

pub struct Scan {
    engine: Shared,
    list: Entity<ItemList>,
    /// What is or was checked.
    source: Option<Source>,
    progress: Steps,
    running: Option<Running>,
    error: Option<SharedString>,
    _inventory: Option<Task<()>>,
}

#[derive(Default)]
struct Steps {
    fetching: Option<String>,
    total: usize,
    done: usize,
    /// The ID of each item that has been started.
    ids: HashMap<usize, String>,
    is_stopping: bool,
}

impl Steps {
    fn update(&mut self, events: Vec<EventKind>) -> Vec<(String, Decision)> {
        let mut decisions = Vec::new();
        for event in events {
            match event {
                EventKind::Fetching { url } => self.fetching = Some(visible(&url)),
                EventKind::Started { items } => (self.total, self.fetching) = (items, None),
                EventKind::ItemStarted { index, id, .. } => {
                    self.ids.insert(index, id);
                }
                EventKind::ItemFinished { index, decision } => {
                    self.done += 1;
                    decisions.extend(self.ids.get(&index).map(|id| (id.clone(), decision)));
                }
                EventKind::ItemEvaluated { .. }
                | EventKind::Finished
                | EventKind::Watching { .. }
                | EventKind::Changed(_)
                | EventKind::Downloaded { .. }
                | EventKind::Trying { .. } => {}
            }
        }
        decisions
    }

    fn text(&self) -> String {
        match &self.fetching {
            _ if self.is_stopping => "Stopping…".into(),
            Some(url) => format!("Reading {url}…"),
            None if self.total == 0 => "Looking for items…".into(),
            None => format!("{} of {} checked", self.done, self.total),
        }
    }

    fn percent(&self) -> Option<f32> {
        if self.total == 0 || self.fetching.is_some() {
            return None;
        }
        // Nobody has so many items that this matters.
        #[allow(clippy::cast_precision_loss)]
        Some(100. * self.done as f32 / self.total as f32)
    }
}

impl Scan {
    pub fn new(
        engine: Shared,
        rules: Rc<Vec<Rule>>,
        paths: Paths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let list = cx.new(|cx| ItemList::new(engine.clone(), rules, paths, window, cx));
        Self { engine, list, source: None, progress: Steps::default(), running: None, error: None, _inventory: None }
    }

    pub fn list(&self) -> &Entity<ItemList> {
        &self.list
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Exactly what was scanned, for an installation. `None` while a scan is running.
    pub fn source_of(&self, item: &Item, cx: &App) -> Option<Source> {
        let report = self.list.read(cx).report()?;
        model::source_of(self.source.as_ref()?, &report, item)
    }

    /// The checks that this item has gone through, so that an installation repeats them.
    pub fn online_checks_of(&self, item: &Item, cx: &App) -> Vec<OnlineCheck> {
        let report = self.list.read(cx).report();
        let report = report.iter().flat_map(|report| &report.items).find(|report| report.item.id == item.id);
        report.map(|report| report.lookups.iter().map(|lookup| lookup.check).collect()).unwrap_or_default()
    }

    /// Nothing was scanned yet.
    pub fn is_new(&self) -> bool {
        self.source.is_none()
    }

    /// `items`: what is in the source, if the caller knows.
    pub fn start(&mut self, source: Source, items: Option<Vec<Item>>, cx: &mut Context<Self>) {
        let is_same = self.source.as_ref() == Some(&source);
        self.list.update(cx, |list, cx| {
            list.begin(&source, is_same, cx);
            items.into_iter().for_each(|items| list.show_items(items, cx));
        });
        self.error = None;
        self.progress = Steps::default();
        self.source = Some(source.clone());
        // The scan finds the items as well. This is only to show them early.
        self._inventory = if let Source::Installed(query) = source.clone() {
            let work = move |engine: &dyn skillscanner_api::Engine| engine.inventory(&query);
            Some(engine::call(&self.engine, cx, work, |this, found, cx| {
                if let Ok(found) = found {
                    this.list.update(cx, |list, cx| list.show_items(found.items, cx));
                }
            }))
        } else {
            None
        };
        // This also stops the scan before.
        self.running = Some(Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_scan(ScanRequest::from(source)),
            |engine, job| engine.report(job),
            |this: &mut Self, events, cx| {
                let decisions = this.progress.update(events);
                if !decisions.is_empty() {
                    this.list.update(cx, |list, cx| list.decide(decisions, cx));
                }
            },
            Self::finish,
        ));
        cx.notify();
    }

    fn finish(&mut self, result: Result<Report, Error>, cx: &mut Context<Self>) {
        self.running = None;
        self._inventory = None;
        match result {
            Ok(report) => self.list.update(cx, |list, cx| list.show_report(report, cx)),
            Err(error) => self.error = Some(visible(&error.to_string()).into()),
        }
    }

    fn again(&mut self, cx: &mut Context<Self>) {
        if let Some(source) = self.source.clone() {
            self.start(source, None, cx);
        }
    }

    fn stop(&mut self, cx: &mut Context<Self>) {
        if let Some(running) = &self.running {
            running.stop();
            self.progress.is_stopping = true;
            cx.notify();
        }
    }
}

/// How far some work is, with a button to stop it.
pub fn progress(text: String, percent: Option<f32>, stop: Button) -> Div {
    let bar = Progress::new("progress").accessibility_label("Progress").loading(percent.is_none());
    h_flex()
        .gap_3()
        .child(div().w(px(180.)).flex_none().child(bar.value(percent.unwrap_or_default())))
        .child(div().flex_1().min_w_0().truncate().text_sm().child(text))
        .child(stop.small().outline().label("Stop"))
}

/// Something went wrong, and `again` could help.
pub fn failure(error: SharedString, again: Button, cx: &App) -> Div {
    let color = ui::decision_color(Decision::Block, cx);
    let text = div().flex_1().min_w_0().text_color(color).child(error);
    ui::panel(cx).flex_row().items_center().child(text).child(again.small().outline().label("Try again"))
}

impl Render for Scan {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let again = Button::new("again").on_click(cx.listener(|this, _, _, cx| this.again(cx)));
        let failure = self.error.clone().map(|error| failure(error, again, cx));
        let stop = Button::new("stop").on_click(cx.listener(|this, _, _, cx| this.stop(cx)));
        let progress = self.running.is_some().then(|| progress(self.progress.text(), self.progress.percent(), stop));
        let has_list = !self.list.read(cx).is_empty();
        v_flex()
            .size_full()
            .gap_3()
            .text_color(cx.theme().foreground)
            .children(failure)
            .children(progress)
            .when(has_list, |this| this.child(div().flex_1().min_h_0().w_full().child(self.list.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, EventKind, Steps};

    #[test]
    fn fetching_hides_progress_even_with_a_known_total() {
        let steps = Steps { total: 4, done: 1, fetching: Some("https://git.example.com/a".into()), ..Steps::default() };
        assert_eq!(steps.percent(), None);
    }

    #[test]
    fn progress_follows_the_events() {
        let mut steps = Steps::default();
        assert_eq!((steps.text().as_str(), steps.percent()), ("Looking for items…", None));
        steps.update(vec![EventKind::Fetching { url: "https://git.example.com/a\u{202e}".into() }]);
        assert_eq!(steps.text(), "Reading https://git.example.com/a[U+202E]…");
        let start = |index| EventKind::ItemStarted { index, id: format!("id{index}"), name: "a".into() };
        let end = |index, decision| EventKind::ItemFinished { index, decision };
        // They come in any order.
        let events = vec![EventKind::Started { items: 4 }, start(1), start(0), end(0, Decision::Block)];
        assert_eq!(steps.update(events), [("id0".to_owned(), Decision::Block)]);
        assert_eq!((steps.text().as_str(), steps.percent()), ("1 of 4 checked", Some(25.)));
        assert_eq!(steps.update(vec![end(1, Decision::Pass)]), [("id1".to_owned(), Decision::Pass)]);
    }
}
