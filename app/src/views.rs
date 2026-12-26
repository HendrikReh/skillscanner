//! Installed items, git repositories, and folders that the user picks.

use std::rc::Rc;

use gpui_kit::{
    component::{
        Disableable as _, Sizable as _,
        button::{Button, ButtonVariants as _},
        checkbox::Checkbox,
        h_flex,
        input::{Input, InputEvent, InputState},
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{Contents, InventoryQuery, ItemChange, RemoteSource, Rule, Source, visible};

use crate::{
    engine::Shared,
    model::{Paths, is_outdated},
    scan::Scan,
    ui,
};

/// The user wants to pick folders.
pub struct PickFolders;

/// Everything that agents have installed.
pub struct Installed {
    scan: Entity<Scan>,
    query: InventoryQuery,
    /// Since the scan was started.
    noticed: Vec<ItemChange>,
}

impl EventEmitter<PickFolders> for Installed {}

impl Installed {
    pub fn new(
        engine: Shared,
        rules: Rc<Vec<Rule>>,
        paths: Paths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scan = cx.new(|cx| Scan::new(engine, rules, paths, window, cx));
        let mut this = Self { scan, query: InventoryQuery::default(), noticed: Vec::new() };
        this.check(cx);
        this
    }

    pub fn scan(&self) -> &Entity<Scan> {
        &self.scan
    }

    pub fn check(&mut self, cx: &mut Context<Self>) {
        self.noticed.clear();
        let source = Source::Installed(self.query.clone());
        self.scan.update(cx, |scan, cx| scan.start(source, None, cx));
        cx.notify();
    }

    /// The user decides when to scan again, because they may be reading a report.
    pub fn notice(&mut self, change: ItemChange, cx: &mut Context<Self>) {
        self.noticed.push(change);
        cx.notify();
    }

    /// The names of items whose reports do not count any more.
    pub fn outdated(&self, cx: &App) -> Vec<String> {
        let Some(report) = self.scan.read(cx).list().read(cx).report() else { return Vec::new() };
        let mut names: Vec<_> = self.noticed.iter().filter(|change| is_outdated(&report, change)).collect();
        names.dedup_by_key(|change| &change.item.name);
        names.into_iter().map(|change| visible(&change.item.name)).collect()
    }
}

impl Render for Installed {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_running = self.scan.read(cx).is_running();
        let options = h_flex()
            .gap_4()
            .flex_wrap()
            .child(
                Checkbox::new("all")
                    .small()
                    .label("Also disabled items, catalogues and copies")
                    .checked(self.query.all)
                    .on_click(cx.listener(|this, is_on, _, cx| {
                        this.query.all = *is_on;
                        this.check(cx);
                    })),
            )
            .child(
                Checkbox::new("everywhere")
                    .small()
                    .label("Search the whole home folder")
                    .checked(self.query.everywhere)
                    .on_click(cx.listener(|this, is_on, _, cx| {
                        this.query.everywhere = *is_on;
                        this.check(cx);
                    })),
            )
            .child(div().flex_1())
            .child(
                Button::new("pick")
                    .small()
                    .outline()
                    .label("Scan folders…")
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(PickFolders))),
            )
            .child(
                Button::new("check")
                    .small()
                    .primary()
                    .label("Check again")
                    .disabled(is_running)
                    .on_click(cx.listener(|this, _, _, cx| this.check(cx))),
            );
        let mut outdated = self.outdated(cx);
        let more = outdated.len().saturating_sub(3);
        outdated.truncate(3);
        if more > 0 {
            outdated.push(format!("{more} more"));
        }
        v_flex()
            .size_full()
            .gap_3()
            .child(heading("Installed", "Everything that the agents on this computer can load.", cx))
            .child(options)
            .when(!outdated.is_empty(), |this| {
                this.child(ui::warning(format!("Changed since this check: {}.", outdated.join(", ")), cx))
            })
            .child(div().flex_1().min_h_0().child(self.scan.clone()))
    }
}

/// Where in the internet something is.
pub struct Address {
    url: Entity<InputState>,
    reference: Entity<InputState>,
    path: Entity<InputState>,
    git_auth_host: Entity<InputState>,
}

impl Address {
    pub fn new(window: &mut Window, cx: &mut App) -> Self {
        let mut input = |text| cx.new(|cx| InputState::new(window, cx).placeholder(text));
        Self {
            url: input("https://github.com/owner/repository"),
            reference: input("Branch, tag or commit"),
            path: input("Folder"),
            git_auth_host: input("Host or host:port"),
        }
    }

    fn inputs(&self) -> [&Entity<InputState>; 4] {
        [&self.url, &self.reference, &self.path, &self.git_auth_host]
    }

    pub fn on_enter<V: 'static>(&self, cx: &mut Context<V>, then: fn(&mut V, &mut Context<V>)) -> Vec<Subscription> {
        let listen = |input: &Entity<InputState>| {
            cx.subscribe(input, move |this, _, event, cx| match event {
                InputEvent::PressEnter { .. } => then(this, cx),
                // The button depends on it.
                InputEvent::Change => cx.notify(),
                _ => {}
            })
        };
        self.inputs().map(listen).into()
    }

    pub fn set(&self, source: &RemoteSource, window: &mut Window, cx: &mut App) {
        // A marketplace or installed item can suggest a URL, never consent.
        let RemoteSource { url, reference, path, .. } = source;
        let values =
            [url.clone(), reference.clone().unwrap_or_default(), path.clone().unwrap_or_default(), String::new()];
        for (input, value) in self.inputs().into_iter().zip(values) {
            input.update(cx, |input, cx| input.set_value(value, window, cx));
        }
    }

    /// `None` without an address.
    pub fn get(&self, cx: &App) -> Option<RemoteSource> {
        let [url, reference, path, git_auth_host] = self.inputs().map(|input| {
            let text = input.read(cx).value();
            Some(text.trim().to_owned()).filter(|text| !text.is_empty())
        });
        Some(RemoteSource { url: url?, reference, path, git_auth_host })
    }

    pub fn permission(&self, cx: &App) -> Div {
        h_flex()
            .gap_2()
            .child(ui::note("Optional · Allow a saved Git login for this host only", cx))
            .child(div().w(px(220.)).child(Input::new(&self.git_auth_host).aria_label("Allow Git login for host")))
    }

    pub fn fields(&self) -> Div {
        h_flex()
            .flex_1()
            .min_w_0()
            .gap_2()
            .child(div().flex_1().min_w_0().child(Input::new(&self.url).aria_label("Repository address")))
            .child(div().w(px(180.)).child(Input::new(&self.reference).aria_label("Branch, tag or commit, optional")))
            .child(div().w(px(140.)).child(Input::new(&self.path).aria_label("Folder in the repository, optional")))
    }
}

/// A git repository, before anything from it is installed.
pub struct Remote {
    scan: Entity<Scan>,
    address: Address,
    _events: Vec<Subscription>,
}

impl Remote {
    pub fn new(
        engine: Shared,
        rules: Rc<Vec<Rule>>,
        paths: Paths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scan = cx.new(|cx| Scan::new(engine, rules, paths, window, cx));
        let address = Address::new(window, cx);
        let mut events = address.on_enter(cx, Self::check);
        events.push(cx.observe(&scan, |_, _, cx| cx.notify()));
        Self { scan, address, _events: events }
    }

    pub fn scan(&self) -> &Entity<Scan> {
        &self.scan
    }

    /// Fills in the form. It is up to the user to go to the network.
    pub fn fill(&mut self, source: &RemoteSource, window: &mut Window, cx: &mut Context<Self>) {
        self.address.set(source, window, cx);
        cx.notify();
    }

    fn check(&mut self, cx: &mut Context<Self>) {
        if let Some(source) = self.address.get(cx) {
            self.scan.update(cx, |scan, cx| scan.start(Source::Remote(source), None, cx));
        }
    }
}

impl Render for Remote {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_new = self.scan.read(cx).is_new();
        let button = Button::new("scan-remote")
            .primary()
            .label("Scan")
            .disabled(self.address.get(cx).is_none())
            .on_click(cx.listener(|this, _, _, cx| this.check(cx)));
        v_flex()
            .size_full()
            .gap_3()
            .child(heading("Remote", "Check a git repository before you install anything from it.", cx))
            .child(h_flex().gap_2().child(self.address.fields()).child(button))
            .child(self.address.permission(cx))
            .when(is_new, |this| {
                let text = "Skillscanner downloads the repository with git, reads it without unpacking it into a \
                            folder, and runs nothing. Everything else that uses the network also waits until you start it: \
                            Compare, the online checks, and in “Try it out…” the download and the comparison.";
                this.child(ui::note(text, cx))
            })
            .child(div().flex_1().min_h_0().child(self.scan.clone()))
    }
}

/// Folders and files that the user picked.
pub struct Folders {
    scan: Entity<Scan>,
    paths: Paths,
    picked: Vec<String>,
}

impl EventEmitter<PickFolders> for Folders {}

impl Folders {
    pub fn new(
        engine: Shared,
        rules: Rc<Vec<Rule>>,
        paths: Paths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scan = cx.new(|cx| Scan::new(engine, rules, paths.clone(), window, cx));
        Self { scan, paths, picked: Vec::new() }
    }

    pub fn scan(&self) -> &Entity<Scan> {
        &self.scan
    }

    pub fn check(&mut self, picked: Vec<Contents>, cx: &mut Context<Self>) {
        self.picked = picked.iter().map(|contents| contents.path.clone()).collect();
        let items = picked.into_iter().flat_map(|contents| contents.items).collect();
        let source = Source::Local { paths: self.picked.clone() };
        self.scan.update(cx, |scan, cx| scan.start(source, Some(items), cx));
        cx.notify();
    }
}

impl Render for Folders {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let picked = self.picked.iter().map(|path| self.paths.short(path)).collect::<Vec<_>>().join(", ");
        let text = if picked.is_empty() { "Nothing picked yet.".into() } else { picked };
        v_flex()
            .size_full()
            .gap_3()
            .child(heading("Folders", "Check folders, Markdown files or zip archives of your choice.", cx))
            .child(
                h_flex().gap_3().child(ui::note(text, cx).flex_1().min_w_0()).child(
                    Button::new("pick")
                        .small()
                        .primary()
                        .label("Scan folders…")
                        .on_click(cx.listener(|_, _, _, cx| cx.emit(PickFolders))),
                ),
            )
            .child(div().flex_1().min_h_0().child(self.scan.clone()))
    }
}

pub fn heading(title: &'static str, text: impl Into<SharedString>, cx: &App) -> Div {
    v_flex().gap_1().child(ui::title(title)).child(ui::note(text, cx))
}
