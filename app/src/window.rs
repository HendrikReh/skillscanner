//! The window: a sidebar and the view that is open.

use std::{path::PathBuf, rc::Rc, sync::Arc};

use gpui_kit::{
    component::{
        ActiveTheme as _, Selectable as _, Theme, ThemeMode,
        button::{Button, ButtonVariants as _},
        h_flex,
        spinner::Spinner,
        v_flex,
    },
    *,
};
use skillscanner_api::{Error, visible};

use crate::{
    about,
    actions::{ActionDialog, Done, Start},
    activity::{Activity, Ask, CheckInstalled, Noticed},
    compare::{Compare, PickItem},
    engine::Shared,
    folders::{FolderDialog, FolderIncluded, ScanFolders},
    items::{CheckRemote, ItemList},
    model::Paths,
    online::{self, OnlineDialog},
    report::{self, ReportPane},
    scan::{Scan, failure},
    trial::{self, TrialDialog},
    ui,
    views::{Folders, Installed, PickFolders, Remote},
};

#[cfg(test)]
mod tests;

const ICON: &[u8] = include_bytes!("../../branding/skillscanner-app-icon.svg");

actions!(
    skillscanner,
    [
        About,
        Quit,
        CloseWindow,
        CheckAgain,
        OpenFolders,
        Find,
        ShowInstalled,
        ShowRemote,
        ShowFolders,
        ShowCompare,
        ShowActivity
    ]
);

pub(crate) const ACTIVITY_MENU: &str = "Activity";
pub(crate) const QUIT_MENU: &str = "Quit Skillscanner";

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-w", CloseWindow, None),
        KeyBinding::new("cmd-r", CheckAgain, None),
        KeyBinding::new("cmd-o", OpenFolders, None),
        KeyBinding::new("cmd-f", Find, None),
        KeyBinding::new("cmd-1", ShowInstalled, None),
        KeyBinding::new("cmd-2", ShowRemote, None),
        KeyBinding::new("cmd-3", ShowFolders, None),
        KeyBinding::new("cmd-4", ShowCompare, None),
        KeyBinding::new("cmd-5", ShowActivity, None),
    ]);
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.set_menus([
        Menu::new("Skillscanner").items([
            MenuItem::action("About Skillscanner", About),
            MenuItem::separator(),
            MenuItem::action(QUIT_MENU, Quit),
        ]),
        Menu::new("File").items([
            MenuItem::action("Check Installed Items Again", CheckAgain),
            MenuItem::action("Scan Folders…", OpenFolders),
            MenuItem::separator(),
            MenuItem::action("Close Window", CloseWindow),
        ]),
        Menu::new("View").items([
            MenuItem::action("Installed", ShowInstalled),
            MenuItem::action("Remote", ShowRemote),
            MenuItem::action("Folders", ShowFolders),
            MenuItem::action("Compare", ShowCompare),
            MenuItem::action(ACTIVITY_MENU, ShowActivity),
            MenuItem::separator(),
            MenuItem::action("Search the List", Find),
        ]),
    ]);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Installed,
    Remote,
    Folders,
    Compare,
    Activity,
}

impl View {
    const ALL: [(Self, &'static str); 5] = [
        (Self::Installed, "Installed"),
        (Self::Remote, "Remote"),
        (Self::Folders, "Folders"),
        (Self::Compare, "Compare"),
        (Self::Activity, "Activity"),
    ];
}

type Connect = Arc<dyn Fn() -> Result<Shared, Error> + Send + Sync>;

pub struct MainWindow {
    /// Finds the engine. Can take a while.
    connect: Connect,
    paths: Paths,
    /// Folders to ask about at the start.
    given: Vec<PathBuf>,
    icon: Arc<Image>,
    state: State,
    view: View,
    _events: Subscription,
}

enum State {
    Starting(#[allow(dead_code)] Task<()>),
    Failed(SharedString),
    Ready(Box<Views>),
}

struct Views {
    /// What the engine says about itself.
    about: Vec<about::Row>,
    installed: Entity<Installed>,
    remote: Entity<Remote>,
    folders: Entity<Folders>,
    compare: Entity<Compare>,
    activity: Entity<Activity>,
    dialog: Entity<FolderDialog>,
    actions: Entity<ActionDialog>,
    online: Entity<OnlineDialog>,
    trial: Entity<TrialDialog>,
    _events: Vec<Subscription>,
}

/// Runs `then` for a menu item or shortcut.
fn on<A: Action + Clone>(
    window: &Window,
    cx: &mut Context<MainWindow>,
    then: fn(&mut MainWindow, &A, &mut Window, &mut Context<MainWindow>),
) {
    let (window, this) = (window.window_handle(), cx.weak_entity());
    App::on_action(cx, move |action: &A, cx| {
        let (action, this) = (action.clone(), this.clone());
        // The window is busy with the key that led here.
        cx.defer(move |cx| {
            let _ = window.update(cx, |_, window, cx| this.update(cx, |this, cx| then(this, &action, window, cx)));
        });
    });
}

impl MainWindow {
    pub fn new(
        connect: Connect,
        paths: Paths,
        given: Vec<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Theme::sync_system_appearance(Some(window), cx);
        let events = cx.observe_window_appearance(window, |_, window, cx| {
            Theme::sync_system_appearance(Some(window), cx);
        });
        let mut this = Self {
            connect,
            paths,
            given,
            icon: Arc::new(Image::from_bytes(ImageFormat::Svg, ICON.to_vec())),
            state: State::Failed(SharedString::default()),
            view: View::Installed,
            _events: events,
        };
        this.start(window, cx);
        // Not in `render`, because they would only work while something in the window has the focus.
        on(window, cx, |this, _: &About, window, cx| this.about(window, cx));
        // The red button asks AppKit first. Command-W bypasses that callback.
        let view = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| view.read_with(cx, Self::should_close).unwrap_or(true));
        on(window, cx, |this, _: &CloseWindow, window, cx| {
            if this.should_close(cx) {
                window.remove_window();
            }
        });
        on(window, cx, |this, _: &CheckAgain, _, cx| this.check_again(cx));
        on(window, cx, |this, _: &OpenFolders, window, cx| this.pick_folders(window, cx));
        on(window, cx, |this, _: &Find, window, cx| this.find(window, cx));
        on(window, cx, |this, _: &ShowInstalled, _, cx| this.show(View::Installed, cx));
        on(window, cx, |this, _: &ShowRemote, _, cx| this.show(View::Remote, cx));
        on(window, cx, |this, _: &ShowFolders, _, cx| this.show(View::Folders, cx));
        on(window, cx, |this, _: &ShowCompare, _, cx| this.show(View::Compare, cx));
        on(window, cx, |this, _: &ShowActivity, window, cx| {
            // The menu bar item can dispatch this even when the app is hidden.
            cx.activate(true);
            window.activate_window();
            this.show(View::Activity, cx);
        });
        this
    }

    fn should_close(&self, cx: &App) -> bool {
        !self.views().is_some_and(|views| views.activity.read(cx).hide_if_watching(cx))
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let connect = self.connect.clone();
        self.state = State::Starting(cx.spawn_in(window, async move |this, cx| {
            let engine = cx.background_spawn(async move { connect() }).await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.state = match engine {
                    Ok(engine) => State::Ready(Box::new(Views::new(&engine, &this.paths, window, cx))),
                    Err(error) => State::Failed(visible(&error.to_string()).into()),
                };
                if !this.given.is_empty() && this.views().is_some() {
                    let given = std::mem::take(&mut this.given);
                    this.ask_about(&given, window, cx);
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn views(&self) -> Option<&Views> {
        match &self.state {
            State::Ready(views) => Some(views),
            _ => None,
        }
    }

    fn show(&mut self, view: View, cx: &mut Context<Self>) {
        let is_activity = [self.view, view].contains(&View::Activity);
        if let Some(views) = self.views().filter(|_| is_activity) {
            views.activity.clone().update(cx, |activity, cx| {
                activity.mark_seen();
                activity.load(cx);
            });
        }
        self.view = view;
        cx.notify();
    }

    /// Shows what would change. The user decides whether to do it.
    fn ask(&mut self, start: Start, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(views) = self.views() {
            ActionDialog::open(&views.actions.clone(), start, window, cx);
        }
    }

    /// Shows what would be sent. The user decides whether to do it.
    fn check_online(&mut self, ask: &online::Ask, list: Entity<ItemList>, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(views) = self.views() {
            OnlineDialog::open(&views.online.clone(), ask.clone(), list, window, cx);
        }
    }

    /// Says what a trial does. The user decides whether to run it.
    fn try_out(&mut self, ask: &trial::Try, pane: Entity<ReportPane>, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(views) = self.views() {
            TrialDialog::open(&views.trial.clone(), ask.clone(), pane, window, cx);
        }
    }

    /// Also without an engine.
    fn about(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        about::open(&self.icon, self.views().map(|views| views.about.clone()), &self.paths, window, cx);
    }

    fn pick_folders(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        use gpui_kit::component::WindowExt as _;
        if let Some(views) = self.views()
            && !window.has_active_dialog(cx)
        {
            FolderDialog::open(&views.dialog.clone(), window, cx);
        }
    }

    /// Shows what is in these folders. The user decides whether to scan them.
    fn ask_about(&mut self, paths: &[PathBuf], window: &mut Window, cx: &mut Context<Self>) {
        if let Some(views) = self.views() {
            views.dialog.clone().update(cx, |dialog, cx| dialog.add(paths, cx));
            self.pick_folders(window, cx);
        }
    }

    fn check_again(&mut self, cx: &mut Context<Self>) {
        if let Some(views) = self.views() {
            views.installed.clone().update(cx, |installed, cx| installed.check(cx));
            self.show(View::Installed, cx);
        }
    }

    fn find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(scan) = self.views().and_then(|views| views.scan(self.view, cx)) else { return };
        let search = scan.read(cx).list().read(cx).search().clone();
        search.update(cx, |search, cx| search.focus(window, cx));
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        let entry = |id: SharedString, label: SharedString| {
            Button::new(id).ghost().w_full().accessibility_label(label.clone()).child(div().w_full().child(label))
        };
        let unseen = self.views().map_or(0, |views| views.activity.read(cx).unseen());
        let is_news = unseen > 0 && self.view != View::Activity;
        let activity: SharedString =
            if is_news { format!("Activity · {unseen} new").into() } else { "Activity".into() };
        let name = h_flex()
            .gap_2()
            .pb_4()
            .child(img(self.icon.clone()).size(px(30.)))
            .child(div().font_weight(FontWeight::BOLD).child("Skillscanner"));
        v_flex()
            .w(px(168.))
            .h_full()
            .flex_none()
            .p_3()
            .gap_1()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(name)
            .children(View::ALL.map(|(view, label)| {
                let name = if view == View::Activity { activity.clone() } else { label.into() };
                entry(format!("view-{label}").into(), name)
                    .selected(self.view == view)
                    .on_click(cx.listener(move |this, _, _, cx| this.show(view, cx)))
            }))
            .child(div().flex_1())
            .child(
                Button::new("about")
                    .ghost()
                    .w_full()
                    .accessibility_label("About Skillscanner")
                    .tooltip("About Skillscanner")
                    .child(ui::note(format!("Version {}", about::VERSION), cx).w_full().text_xs())
                    .on_click(cx.listener(|this, _, window, cx| this.about(window, cx))),
            )
            .child(entry("theme".into(), "Switch theme".into()).on_click(|_, window, cx| {
                let next = if cx.theme().is_dark() { ThemeMode::Light } else { ThemeMode::Dark };
                Theme::change(next, Some(window), cx);
            }))
    }
}

impl Views {
    fn new(engine: &Shared, paths: &Paths, window: &mut Window, cx: &mut Context<MainWindow>) -> Self {
        let capabilities = engine.capabilities();
        let about = about::of_engine(&capabilities);
        let rules = Rc::new(capabilities.rules);
        let (e, r, p) = (|| engine.clone(), || rules.clone(), || paths.clone());
        let installed = cx.new(|cx| Installed::new(e(), r(), p(), window, cx));
        let remote = cx.new(|cx| Remote::new(e(), r(), p(), window, cx));
        let folders = cx.new(|cx| Folders::new(e(), r(), p(), window, cx));
        let compare = cx.new(|cx| Compare::new(e(), p(), window, cx));
        let activity = cx.new(|cx| Activity::new(e(), p(), cx));
        let dialog = cx.new(|_| FolderDialog::new(e(), p()));
        let actions = cx.new(|cx| ActionDialog::new(e(), p(), window, cx));
        let online = cx.new(|_| OnlineDialog::new(e(), p()));
        let trial = cx.new(|cx| TrialDialog::new(e(), p(), window, cx));
        let mut events = vec![
            cx.subscribe_in(&installed, window, |this, _, _: &PickFolders, window, cx| this.pick_folders(window, cx)),
            cx.subscribe_in(&folders, window, |this, _, _: &PickFolders, window, cx| this.pick_folders(window, cx)),
            cx.subscribe(&compare, |this, _, _: &PickItem, cx| this.show(View::Installed, cx)),
            cx.subscribe(&dialog, |this, _, picked: &ScanFolders, cx| {
                if let Some(views) = this.views() {
                    views.folders.clone().update(cx, |folders, cx| folders.check(picked.0.clone(), cx));
                    this.show(View::Folders, cx);
                }
            }),
            cx.subscribe(&dialog, |this, _, _: &FolderIncluded, cx| {
                if let Some(views) = this.views() {
                    views.installed.clone().update(cx, |installed, cx| installed.check(cx));
                }
            }),
            cx.subscribe(&activity, |this, _, noticed: &Noticed, cx| {
                if let Some(views) = this.views() {
                    let change = noticed.0.clone();
                    views.installed.clone().update(cx, |installed, cx| installed.notice(change, cx));
                }
                cx.notify();
            }),
            cx.subscribe(&activity, |this, _, _: &CheckInstalled, cx| this.check_again(cx)),
            cx.subscribe_in(&activity, window, |this, _, ask: &Ask, window, cx| this.ask(ask.0.clone(), window, cx)),
            cx.subscribe(&actions, |this, _, _: &Done, cx| {
                if let Some(views) = this.views() {
                    let (installed, activity) = (views.installed.clone(), views.activity.clone());
                    installed.update(cx, |installed, cx| installed.check(cx));
                    activity.update(cx, |activity, cx| activity.done(cx));
                }
            }),
        ];
        let scans =
            [installed.read(cx).scan().clone(), remote.read(cx).scan().clone(), folders.read(cx).scan().clone()];
        for scan in scans {
            let list = scan.read(cx).list().clone();
            let pane = list.read(cx).pane().clone();
            events.push(cx.subscribe_in(&list, window, |this, _, event: &CheckRemote, window, cx| {
                if let Some(views) = this.views() {
                    views.remote.clone().update(cx, |remote, cx| remote.fill(&event.0, window, cx));
                    this.show(View::Remote, cx);
                }
            }));
            let (one, all, tried) = (list.clone(), list.clone(), list.clone());
            events.push(cx.subscribe_in(&pane, window, move |this, _, ask: &online::Ask, window, cx| {
                this.check_online(ask, one.clone(), window, cx);
            }));
            events.push(cx.subscribe_in(&pane, window, |this, pane, ask: &trial::Try, window, cx| {
                this.try_out(ask, pane.clone(), window, cx);
            }));
            events.push(cx.subscribe(&pane, move |_, _, changed: &report::Changed, cx| {
                let ids: Vec<_> = changed.report.items.iter().map(|row| row.item.id.clone()).collect();
                tried.update(cx, |list, cx| list.update_report(&changed.base, changed.report.clone(), &ids, cx));
            }));
            events.push(cx.subscribe_in(&list, window, move |this, _, ask: &online::Ask, window, cx| {
                this.check_online(ask, all.clone(), window, cx);
            }));
            events.push(cx.subscribe_in(&pane, window, move |this, _, act: &report::Act, window, cx| {
                let Some(first) = act.1.first() else { return };
                let (source, checks) = (scan.read(cx).source_of(first, cx), scan.read(cx).online_checks_of(first, cx));
                if let Some(start) = Start::new(act.0, &act.1, source, checks) {
                    this.ask(start, window, cx);
                }
            }));
            events.push(cx.subscribe_in(&pane, window, |this, _, event: &report::Compare, window, cx| {
                if let Some(views) = this.views() {
                    views.compare.clone().update(cx, |compare, cx| compare.show(event.0.clone(), window, cx));
                    this.show(View::Compare, cx);
                }
            }));
        }
        Self { about, installed, remote, folders, compare, activity, dialog, actions, online, trial, _events: events }
    }

    fn scan(&self, view: View, cx: &App) -> Option<Entity<Scan>> {
        match view {
            View::Installed => Some(self.installed.read(cx).scan().clone()),
            View::Remote => Some(self.remote.read(cx).scan().clone()),
            View::Folders => Some(self.folders.read(cx).scan().clone()),
            View::Compare | View::Activity => None,
        }
    }
}

impl Render for MainWindow {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body = match &self.state {
            State::Starting(_) => {
                h_flex().gap_2().child(Spinner::new()).child(ui::note("Starting…", cx)).into_any_element()
            }
            State::Failed(error) => {
                let again = Button::new("again").on_click(cx.listener(|this, _, window, cx| this.start(window, cx)));
                failure(error.clone(), again, cx).into_any_element()
            }
            State::Ready(views) => match self.view {
                View::Installed => views.installed.clone().into_any_element(),
                View::Remote => views.remote.clone().into_any_element(),
                View::Folders => views.folders.clone().into_any_element(),
                View::Compare => views.compare.clone().into_any_element(),
                View::Activity => views.activity.clone().into_any_element(),
            },
        };
        h_flex()
            .id("window")
            .size_full()
            .items_start()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| this.ask_about(paths.paths(), window, cx)))
            .child(self.sidebar(cx))
            .child(div().flex_1().min_w_0().h_full().p_5().child(body))
    }
}
