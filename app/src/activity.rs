//! What was changed: by the user, and by anyone else.

use std::{
    env,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use gpui_kit::{
    component::{Sizable as _, button::Button, h_flex, scroll::ScrollableElement as _, v_flex},
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{
    Action, ActionKind, ActionRequest, ActionState, Agent, EventKind, History, ItemChange, ItemChangeKind, ago, visible,
};

use crate::{
    actions::Start,
    engine::{self, Shared},
    model::{Paths, agent_label, count},
    ui,
    views::heading,
};

const MOST: usize = 100;
/// Seconds until the watch has noticed a change for sure.
const OWN_TIME: u64 = 8;

pub struct Activity {
    engine: Shared,
    paths: Paths,
    history: History,
    history_limit: usize,
    error: Option<SharedString>,
    /// Since the app was started, with the time. The latest is the last one.
    noticed: Vec<(u64, ItemChange)>,
    /// The user has not looked at so many of them.
    unseen: usize,
    /// When the user changed something here. The watch notices that, too, but it is no news.
    own: u64,
    /// How many items are watched.
    watching: Option<usize>,
    watch_error: Option<SharedString>,
    #[cfg(target_os = "macos")]
    monitor: Option<crate::background::Monitor>,
    #[cfg(target_os = "macos")]
    menu_failed: bool,
    _watch: Task<()>,
    _load: Option<Task<()>>,
}

/// An installed item is different.
pub struct Noticed(pub ItemChange);
/// The user wants to change something.
pub struct Ask(pub Start);
/// The user wants to scan again.
pub struct CheckInstalled;

impl EventEmitter<Noticed> for Activity {}
impl EventEmitter<Ask> for Activity {}
impl EventEmitter<CheckInstalled> for Activity {}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Claude Code persists the executable path and refuses skills if it goes
/// missing. Finder can run a download from a temporary AppTranslocation path.
fn stable_hook_path(program: &Path, home: &Path) -> bool {
    let relative = Path::new("Skillscanner.app/Contents/MacOS/skillscanner-app");
    if program.parent().is_some_and(|p| p.ends_with("Contents/MacOS")) {
        return program == Path::new("/Applications").join(relative)
            || program == home.join("Applications").join(relative);
    }
    // Preserve the existing standalone cargo install workflow.
    !program.components().any(|c| c.as_os_str() == "AppTranslocation")
}

impl Activity {
    pub fn new(engine: Shared, paths: Paths, cx: &mut Context<Self>) -> Self {
        let watch = engine::watch(&engine, cx, |this: &mut Self, news, cx| {
            #[cfg(target_os = "macos")]
            let before = this.unseen;
            this.watch_error = None;
            match news {
                Ok(events) => events.into_iter().for_each(|event| this.notice(event, cx)),
                Err(error) => {
                    this.watching = None;
                    this.watch_error = Some(visible(&error.to_string()).into());
                }
            }
            #[cfg(target_os = "macos")]
            this.update_menu(this.unseen > before);
        });
        let mut this = Self {
            engine,
            paths,
            history: History::default(),
            history_limit: MOST,
            error: None,
            noticed: Vec::new(),
            unseen: 0,
            own: 0,
            watching: None,
            watch_error: None,
            #[cfg(target_os = "macos")]
            monitor: None,
            #[cfg(target_os = "macos")]
            menu_failed: false,
            _watch: watch,
            _load: None,
        };
        this.load(cx);
        this
    }

    fn notice(&mut self, event: EventKind, cx: &mut Context<Self>) {
        match event {
            EventKind::Watching { items } => self.watching = Some(items),
            EventKind::Finished => self.watching = None,
            EventKind::Changed(change) => {
                self.watching = self.watching.map(|items| match change.kind {
                    ItemChangeKind::New => items + 1,
                    ItemChangeKind::Changed => items,
                    ItemChangeKind::Gone => items.saturating_sub(1),
                });
                self.noticed.push((now(), (*change).clone()));
                if self.noticed.len() > MOST {
                    self.noticed.remove(0);
                }
                self.unseen += usize::from(now().saturating_sub(self.own) > OWN_TIME);
                cx.emit(Noticed(*change));
            }
            _ => {}
        }
    }

    /// Reads what was done. The command-line tool can have done something, too.
    pub fn load(&mut self, cx: &mut Context<Self>) {
        self._load = Some(engine::call(
            &self.engine,
            cx,
            |engine| engine.history(),
            |this, result, _| {
                this.error = None;
                match result {
                    Ok(history) => this.history = history,
                    Err(error) => this.error = Some(visible(&error.to_string()).into()),
                }
            },
        ));
    }

    #[cfg(test)]
    pub fn is_watching(&self) -> bool {
        self.watching.is_some()
    }

    /// The user has changed something here.
    pub fn done(&mut self, cx: &mut Context<Self>) {
        self.own = now();
        self.load(cx);
    }

    pub fn unseen(&self) -> usize {
        self.unseen
    }

    pub fn mark_seen(&mut self) {
        self.unseen = 0;
        #[cfg(target_os = "macos")]
        self.update_menu(false);
    }

    #[cfg(target_os = "macos")]
    fn update_menu(&mut self, changed: bool) {
        if let Some(monitor) = &mut self.monitor {
            monitor.update(self.watching.is_some(), self.unseen, changed, std::time::Instant::now());
        }
    }

    pub fn hide_if_watching(&self, _cx: &App) -> bool {
        #[cfg(target_os = "macos")]
        if let Some(monitor) = &self.monitor {
            monitor.hide(_cx);
            return true;
        }
        false
    }

    #[cfg(all(test, target_os = "macos"))]
    pub fn alerts(&self) -> Option<usize> {
        self.monitor.as_ref().map(crate::background::Monitor::alerts)
    }

    #[cfg(target_os = "macos")]
    fn background(&self, cx: &mut Context<Self>) -> Div {
        let (id, label, detail) = if let Some(monitor) = &self.monitor {
            (
                "stop-background",
                "Watch only while open",
                format!(
                    "Closing the window keeps the watch in the menu bar. Choose Show Activity to return or Quit Skillscanner to stop. {}",
                    monitor.guidance()
                ),
            )
        } else {
            (
                "start-background",
                "Keep watching in menu bar",
                "Keep watching when you close the window and get alerts for changes. Quitting ends the watch.".into(),
            )
        };
        let toggle = Button::new(id).small().outline().label(label).on_click(cx.listener(|this, _, _, cx| {
            if this.monitor.take().is_none() {
                this.monitor = crate::background::Monitor::start();
                this.menu_failed = this.monitor.is_none();
                this.update_menu(false);
            }
            cx.notify();
        }));
        v_flex().gap_1().child(h_flex().child(toggle)).child(ui::note(detail, cx)).when(self.menu_failed, |this| {
            this.child(ui::warning("Could not add the menu bar item. Keep the window open to watch for changes.", cx))
        })
    }

    fn watch_state(&self, cx: &App) -> Div {
        if let Some(error) = &self.watch_error {
            return ui::warning(format!("Changes are not noticed at the moment. {error}"), cx);
        }
        let text = match self.watching {
            Some(items) => {
                format!("✓ Watching {}.", count(items, "installed item"))
            }
            None => "Looking at the installed items…".into(),
        };
        ui::note(text, cx)
    }

    fn change(&self, now: u64, time: u64, change: &ItemChange, cx: &App) -> Div {
        let ItemChange { kind, item, decision, before, .. } = change;
        let word = match kind {
            ItemChangeKind::New => "New",
            ItemChangeKind::Changed => "Changed",
            ItemChangeKind::Gone => "Gone",
        };
        let mut text = format!("{} · {}", item.kind.label(), agent_label(item.agent));
        if let Some(before) = before.filter(|before| decision.is_some_and(|decision| decision != *before)) {
            text += &format!(" · was “{}” before", before.label());
        }
        text += &format!(" · {}", ago(time, now));
        h_flex()
            .items_start()
            .gap_2()
            .child(ui::note(word, cx).w(px(70.)).flex_none())
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(visible(&item.name)))
                    .child(ui::note(text, cx).text_xs())
                    .child(ui::note(self.paths.short(&item.path), cx).text_xs()),
            )
            .children(decision.map(|decision| ui::decision_tag(decision, cx).text_sm()))
    }

    fn guard(&self, cx: &mut Context<Self>) -> Div {
        let is_on = |action: &&Action| action.kind == ActionKind::Guard && action.state == ActionState::Done;
        let panel = ui::panel(cx).child(ui::section("Ask before Claude Code uses a skill"));
        if self.history.actions.iter().any(|action| is_on(&action)) {
            let text = "✓ You have set this up. To stop it, undo it below.";
            return panel.child(ui::note(text, cx));
        }
        let text = "Claude Code can ask Skillscanner each time before it uses a skill. Skills with strong evidence of \
                    harm are refused, and you are asked about those that you should look at first. This needs Claude \
                    Code 2.1.295 or later.";
        let set_up = Button::new("guard").small().outline().label("Set it up…").on_click(cx.listener(|this, _, _, cx| {
            // Resolve links at click time, before constructing a persistent hook.
            let program = env::current_exe().and_then(|path| path.canonicalize()).ok();
            let home = env::home_dir().and_then(|path| path.canonicalize().ok());
            let Some(program) = program.as_deref()
                .filter(|path| home.as_ref().is_some_and(|home| stable_hook_path(path, home)))
                .and_then(Path::to_str)
            else {
                this.error = Some("Move Skillscanner.app to Applications or ~/Applications, then reopen it before setting up Claude Code.".into());
                cx.notify();
                return;
            };
            let request = ActionRequest::Guard {
                agent: Agent::Claude,
                program: program.to_owned(),
                arguments: vec!["hook".into(), "claude".into()],
            };
            cx.emit(Ask(Start::Plan { title: "Ask before Claude Code uses a skill".into(), request }));
        }));
        panel.child(ui::note(text, cx)).child(h_flex().child(set_up))
    }

    fn action(&self, now: u64, action: &Action, cx: &mut Context<Self>) -> Div {
        let is_undone = action.state == ActionState::Undone;
        let mut text = format!("#{} · {}", action.id.0, action.kind.past());
        if !action.agents.is_empty() {
            let agents: Vec<_> = action.agents.iter().map(|agent| agent.label()).collect();
            text += &format!(" · {}", agents.join(", "));
        }
        text += &format!(" · {}", ago(action.time, now));
        if is_undone {
            text += " · undone";
        }
        let steps = action
            .steps
            .iter()
            .take(MOST)
            .map(|step| ui::note(format!("{}: {}", step.kind.label(), self.paths.short(&step.path)), cx).text_xs());
        let undo = (!is_undone).then(|| {
            let start = Start::undo(action);
            Button::new(("undo", action.id.0))
                .small()
                .outline()
                .label("Undo…")
                .accessibility_label(format!("Undo: {} was {}", visible(&action.name), action.kind.past()))
                .on_click(cx.listener(move |_, _, _, cx| cx.emit(Ask(start.clone()))))
        });
        let purge = (action.kind == ActionKind::Quarantine && action.state == ActionState::Done).then(|| {
            let start = Start::purge(action);
            Button::new(("purge", action.id.0))
                .small()
                .outline()
                .label("Delete permanently…")
                .accessibility_label(format!("Permanently delete {} from quarantine", visible(&action.name)))
                .on_click(cx.listener(move |_, _, _, cx| cx.emit(Ask(start.clone()))))
        });
        let name = div().font_weight(FontWeight::SEMIBOLD).child(visible(&action.name));
        ui::panel(cx)
            .child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(v_flex().flex_1().min_w_0().child(name).child(ui::note(text, cx)).children(steps))
                    .children(undo)
                    .children(purge),
            )
            .when(action.state == ActionState::Unfinished, |this| {
                this.child(ui::warning("This was interrupted. Undo it, and then do it again.", cx))
            })
            .children(action.reason.as_ref().map(|reason| ui::note(format!("Reason: {}", visible(reason)), cx)))
    }
}

impl Render for Activity {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let now = now();
        let noticed: Vec<_> =
            self.noticed.iter().rev().map(|(time, change)| self.change(now, *time, change, cx)).collect();
        let check = Button::new("check-installed")
            .small()
            .outline()
            .label("Check installed items again")
            .on_click(cx.listener(|_, _, _, cx| cx.emit(CheckInstalled)));
        let panel = ui::panel(cx).child(ui::section("Noticed")).child(self.watch_state(cx));
        #[cfg(target_os = "macos")]
        let panel = panel.child(self.background(cx));
        let noticed = panel
            .when(noticed.is_empty(), |this| this.child(ui::note("Nothing is new or different so far.", cx)))
            .when(!noticed.is_empty(), |this| this.children(noticed).child(h_flex().child(check)));
        let more = self.history.actions.len().saturating_sub(self.history_limit);
        let actions = &self.history.actions;
        let actions: Vec<_> =
            actions.iter().take(self.history_limit).map(|action| self.action(now, action, cx)).collect();
        let problems = &self.history.problems;
        let problems = (!problems.is_empty()).then(|| {
            let line = |problem: &skillscanner_api::Problem| {
                ui::warning(format!("{}: {}", self.paths.short(&problem.path), visible(&problem.message)), cx)
            };
            v_flex().gap_2().child(ui::section("Records that cannot be read")).children(problems.iter().map(line))
        });
        let body = v_flex()
            .gap_3()
            .child(heading("Activity", "What has changed, and what you did with Skillscanner.", cx))
            .child(noticed)
            .child(self.guard(cx))
            .child(ui::section("Done by you"))
            .children(self.error.clone().map(|error| ui::error(error, cx)))
            .when(actions.is_empty() && self.error.is_none(), |this| {
                let text = "Nothing so far. You can quarantine, switch off or approve an item in its report, and \
                            install one that you have scanned under Remote or Folders.";
                this.child(ui::note(text, cx))
            })
            .children(actions)
            .when(more > 0, |this| {
                let older = Button::new("older-actions")
                    .small()
                    .outline()
                    .label(format!("Show older actions ({more} remaining)"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.history_limit += MOST;
                        cx.notify();
                    }));
                this.child(h_flex().child(older))
            })
            .children(problems);
        div().id("activity").size_full().overflow_y_scrollbar().child(body.pr_3().pb_4())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn guard_keeps_a_stable_program_across_app_updates() {
        let home = Path::new("/Users/person");
        let binary = "Skillscanner.app/Contents/MacOS/skillscanner-app";
        for root in ["/Applications", "/Users/person/Applications"] {
            assert!(super::stable_hook_path(&Path::new(root).join(binary), home));
        }
        for root in [
            "/Users/person/Downloads",
            "/private/tmp",
            "/Volumes/Skillscanner",
            "/private/var/folders/x/AppTranslocation/UUID/d",
            "/Users/someone/Applications",
        ] {
            assert!(!super::stable_hook_path(&Path::new(root).join(binary), home));
        }
        assert!(!super::stable_hook_path(
            Path::new("/Applications/Skillscanner 2.app/Contents/MacOS/skillscanner-app"),
            home
        ));
        assert!(super::stable_hook_path(&home.join(".cargo/bin/skillscanner-app"), home));
    }
}
