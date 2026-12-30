//! The dialog for checks that send something to a server. The user picks each of them, every time.

use std::sync::{Arc, Weak};

use gpui_kit::{
    component::{
        Disableable as _, WindowExt as _,
        button::{Button, ButtonVariants as _},
        checkbox::Checkbox,
        h_flex,
        spinner::Spinner,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{Error, EventKind, OnlineCheck, Report, ScanRequest, visible};

use crate::{
    engine::{Running, Shared},
    items::ItemList,
    model::Paths,
    ui,
};

/// What to check online.
#[derive(Clone)]
pub struct Ask {
    pub name: String,
    /// The checks in it do not matter, because nobody has picked them yet.
    pub request: ScanRequest,
}

pub struct OnlineDialog {
    engine: Shared,
    paths: Paths,
    asked: Option<(Ask, Entity<ItemList>, Weak<Report>)>,
    picked: Vec<OnlineCheck>,
    running: Option<Running>,
    step: SharedString,
    error: Option<SharedString>,
}

impl OnlineDialog {
    pub fn new(engine: Shared, paths: Paths) -> Self {
        Self {
            engine,
            paths,
            asked: None,
            picked: Vec::new(),
            running: None,
            step: SharedString::default(),
            error: None,
        }
    }

    /// `list`: gets the new reports.
    pub fn open(this: &Entity<Self>, ask: Ask, list: Entity<ItemList>, window: &mut Window, cx: &mut App) {
        if window.has_active_dialog(cx) {
            return;
        }
        let Some(base) = list.read(cx).report() else { return };
        let title = format!("Check {} online", visible(&ask.name));
        this.update(cx, |this, _| {
            // An earlier choice was about something else.
            (this.picked, this.running, this.error) = (Vec::new(), None, None);
            this.asked = Some((ask, list, Arc::downgrade(&base)));
        });
        let content = this.clone();
        window.open_dialog(cx, move |dialog, _, _| {
            let closed = content.clone();
            dialog
                .title(title.clone())
                .w(px(640.))
                .overlay_closable(false)
                // The Enter key would close it.
                .on_ok(|_, _, _| false)
                .on_close(move |_, _, cx| closed.update(cx, |this, _| this.running = None))
                .child(content.clone())
        });
    }

    #[cfg(test)]
    pub fn error(&self) -> Option<&SharedString> {
        self.error.as_ref()
    }

    fn pick(&mut self, check: OnlineCheck, is_on: bool) {
        self.picked.retain(|picked| *picked != check);
        if is_on {
            self.picked.push(check);
        }
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((ask, list, snapshot)) = self.asked.clone().filter(|_| !self.picked.is_empty()) else { return };
        let Some(base) = list.read(cx).report().filter(|r| snapshot.ptr_eq(&Arc::downgrade(r))) else {
            self.error = Some("The scan changed. Choose the items again.".into());
            cx.notify();
            return;
        };
        let request = ScanRequest { online: self.picked.clone(), ..ask.request };
        let ids = request.source.requested_ids(&request.items).to_vec();
        let window = window.window_handle();
        self.error = None;
        self.step = "Reading the files…".into();
        self.running = Some(Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_scan(request),
            |engine, job| engine.report(job),
            |this: &mut Self, events, _| {
                if events.iter().any(|event| matches!(event, EventKind::ItemStarted { .. })) {
                    this.step = match this.picked.contains(&OnlineCheck::Ai) {
                        true => "Waiting for the answers. The AI can take a few minutes…".into(),
                        false => "Waiting for the answers…".into(),
                    };
                }
            },
            move |this, result: Result<Report, Error>, cx| {
                this.running = None;
                match result {
                    Ok(report) => {
                        list.update(cx, |list, cx| list.update_report(&base, report, &ids, cx));
                        // Not now, because closing it comes back to this dialog.
                        cx.defer(move |cx| {
                            let _ = window.update(cx, |_, window, cx| window.close_dialog(cx));
                        });
                    }
                    Err(error) => this.error = Some(this.paths.in_text(&error.to_string()).into()),
                }
            },
        ));
        cx.notify();
    }
}

impl Render for OnlineDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_running = self.running.is_some();
        let choice = |check: OnlineCheck, cx: &mut Context<Self>| {
            let (id, label) = match check {
                OnlineCheck::Packages => ("online-packages", "Look its packages up in a list of known weaknesses"),
                OnlineCheck::Ai => ("online-ai", "Let an AI read it, for a second opinion"),
            };
            let pick = cx.listener(move |this, is_on: &bool, _, cx| {
                this.pick(check, *is_on);
                cx.notify();
            });
            let is_on = self.picked.contains(&check);
            let button = Checkbox::new(id).label(label).checked(is_on).disabled(is_running).on_click(pick);
            v_flex().gap_1().child(button).child(ui::note(check.sends(), cx).pl(px(24.)))
        };
        let choices = OnlineCheck::ALL.map(|check| choice(check, cx));
        let cancel =
            Button::new("close-online").outline().label("Cancel").on_click(cx.listener(|this, _, window, cx| {
                if let Some(running) = &this.running {
                    running.stop();
                } else {
                    window.close_dialog(cx);
                }
            }));
        let start = Button::new("start-online")
            .primary()
            .label("Check")
            .disabled(is_running || self.picked.is_empty())
            .on_click(cx.listener(|this, _, window, cx| this.start(window, cx)));
        let text = "Skillscanner works without the network. These two checks do not, so they send something only \
                    after you tick them here. They can find more, but never make a result better.";
        v_flex()
            .gap_4()
            .child(ui::note(text, cx))
            .children(choices)
            .children(self.error.clone().map(|error| ui::error(error, cx)))
            .when(is_running, |this| {
                this.child(h_flex().gap_2().child(Spinner::new()).child(ui::note(self.step.clone(), cx)))
            })
            .child(h_flex().justify_end().gap_2().child(cancel).child(start))
    }
}
