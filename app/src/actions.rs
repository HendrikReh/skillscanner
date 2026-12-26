//! The dialog in which the user agrees to a change. Nothing is changed without it.

use gpui_kit::{
    component::{
        Disableable as _, WindowExt as _,
        button::{Button, ButtonVariants as _},
        h_flex,
        input::{Input, InputEvent, InputState},
        radio::{Radio, RadioGroup},
        scroll::ScrollableElement as _,
        spinner::Spinner,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{
    Action, ActionKind, ActionPlan, ActionRequest, ActionState, Agent, Error, EventKind, Item, ItemReport, JobId,
    OnlineCheck, Severity, Source, Step, StepKind, visible,
};

use crate::{
    engine::{self, Running, Shared},
    model::Paths,
    report::sentence,
    ui,
};

pub struct ActionDialog {
    engine: Shared,
    paths: Paths,
    /// What the user has asked for.
    start: Option<Start>,
    stage: Option<Stage>,
    /// Why the user approves an item.
    reason: Entity<InputState>,
    _events: Subscription,
}

#[derive(Clone)]
pub enum Start {
    /// Nothing is left to ask before the plan.
    Plan {
        title: String,
        request: ActionRequest,
    },
    Install {
        name: String,
        source: Source,
        item: String,
        agents: Vec<Agent>,
        online: Vec<OnlineCheck>,
    },
    Approve {
        name: String,
        item: String,
        online: Vec<OnlineCheck>,
    },
}

enum Stage {
    Agent { source: Source, item: String, agents: Vec<Agent>, chosen: usize, online: Vec<OnlineCheck> },
    Reason { item: String, online: Vec<OnlineCheck> },
    Planning { step: SharedString, _running: Running },
    Plan { job: JobId, plan: Box<ActionPlan> },
    Working,
    Done(Box<Action>),
    Failed(SharedString),
}

/// Something is different on the disk now.
pub struct Done;

impl EventEmitter<Done> for ActionDialog {}

impl Start {
    /// `items`: the same folder, as seen by each agent. `source`: where they come from, if they are
    /// not installed. `online`: what they were checked with.
    pub fn new(kind: ActionKind, items: &[Item], source: Option<Source>, online: Vec<OnlineCheck>) -> Option<Self> {
        let first = items.first()?;
        let name = first.name.clone();
        let ids = || items.iter().map(|item| item.id.clone()).collect();
        Some(match kind {
            ActionKind::Quarantine => {
                let request = ActionRequest::Quarantine { items: ids() };
                Self::Plan { title: format!("Quarantine {}", visible(&name)), request }
            }
            ActionKind::Disable => {
                let request = ActionRequest::Disable { items: ids() };
                Self::Plan { title: format!("Switch off {}", visible(&name)), request }
            }
            ActionKind::Approve => Self::Approve { name, item: first.id.clone(), online },
            ActionKind::Install => {
                let (source, item, agents) = (source?, first.id.clone(), first.install_for.clone());
                Self::Install { name, source, item, agents, online }
            }
            ActionKind::Guard | ActionKind::Undo | ActionKind::Purge => return None,
        })
    }

    pub fn purge(action: &Action) -> Self {
        let title = format!("Delete quarantine {} permanently?", action.id.0);
        Self::Plan { title, request: ActionRequest::Purge { action: action.id } }
    }

    pub fn undo(action: &Action) -> Self {
        let title = format!("Undo: {} was {}", visible(&action.name), action.kind.past());
        Self::Plan { title, request: ActionRequest::Undo { action: action.id } }
    }

    fn title(&self) -> String {
        match self {
            Self::Plan { title, .. } => title.clone(),
            Self::Install { name, .. } => format!("Install {}", visible(name)),
            Self::Approve { name, .. } => format!("Approve {}", visible(name)),
        }
    }
}

impl ActionDialog {
    pub fn new(engine: Shared, paths: Paths, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let reason = cx.new(|cx| InputState::new(window, cx).placeholder("For example: I wrote it myself"));
        let events = cx.subscribe(&reason, |this, _, event, cx| match event {
            InputEvent::PressEnter { .. } => {
                if matches!(this.stage, Some(Stage::Reason { .. })) {
                    this.go_on(cx);
                }
            }
            InputEvent::Change => cx.notify(),
            _ => {}
        });
        Self { engine, paths, start: None, stage: None, reason, _events: events }
    }

    pub fn open(this: &Entity<Self>, start: Start, window: &mut Window, cx: &mut App) {
        if window.has_active_dialog(cx) {
            return;
        }
        let is_open = this.update(cx, |this, cx| {
            // An earlier change must come to its end first.
            let is_free = !matches!(this.stage, Some(Stage::Working));
            if is_free {
                this.reason.update(cx, |reason, cx| reason.set_value("", window, cx));
                this.start = Some(start);
                this.begin(cx);
            }
            is_free
        });
        if !is_open {
            return;
        }
        let content = this.clone();
        window.open_dialog(cx, move |dialog, _, cx| {
            let view = content.read(cx);
            let title = view.start.as_ref().map(Start::title).unwrap_or_default();
            let is_free = !matches!(view.stage, Some(Stage::Working));
            let closed = content.clone();
            dialog
                .title(title)
                .w(px(640.))
                .keyboard(is_free)
                .close_button(is_free)
                .overlay_closable(false)
                // The Enter key would close it. In the text field, it goes on; see `new`.
                .on_ok(|_, _, _| false)
                .on_close(move |_, _, cx| closed.update(cx, |this, _| this.stop()))
                .child(content.clone())
        });
    }

    #[cfg(test)]
    pub fn say(&mut self, text: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        self.reason.update(cx, |reason, cx| reason.set_value(text, window, cx));
    }

    /// Asks what is still missing, or plans at once.
    fn begin(&mut self, cx: &mut Context<Self>) {
        match self.start.clone() {
            None => {}
            Some(Start::Plan { request, .. }) => self.plan(request, cx),
            Some(Start::Install { source, item, agents, online, .. }) => {
                if let [agent] = agents[..] {
                    self.plan(ActionRequest::Install { source, item: Some(item), agent, online }, cx);
                } else {
                    self.stage = Some(Stage::Agent { source, item, agents, chosen: 0, online });
                }
            }
            Some(Start::Approve { item, online, .. }) => self.stage = Some(Stage::Reason { item, online }),
        }
        cx.notify();
    }

    /// The user has answered the question of this stage.
    fn go_on(&mut self, cx: &mut Context<Self>) {
        match &self.stage {
            Some(Stage::Agent { source, item, agents, chosen, online }) => {
                if let Some(agent) = agents.get(*chosen).copied() {
                    let (source, item, online) = (source.clone(), Some(item.clone()), online.clone());
                    let request = ActionRequest::Install { source, item, agent, online };
                    self.plan(request, cx);
                }
            }
            Some(Stage::Reason { item, online }) => {
                let reason = self.reason.read(cx).value().trim().to_owned();
                if !reason.is_empty() {
                    let (item, online) = (item.clone(), online.clone());
                    self.plan(ActionRequest::Approve { item, reason, online }, cx);
                }
            }
            Some(Stage::Plan { job, plan }) if plan.refusal.is_none() => {
                let job = *job;
                self.stage = Some(Stage::Working);
                // Nothing stops it, because half of a change would be worse than all of it.
                engine::call(
                    &self.engine,
                    cx,
                    move |engine| engine.apply(job),
                    |this, result, cx| {
                        this.stage = Some(match result {
                            Ok(action) => Stage::Done(Box::new(action)),
                            Err(error) => failed(&error),
                        });
                        // Even a failed one can have found that something is different.
                        cx.emit(Done);
                    },
                )
                .detach();
            }
            _ => {}
        }
        cx.notify();
    }

    fn plan(&mut self, request: ActionRequest, cx: &mut Context<Self>) {
        let running = Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_action(request),
            |engine, job| engine.plan(job).map(|plan| (job, plan)),
            |this: &mut Self, events, _| {
                let Some(Stage::Planning { step, .. }) = &mut this.stage else { return };
                for event in events {
                    match event {
                        EventKind::Fetching { url } => *step = format!("Reading {}…", visible(&url)).into(),
                        EventKind::Started { .. } => *step = "Checking the files…".into(),
                        _ => {}
                    }
                }
            },
            |this, result, _| {
                this.stage = Some(match result {
                    Ok((job, plan)) => Stage::Plan { job, plan: Box::new(plan) },
                    Err(error) => failed(&error),
                });
            },
        );
        self.stage = Some(Stage::Planning { step: "Working out what will change…".into(), _running: running });
        cx.notify();
    }

    /// Nobody waits for the plan any more.
    fn stop(&mut self) {
        if matches!(self.stage, Some(Stage::Planning { .. })) {
            self.stage = None;
        }
    }

    fn steps(&self, plan: &ActionPlan, cx: &App) -> Div {
        let step = |step: &Step| {
            let label = ui::note(step.kind.label(), cx).w(px(120.)).flex_none();
            let path = div().flex_1().min_w_0().text_sm().child(self.paths.short(&step.path));
            v_flex().gap_1().child(h_flex().items_start().gap_2().child(label).child(path)).when(
                !step.detail.is_empty(),
                |this| match step.kind {
                    StepKind::Edit => this.child(ui::patch(&step.detail, 60, cx)),
                    _ => this.child(ui::note(visible(&step.detail), cx).pl(px(128.))),
                },
            )
        };
        ui::panel(cx).child(ui::section("What will change")).children(plan.steps.iter().map(step))
    }

    fn findings(report: &ItemReport, cx: &App) -> Div {
        const MOST: usize = 10;
        let mut serious: Vec<_> = report.findings.iter().filter(|f| f.severity > Severity::Info).collect();
        serious.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
        let more = serious.len().saturating_sub(MOST);
        ui::panel(cx)
            .child(
                h_flex()
                    .gap_2()
                    .child(ui::decision_tag(report.decision, cx))
                    .child(div().flex_1().min_w_0().text_sm().child(sentence(report.decision.meaning()))),
            )
            .when(!report.lookups.is_empty(), |this| {
                this.child(crate::report::ReportPane::lookups(&report.lookups, cx))
            })
            .children(serious.iter().take(MOST).map(|finding| ui::note(format!("• {}", visible(&finding.title)), cx)))
            .when(more > 0, |this| this.child(ui::note(format!("+ {more} more"), cx)))
    }

    fn body(&self, stage: &Stage, cx: &mut Context<Self>) -> Div {
        let waiting = |text: SharedString, cx: &App| h_flex().gap_2().child(Spinner::new()).child(ui::note(text, cx));
        match stage {
            Stage::Agent { agents, chosen, .. } => {
                let choice = RadioGroup::vertical("agent")
                    .children(agents.iter().enumerate().map(|(index, agent)| Radio::new(index).label(agent.label())))
                    .selected_index(Some(*chosen))
                    .on_change(cx.listener(|this, index: &usize, _, cx| {
                        if let Some(Stage::Agent { chosen, .. }) = &mut this.stage {
                            *chosen = *index;
                            cx.notify();
                        }
                    }));
                v_flex().gap_2().child(ui::note("Which agent should be able to use it?", cx)).child(choice)
            }
            Stage::Reason { .. } => {
                let text = "Say why you accept what was found. You will see the reason in later reports. It counts \
                            only for the present content.";
                let input = Input::new(&self.reason).aria_label("Why you approve it");
                v_flex().gap_2().child(ui::note(text, cx)).child(input)
            }
            Stage::Planning { step, .. } => waiting(step.clone(), cx),
            Stage::Working => waiting("Changing it now…".into(), cx),
            Stage::Plan { plan, .. } => {
                let notes = plan.notes.iter().map(|note| ui::note(self.paths.in_text(note), cx));
                let refusal = plan.refusal.as_ref().map(|refusal| ui::error(self.paths.in_text(refusal), cx));
                v_flex()
                    .gap_3()
                    .when(plan.kind == ActionKind::Purge, |this| {
                        this.child(ui::warning(format!("Delete {} from quarantine forever?", visible(&plan.name)), cx))
                    })
                    .children(refusal)
                    .children(plan.report.as_ref().map(|report| Self::findings(report, cx)))
                    // Before the steps, because these can be long.
                    .child(v_flex().gap_1().children(notes))
                    .when(plan.refusal.is_none(), |this| this.child(self.steps(plan, cx)))
            }
            Stage::Done(action) => {
                let (name, past) = (visible(&action.name), action.kind.past());
                let is_undone = action.state == ActionState::Undone;
                let text = if is_undone {
                    format!("✓ {name} is no longer {past}.")
                } else {
                    format!("✓ {name} is {past}.")
                };
                v_flex()
                    .gap_1()
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(text))
                    .when(!is_undone && action.kind != ActionKind::Purge, |this| {
                        this.child(ui::note("You can undo this under Activity.", cx))
                    })
            }
            Stage::Failed(error) => v_flex().child(ui::error(self.paths.in_text(error), cx)),
        }
    }

    fn buttons(&self, stage: &Stage, cx: &mut Context<Self>) -> Div {
        let close = |label: &'static str, cx: &mut Context<Self>| {
            Button::new("close-action").outline().label(label).on_click(cx.listener(|this, _, window, cx| {
                this.stop();
                window.close_dialog(cx);
            }))
        };
        let next = |label: &'static str, cx: &mut Context<Self>| {
            Button::new("go-on").primary().label(label).on_click(cx.listener(|this, _, _, cx| this.go_on(cx)))
        };
        let buttons = h_flex().justify_end().gap_2();
        match stage {
            Stage::Agent { .. } => buttons.child(close("Cancel", cx)).child(next("Continue", cx)),
            Stage::Reason { .. } => {
                let is_empty = self.reason.read(cx).value().trim().is_empty();
                buttons.child(close("Cancel", cx)).child(next("Continue", cx).disabled(is_empty))
            }
            Stage::Planning { .. } => buttons.child(close("Cancel", cx)),
            Stage::Plan { plan, .. } if plan.refusal.is_some() => buttons.child(close("Close", cx)),
            Stage::Plan { plan, .. } => {
                let label = match plan.kind {
                    ActionKind::Quarantine => "Quarantine",
                    ActionKind::Disable => "Switch off",
                    ActionKind::Approve => "Approve",
                    ActionKind::Install => "Install",
                    ActionKind::Guard => "Set it up",
                    ActionKind::Undo => "Undo",
                    ActionKind::Purge => {
                        let delete = Button::new("confirm-purge")
                            .danger()
                            .label("Delete permanently")
                            .on_click(cx.listener(|this, _, _, cx| this.go_on(cx)));
                        return buttons.child(close("Cancel", cx)).child(delete);
                    }
                };
                buttons.child(close("Cancel", cx)).child(next(label, cx))
            }
            Stage::Working => buttons,
            Stage::Done(_) => buttons.child(close("Close", cx)),
            Stage::Failed(_) => {
                let again = Button::new("plan-again").outline().label("Try again");
                buttons.child(close("Close", cx)).child(again.on_click(cx.listener(|this, _, _, cx| this.begin(cx))))
            }
        }
    }
}

fn failed(error: &Error) -> Stage {
    Stage::Failed(visible(&error.to_string()).into())
}

impl Render for ActionDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(stage) = &self.stage else { return v_flex() };
        let (body, buttons) = (self.body(stage, cx), self.buttons(stage, cx));
        v_flex()
            .gap_3()
            .child(div().id("action").max_h(px(440.)).overflow_y_scrollbar().child(body.pr_3()))
            .child(buttons)
    }
}
