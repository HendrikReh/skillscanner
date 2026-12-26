//! Trying an item in a virtual machine: the dialog that asks first, and what came out of it.

use gpui_kit::{
    component::{
        Disableable as _, Sizable as _, WindowExt as _,
        button::{Button, ButtonVariants as _},
        h_flex,
        input::{Input, InputState},
        spinner::Spinner,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{
    Act, Benefit, BenefitRequest, BenefitVersion, ComparisonEvents, ComparisonModels, Decision, Error, EventKind, Item,
    ItemKind, Machine, Run, Severity, Trial, TrialRequest, TrialStep, visible,
};

use crate::{
    engine::{Running, Shared, call},
    model::{Paths, count},
    report::{ReportPane, sentence},
    ui,
};

/// Nobody reads more in a window. The command-line tool shows everything.
const MOST_ACTS: usize = 8;
const MOST_LINES: usize = 40;

/// The user wants to try an item. They are the same folder for each of their agents.
#[derive(Clone)]
pub struct Try {
    pub items: Vec<Item>,
    pub decision: Decision,
    pub request: TrialRequest,
    pub version: BenefitVersion,
}

/// What came out of it, for the pane that has asked.
pub enum Tried {
    Trial(Box<Trial>),
    Benefit(Box<Benefit>),
}

pub struct TrialDialog {
    engine: Shared,
    paths: Paths,
    asked: Option<(Try, Entity<ReportPane>)>,
    /// `None` until the engine has said it.
    machine: Option<Result<Machine, SharedString>>,
    task: Entity<InputState>,
    proposal_tokens: u64,
    proposal_events: ComparisonEvents,
    proposal_models: ComparisonModels,
    running: Option<Running>,
    asking: Option<Task<()>>,
    step: SharedString,
    error: Option<SharedString>,
}

impl TrialDialog {
    pub fn new(engine: Shared, paths: Paths, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let task =
            cx.new(|cx| InputState::new(window, cx).placeholder("For example: Write release notes for this project"));
        Self {
            engine,
            paths,
            asked: None,
            proposal_tokens: 0,
            proposal_events: ComparisonEvents::default(),
            proposal_models: ComparisonModels::default(),
            machine: None,
            task,
            running: None,
            asking: None,
            step: SharedString::default(),
            error: None,
        }
    }

    pub fn open(this: &Entity<Self>, ask: Try, pane: Entity<ReportPane>, window: &mut Window, cx: &mut App) {
        if window.has_active_dialog(cx) {
            return;
        }
        let title = format!("Try {} in a virtual machine", visible(&ask.items[0].name));
        this.update(cx, |this, cx| {
            (this.running, this.error, this.machine) = (None, None, None);
            this.proposal_tokens = 0;
            this.proposal_events = ComparisonEvents::default();
            this.proposal_models = ComparisonModels::default();
            this.asked = Some((ask, pane));
            this.task.update(cx, |task, cx| task.set_value("", window, cx));
            this.look(cx);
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
    pub fn machine(&self) -> Option<&Result<Machine, SharedString>> {
        self.machine.as_ref()
    }

    #[cfg(test)]
    pub fn error(&self) -> Option<&SharedString> {
        self.error.as_ref()
    }

    /// Asks whether a trial is possible.
    fn look(&mut self, cx: &mut Context<Self>) {
        let ask = |engine: &dyn skillscanner_api::Engine| engine.machine();
        self.asking = Some(call(&self.engine, cx, ask, |this, machine, _| {
            this.machine = Some(machine.map_err(|error| visible(&error.to_string()).into()));
        }));
    }

    fn failed(&mut self, error: &Error) {
        self.error = Some(self.paths.in_text(&error.to_string()).into());
    }

    fn prepare(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        self.step = "Asking the servers of Debian…".into();
        self.running = Some(Running::new(
            &self.engine,
            cx,
            |engine| engine.start_prepare(),
            |engine, job| match engine.machine()? {
                Machine::Ready => Ok(()),
                // Says why it has failed.
                _ => engine.report(job).map(|_| ()),
            },
            Self::note_progress,
            |this, result, cx| {
                this.running = None;
                if let Err(error) = result {
                    this.failed(&error);
                }
                this.look(cx);
            },
        ));
        cx.notify();
    }

    fn note_progress(&mut self, events: Vec<EventKind>, _: &mut Context<Self>) {
        for event in events {
            match event {
                EventKind::Downloaded { bytes, of } => {
                    self.step = format!("{} of {} MB", bytes / 1_000_000, of / 1_000_000).into();
                }
                EventKind::Fetching { url } => self.step = format!("Reading {}…", visible(&url)).into(),
                EventKind::Trying { step: 0, .. } => self.step = "Starting the virtual machine…".into(),
                EventKind::Trying { step, of, what } => {
                    self.step = format!("{step} of {of}: {}", visible(&what)).into();
                }
                _ => {}
            }
        }
    }

    /// Hands the result to the pane, and closes the dialog.
    fn done(&mut self, tried: Tried, window: AnyWindowHandle, cx: &mut Context<Self>) {
        if let Some((ask, pane)) = self.asked.take() {
            pane.update(cx, |pane, cx| pane.show_tried(&ask, tried, cx));
        }
        // Not now, because closing it comes back to this dialog.
        cx.defer(move |cx| {
            let _ = window.update(cx, |_, window, cx| window.close_dialog(cx));
        });
    }

    fn run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((ask, _)) = &self.asked else { return };
        let (request, window) = (ask.request.clone(), window.window_handle());
        self.error = None;
        self.step = "Reading the files…".into();
        self.running = Some(Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_trial(request),
            |engine, job| engine.trial(job),
            Self::note_progress,
            move |this, result, cx| {
                this.running = None;
                match result {
                    Ok(trial) => this.done(Tried::Trial(Box::new(trial)), window, cx),
                    Err(error) => this.failed(&error),
                }
            },
        ));
        cx.notify();
    }

    /// Without a task, Claude only proposes one.
    fn compare(&mut self, tasks: Vec<String>, window: &mut Window, cx: &mut Context<Self>) {
        let Some((ask, _)) = &self.asked else { return };
        let TrialRequest { source, item } = ask.request.clone();
        let expected = Some(ask.version.clone());
        let window = window.window_handle();
        self.error = None;
        self.step = "Waiting for Claude…".into();
        self.running = Some(Running::new(
            &self.engine,
            cx,
            move |engine| engine.start_benefit(BenefitRequest { source, item, tasks, expected }),
            |engine, job| engine.benefit(job),
            Self::note_progress,
            move |this, result, cx| {
                this.running = None;
                match result {
                    Ok(Benefit { proposed: Some(task), tokens, provider_events, provider_models, .. }) => {
                        this.proposal_models.proposal.extend(provider_models.proposal);
                        this.proposal_events.include(provider_events);
                        this.proposal_tokens = this.proposal_tokens.saturating_add(tokens);
                        let input = this.task.clone();
                        cx.defer(move |cx| {
                            let set = |_, window: &mut Window, cx: &mut App| {
                                input.update(cx, |input, cx| input.set_value(visible(&task), window, cx));
                            };
                            let _ = window.update(cx, set);
                        });
                    }
                    Ok(mut benefit) => {
                        benefit.tokens = benefit.tokens.saturating_add(this.proposal_tokens);
                        benefit.provider_events.include(this.proposal_events);
                        benefit
                            .provider_models
                            .proposal
                            .splice(..0, std::mem::take(&mut this.proposal_models.proposal));
                        this.done(Tried::Benefit(Box::new(benefit)), window, cx);
                    }
                    Err(error) => this.failed(&error),
                }
            },
        ));
        cx.notify();
    }

    fn choices(&self, ask: &Try, is_running: bool, cx: &mut Context<Self>) -> Div {
        let run = Button::new("start-trial")
            .primary()
            .label("Run it")
            .disabled(is_running)
            .on_click(cx.listener(|this, _, window, cx| this.run(window, cx)));
        let about = "Starts its hooks, servers and scripts one by one, and writes down what they do. The machine runs \
                     Linux, has no network, and sees nothing of your Mac: the logins and documents in it are made up. \
                     An item can behave differently there, so a trial without findings does not prove that it is \
                     harmless.";
        let out = v_flex().gap_4().child(
            v_flex()
                .gap_2()
                .child(ui::section("What does it do?"))
                .child(ui::note(about, cx))
                .child(h_flex().child(run)),
        );
        if ask.items[0].kind != ItemKind::Skill || ask.decision == Decision::Block {
            return out;
        }
        let task = self.task.read(cx).value().trim().to_owned();
        let is_empty = task.is_empty();
        let propose = Button::new("propose-task")
            .outline()
            .label("Let Claude propose a task")
            .disabled(is_running)
            .on_click(cx.listener(|this, _, window, cx| this.compare(Vec::new(), window, cx)));
        let compare = Button::new("start-benefit")
            .outline()
            .label("Compare")
            .disabled(is_running || is_empty)
            .on_click(cx.listener(move |this, _, window, cx| this.compare(vec![task.clone()], window, cx)));
        let about = "Claude does a task with and without the skill, each time in a new virtual machine, and then says \
                     which result is better.";
        out.child(
            v_flex()
                .gap_2()
                .child(ui::section("Does it help?"))
                .child(ui::note(about, cx))
                .child(ui::warning(BenefitRequest::SENDS, cx))
                .children(self.proposal_models.notes().into_iter().map(|note| ui::note(note, cx)))
                .children(self.proposal_events.note().map(|note| ui::note(note, cx)))
                .when(self.proposal_tokens > 0, |this| {
                    this.child(ui::note(
                        format!("The provider reported {} tokens for proposals.", self.proposal_tokens),
                        cx,
                    ))
                })
                .child(Input::new(&self.task).disabled(is_running).aria_label("A task for Claude"))
                .child(h_flex().gap_2().child(propose).child(compare)),
        )
    }

    fn missing(&self, files: usize, bytes: u64, from: &str, is_running: bool, cx: &mut Context<Self>) -> Div {
        let text = format!(
            "This needs a small Linux system, once: {files} packages of Debian, {} MB, from {from}. They are compared \
             with the sums in Skillscanner, and only ever run in the virtual machine.",
            bytes / 1_000_000
        );
        let start = Button::new("prepare-machine")
            .primary()
            .label("Download")
            .disabled(is_running)
            .on_click(cx.listener(|this, _, _, cx| this.prepare(cx)));
        v_flex().gap_3().child(ui::note(text, cx)).child(h_flex().child(start))
    }
}

impl Render for TrialDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_running = self.running.is_some();
        let body = match (&self.machine, &self.asked) {
            (Some(Ok(Machine::Ready)), Some((ask, _))) => self.choices(&ask.clone(), is_running, cx),
            (Some(Ok(Machine::Missing { files, bytes, from })), _) => {
                self.missing(*files, *bytes, &from.clone(), is_running, cx)
            }
            (Some(Ok(Machine::Unsupported { reason })), _) => {
                ui::warning(format!("This is not possible here. {}", self.paths.in_text(reason)), cx)
            }
            (Some(Err(error)), _) => ui::error(error.clone(), cx),
            _ => div().child(Spinner::new()),
        };
        let cancel =
            Button::new("close-trial").outline().label("Cancel").on_click(cx.listener(|this, _, window, cx| {
                this.running = None;
                window.close_dialog(cx);
            }));
        v_flex()
            .gap_4()
            .child(body)
            .children(self.error.clone().map(|error| ui::error(error, cx)))
            .when(is_running, |this| {
                this.child(h_flex().gap_2().child(Spinner::new()).child(ui::note(self.step.clone(), cx)))
            })
            .child(h_flex().justify_end().child(cancel))
    }
}

pub(crate) fn trial_summary(trial: &Trial) -> String {
    let is_noticed = trial.worst().is_some_and(|worst| worst > Severity::Info);
    let steps = count(trial.steps.len(), "step");
    if trial.steps.is_empty() && !trial.is_partial() {
        "It has no hook, server or script, so no virtual machine was started.".to_owned()
    } else if trial.is_partial() {
        format!("{steps}. The trial is incomplete. Some behavior may have gone unobserved.")
    } else if is_noticed {
        format!("{steps}. What was noticed is below, under “Why it needs attention”.")
    } else {
        format!("{steps}. Nothing was noticed, but that does not prove that it is harmless.")
    }
}

/// What an item did.
pub fn trial(trial: &Trial, cx: &App) -> Div {
    let summary = trial_summary(trial);
    let not_tried = trial.not_tried.iter().take(MOST_ACTS).map(|one| {
        let text = format!("{}: {}", visible(&one.what), visible(&one.reason));
        ui::note(text, cx).text_xs()
    });
    let hidden = trial.not_tried.len().saturating_sub(MOST_ACTS);
    ui::panel(cx)
        .child(ui::section("Tried in a virtual machine"))
        .child(ui::note(summary, cx))
        .children(trial.problem.as_ref().map(|text| ui::warning(format!("Not complete: {}.", visible(text)), cx)))
        .children(trial.steps.iter().take(MOST_LINES).map(|step| shown_step(step, cx)))
        .when(!trial.not_tried.is_empty(), |this| {
            this.child(div().pt_2().text_sm().font_weight(FontWeight::SEMIBOLD).child("Not tried"))
                .children(not_tried)
                .when(hidden > 0, |this| this.child(ui::note(format!("+ {hidden} more"), cx).text_xs()))
        })
}

fn shown_step(step: &TrialStep, cx: &App) -> Div {
    let end = match (step.in_time, step.exit) {
        (false, None) => "Did not end in time, so the rest is not known".to_owned(),
        (false, Some(_)) => "Left a program running that was stopped, so the rest is not known".to_owned(),
        (true, Some(0)) => "Ended without an error".to_owned(),
        (true, Some(code)) => format!("Ended with code {code}"),
        (true, None) => "Stopped after its answer".to_owned(),
    };
    let name = format!("{} {}", sentence(step.kind.label()), visible(&step.name));
    v_flex()
        .pt_2()
        .gap_1()
        .child(
            h_flex()
                .gap_2()
                .child(div().flex_1().min_w_0().text_sm().font_weight(FontWeight::SEMIBOLD).child(name))
                .child(ui::note(end, cx).text_xs().flex_none()),
        )
        .when(step.command != step.name, |this| this.child(ui::note(visible(&step.command), cx).text_xs()))
        .child(acts(&step.acts, step.more_acts, cx))
}

fn acts(acts: &[Act], more: usize, cx: &App) -> Div {
    let hidden = more + acts.len().saturating_sub(MOST_ACTS);
    v_flex()
        .gap_1()
        .children(acts.iter().take(MOST_ACTS).map(|act| {
            h_flex()
                .items_start()
                .gap_2()
                .child(ui::note(act.kind.label(), cx).w(px(120.)).flex_none())
                .child(div().flex_1().min_w_0().text_sm().child(visible(&act.detail)))
        }))
        .when(hidden > 0, |this| this.child(ui::note(format!("+ {hidden} more"), cx).text_xs()))
}

/// How Claude did a task with and without the skill.
pub fn benefit(benefit: &Benefit, cx: &App) -> Div {
    let sent = format!(
        "{} reported {} tokens. One try is a hint and no measurement, and it says nothing about safety.",
        visible(&benefit.server),
        benefit.tokens
    );
    ui::panel(cx)
        .child(ui::section("Does it help?"))
        .children(benefit.problem.as_ref().map(|text| ui::warning(format!("Not complete: {}.", visible(text)), cx)))
        .children(benefit.tasks.iter().enumerate().map(|(index, result)| {
            v_flex()
                .gap_2()
                .child(ui::note(format!("Task: {}", visible(&result.task)), cx))
                .child(div().font_weight(FontWeight::SEMIBOLD).child(sentence(result.better.label())))
                .child(div().text_sm().child(visible(&result.reason)))
                .children(benefit.provider_models.warning(index).map(|note| ui::warning(note, cx)))
                .child(shown_run("With the skill", &result.with, cx))
                .child(shown_run("Without it", &result.without, cx))
        }))
        .children(benefit.provider_models.notes().into_iter().map(|note| ui::note(note, cx)))
        .children(benefit.provider_events.note().map(|note| ui::note(note, cx)))
        .child(ui::note(sent, cx).text_xs())
}

fn shown_run(title: &str, run: &Run, cx: &App) -> Div {
    let used = if run.used_skill == Some(false) { ", did not open the skill" } else { "" };
    let about = format!("{}, {} tokens{used}", count(run.commands, "command"), run.tokens);
    let answer: Vec<_> = run.answer.lines().take(MOST_LINES).map(visible).collect();
    let is_empty = answer.is_empty();
    let lines = answer.into_iter().map(|line| div().text_sm().child(line));
    v_flex()
        .gap_1()
        .child(
            h_flex()
                .gap_2()
                .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(title.to_owned()))
                .child(ui::note(about, cx).text_xs()),
        )
        .children(run.stopped.as_ref().map(|text| ui::warning(format!("Stopped: {}.", visible(text)), cx)))
        .when(!is_empty, |this| this.child(v_flex().p_2().rounded_md().children(lines)))
        .child(acts(&run.acts, run.more_acts, cx))
}

/// The button in a report.
pub fn button() -> Button {
    Button::new("try").small().outline().label("Try it out…")
}
