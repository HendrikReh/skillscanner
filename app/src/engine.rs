//! Calls to the engine can take minutes, so none of them runs on the thread that draws the window.

use std::{
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::Duration,
};

use gpui_kit::{AppContext as _, Context, Task};
use skillscanner_api::{Engine, Error, EventKind, JobId};

pub type Shared = Arc<dyn Engine>;

/// How long to wait for news. Only matters for how soon a lost service is noticed.
const WAIT: Duration = Duration::from_millis(500);

/// A scan or comparison that a view waits for. It is stopped when the view does not need it any
/// more.
pub struct Running {
    stop: Arc<Stop>,
    _task: Task<()>,
}

struct Stop {
    engine: Shared,
    state: Mutex<(Option<JobId>, bool)>,
}

impl Stop {
    fn started(&self, job: JobId) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = Some(job);
        if state.1 {
            self.cancel(job);
        }
    }

    fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.1 {
            state.1 = true;
            state.0.into_iter().for_each(|job| self.cancel(job));
        }
    }

    /// There is nothing left to stop.
    fn finished(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
    }

    fn cancel(&self, job: JobId) {
        let engine = self.engine.clone();
        // It may have ended already. That is fine, too.
        thread::spawn(move || engine.cancel(job));
    }
}

impl Running {
    /// Starts a job, passes its events on, and hands over the result.
    pub fn new<V: 'static, R: Send + 'static>(
        engine: &Shared,
        cx: &mut Context<V>,
        start: impl FnOnce(&dyn Engine) -> Result<JobId, Error> + Send + 'static,
        result: fn(&dyn Engine, JobId) -> Result<R, Error>,
        on_events: impl Fn(&mut V, Vec<EventKind>, &mut Context<V>) + 'static,
        on_end: impl FnOnce(&mut V, Result<R, Error>, &mut Context<V>) + 'static,
    ) -> Self {
        let stop = Arc::new(Stop { engine: engine.clone(), state: Mutex::default() });
        let (engine, stopper) = (engine.clone(), stop.clone());
        let task = cx.spawn(async move |view, cx| {
            let first = engine.clone();
            let started = cx.background_spawn(async move { start(&*first) }).await;
            let end = match started {
                Err(error) => Err(error),
                Ok(job) => {
                    stopper.started(job);
                    let mut seen = 0;
                    loop {
                        let next = engine.clone();
                        let events = cx.background_spawn(async move { next.events(job, seen, WAIT) }).await;
                        let events = match events {
                            Ok(events) => events,
                            Err(error) => break Err(error),
                        };
                        seen = events.last().map_or(seen, |event| event.seq);
                        let is_finished = events.iter().any(|event| event.kind == EventKind::Finished);
                        let told = view.update(cx, |view, cx| {
                            on_events(view, events.into_iter().map(|event| event.kind).collect(), cx);
                            cx.notify();
                        });
                        if told.is_err() {
                            return;
                        }
                        if is_finished {
                            let last = engine.clone();
                            break cx.background_spawn(async move { result(&*last, job) }).await;
                        }
                    }
                }
            };
            stopper.finished();
            let _ = view.update(cx, |view, cx| {
                on_end(view, end, cx);
                cx.notify();
            });
        });
        Self { stop, _task: task }
    }

    /// Asks the job to stop. Its result then covers what is done so far.
    pub fn stop(&self) {
        self.stop.stop();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
    }
}

/// Runs one call and hands over the result.
pub fn call<V: 'static, R: Send + 'static>(
    engine: &Shared,
    cx: &mut Context<V>,
    work: impl FnOnce(&dyn Engine) -> R + Send + 'static,
    then: impl FnOnce(&mut V, R, &mut Context<V>) + 'static,
) -> Task<()> {
    let engine = engine.clone();
    cx.spawn(async move |view, cx| {
        let result = cx.background_spawn(async move { work(&*engine) }).await;
        let _ = view.update(cx, |view, cx| {
            then(view, result, cx);
            cx.notify();
        });
    })
}
