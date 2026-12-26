//! Provider metadata only. Never copy prompts, refusal explanations or retry tokens here.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{ComparisonEvents, visible};

/// One Messages API request, including any server-side handoff during the request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModelCall {
    pub requested_model: String,
    /// Last model reported by the provider. This alone does not imply a usable answer.
    pub model: Option<String>,
    pub fallback: bool,
    pub fallback_category: Option<String>,
    /// An explicit refusal at the end of the response, independent of any earlier handoff.
    pub refusal: bool,
    pub refusal_category: Option<String>,
}

impl ModelCall {
    pub fn description(&self) -> String {
        let requested = visible(&self.requested_model);
        let mut line = match &self.model {
            None => format!("{requested} requested, no model reported"),
            Some(model) if model == &self.requested_model => requested,
            Some(model) => format!("{requested} → {}", visible(model)),
        };
        for (seen, label, category) in [
            (self.fallback, "fallback", &self.fallback_category),
            (self.refusal, "final refusal", &self.refusal_category),
        ] {
            if seen {
                line.push_str(", ");
                line.push_str(label);
                if let Some(value) = category {
                    line.push_str(" (");
                    line.push_str(&visible(value));
                    line.push(')');
                }
            }
        }
        line
    }
}

/// Calls in order, including interrupted requests and any unfinished last task.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ComparisonModels {
    pub proposal: Vec<ModelCall>,
    pub tasks: Vec<TaskModels>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskModels {
    pub with_skill: Vec<ModelCall>,
    pub without_skill: Vec<ModelCall>,
    pub judge: Vec<ModelCall>,
}

impl TaskModels {
    /// A change during either run also makes attribution uncertain.
    pub fn mixed_models(&self) -> bool {
        let Some(first) = self.with_skill.iter().find_map(|call| call.model.as_ref()) else { return false };
        self.without_skill.iter().any(|call| call.model.is_some())
            && self
                .with_skill
                .iter()
                .chain(&self.without_skill)
                .filter_map(|call| call.model.as_ref())
                .any(|m| m != first)
    }
}

impl ComparisonModels {
    pub fn is_empty(&self) -> bool {
        self.proposal.is_empty() && self.tasks.is_empty()
    }

    pub fn events(&self) -> ComparisonEvents {
        let runs =
            self.tasks.iter().flat_map(|task| task.with_skill.iter().chain(&task.without_skill).chain(&task.judge));
        let mut events = ComparisonEvents::default();
        for call in self.proposal.iter().chain(runs) {
            events.fallback |= call.fallback;
            events.refusal |= call.refusal;
        }
        events
    }

    pub fn warning(&self, index: usize) -> Option<&'static str> {
        self.tasks
            .get(index)
            .filter(|task| task.mixed_models())
            .map(|_| "Different models worked on this task. The difference may come from the model or the skill.")
    }

    /// Keep repeated worker turns compact in text and desktop reports.
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        let mut describe = |label: &str, calls: &[ModelCall]| {
            if !calls.is_empty() {
                let mut models: Vec<_> = calls.iter().map(ModelCall::description).collect();
                models.dedup();
                notes.push(format!("{label} — {}", models.join(" / ")));
            }
        };
        describe("Proposal", &self.proposal);
        for (index, task) in self.tasks.iter().enumerate() {
            for (phase, calls) in
                [("with skill", &task.with_skill), ("without skill", &task.without_skill), ("judge", &task.judge)]
            {
                describe(&format!("Task {} {phase}", index + 1), calls);
            }
        }
        notes
    }
}
