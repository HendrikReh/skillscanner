//! What a client and the background service send each other: one line of JSON for each message.
//!
//! A client sends a [`Request`] and waits for its [`Answer`] before it sends the next one. To do
//! several things at once, it opens several connections. The first request is always
//! [`Request::Hello`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    Action, ActionPlan, ActionRequest, Benefit, BenefitRequest, Capabilities, CompareRequest, Comparison, Contents,
    Error, Evaluation, EvaluationRequest, Event, History, Inventory, InventoryQuery, JobId, Machine, RemoteSource,
    Report, ResolvedSource, ScanRequest, Trial, TrialRequest,
};

/// Every call of the [`Engine`](crate::Engine).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "call", content = "with")]
pub enum Request {
    /// Refused if the service speaks another version. Answered with [`Answer::Capabilities`].
    Hello {
        api_version: u32,
    },
    Inventory(InventoryQuery),
    Contents(Vec<String>),
    IncludeFolder(String),
    Resolve(RemoteSource),
    StartScan(ScanRequest),
    StartCompare(CompareRequest),
    StartEvaluation(EvaluationRequest),
    /// The service may answer earlier than asked, with no events.
    Events {
        job: JobId,
        after: u64,
        wait_ms: u64,
    },
    Cancel(JobId),
    Report(JobId),
    Comparison(JobId),
    Evaluation(JobId),
    StartAction(ActionRequest),
    Plan(JobId),
    Apply(JobId),
    History,
    StartWatch,
    Machine,
    StartPrepare,
    RemoveMachine,
    StartTrial(TrialRequest),
    Trial(JobId),
    StartBenefit(BenefitRequest),
    Benefit(JobId),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "answer", content = "with")]
pub enum Answer {
    Capabilities(Capabilities),
    Inventory(Inventory),
    Contents(Vec<Contents>),
    Resolved(ResolvedSource),
    Job(JobId),
    Events(Vec<Event>),
    Report(Box<Report>),
    Comparison(Box<Comparison>),
    Evaluation(Box<Evaluation>),
    Plan(Box<ActionPlan>),
    Action(Box<Action>),
    History(History),
    Machine(Machine),
    Trial(Box<Trial>),
    Benefit(Box<Benefit>),
    /// The call worked and has no result.
    Done,
    Error(Error),
}
