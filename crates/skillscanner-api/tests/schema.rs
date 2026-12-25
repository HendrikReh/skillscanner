//! Fails when the published schema no longer matches the types, so that an API change is always
//! a decision. To accept a change: `UPDATE_SCHEMA=1 cargo test -p skillscanner-api`. Raise
//! `API_VERSION` if existing clients would break.

use schemars::{JsonSchema, schema_for};
use skillscanner_api::{
    Action, ActionPlan, ActionRequest, Answer, Benefit, BenefitRequest, Capabilities, CompareRequest, Comparison,
    Contents, Error, Evaluation, EvaluationRequest, Event, History, Inventory, InventoryQuery, Machine, RemoteSource,
    Report, Request, ResolvedSource, ScanRequest, Trial, TrialRequest,
};

#[derive(JsonSchema)]
#[allow(dead_code)]
struct SkillscannerApi {
    capabilities: Capabilities,
    inventory_query: InventoryQuery,
    inventory: Inventory,
    contents: Contents,
    remote_source: RemoteSource,
    resolved_source: ResolvedSource,
    scan_request: ScanRequest,
    compare_request: CompareRequest,
    event: Event,
    report: Report,
    comparison: Comparison,
    evaluation_request: EvaluationRequest,
    evaluation: Evaluation,
    action_request: ActionRequest,
    action_plan: ActionPlan,
    action: Action,
    history: History,
    machine: Machine,
    trial_request: TrialRequest,
    trial: Trial,
    benefit_request: BenefitRequest,
    benefit: Benefit,
    error: Error,
    /// What a client sends to the background service.
    request: Request,
    /// What the background service sends back.
    answer: Answer,
}

#[test]
fn schema_is_up_to_date() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v7.json");
    let current = serde_json::to_string_pretty(&schema_for!(SkillscannerApi)).unwrap() + "\n";
    if std::env::var_os("UPDATE_SCHEMA").is_some() {
        std::fs::write(path, &current).unwrap();
    }
    let published = std::fs::read_to_string(path).unwrap_or_default();
    assert!(published == current, "the API types changed; see the comment in this test");
}
