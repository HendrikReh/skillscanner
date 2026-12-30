//! Cancellation sets a floor without hiding stronger findings, even on older wire data.

use skillscanner_api::{API_VERSION, Answer, Decision, Report};

#[test]
fn baseline_cancelled_report_precedence() {
    let old = include_str!("../../../experiments/baseline/older-plan.json");
    let Answer::Plan(plan) = serde_json::from_str(old).unwrap() else { panic!("expected plan") };
    let mut row = *plan.report.unwrap();
    let mut report = Report {
        api_version: API_VERSION,
        engine_version: "0.3.0".into(),
        items: vec![],
        summary: Default::default(),
        left_out: Default::default(),
        problems: vec![],
        moved: vec![],
        not_searched: vec![],
        commit: None,
        elsewhere: vec![],
        policy: None,
        cancelled: false,
    };
    assert_eq!(report.decision(), Decision::Pass);
    report.cancelled = true;
    assert_eq!(report.decision(), Decision::Incomplete);
    for (before, cancelled) in [
        (Decision::Pass, Decision::Incomplete),
        (Decision::Incomplete, Decision::Incomplete),
        (Decision::Review, Decision::Review),
        (Decision::Block, Decision::Block),
    ] {
        row.decision = before;
        report.items = vec![row.clone()];
        report.summary = [(before, 1)].into();
        assert_eq!(report.decision(), cancelled);
    }
}
