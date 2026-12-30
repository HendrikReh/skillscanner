# Performance measurement protocol

The [December review](../reviews/2026-12-30.md#performance-sample) measured small CLI fixtures. The budgets here are **proposed Apple Silicon development targets**, pending calibration. They are not published performance guarantees.

| Workload | Measurement | Provisional objective |
| --- | --- | --- |
| CLI startup | Fresh process to successful help output | Under 100 ms |
| Offline inventory | 100 representative skills including discovery and JSON | Under 500 ms |
| Offline inventory | 1,000 representative skills | Under 5 s |
| Incremental analysis | One changed skill after discovery, excluding notification wait | Under 250 ms |
| Idle watch | CPU over a stable idle period, report duration and host | Under 1% of one core |
| Watch delivery | Filesystem change to user-visible event, p95 | Under 2 s |
| Desktop startup | Process start to usable controls | Under 1 s |

## Procedure

1. Record revision, release profile, OS, CPU, memory, storage class, fixture digest, toolchain and power state. Use an isolated home, synthetic skills and no provider calls.
2. Generate 100, 500 and 1,000 items with fixed input seed and documented mix. Include duplicates, mixed-language plugins, package manifests, unsupported files and a separate large repository fixture. Assert expected item and gap counts before timing.
3. Separate first run from warm runs. For each workload collect at least 20 measured samples after warm-up for a preliminary distribution. Record raw intervals, median, p95, failure count and peak memory. Repeat material changes in alternating baseline and candidate order.
4. Measure CLI, app and service independently and in a concurrent scan plus watch scenario. Record combined resident memory at the same instant, noting shared pages. Separate discovery, read, parse, rules, policy, serialisation and transfer where instrumentation permits.
5. Use the same host and input set. Compare `(candidate / baseline - 1) × 100` for elapsed time and memory. Investigate repeatable increases above 15%. If the baseline is zero, report the absolute delta. Explain noise and variance before enforcing budgets.

## Cache and diagnostic constraints

Only introduce persistent analysis caching after measurements show a benefit. Key parsed inputs by content and parser version, facts by relevant analyser version, rule results by rule fingerprint, and model answers by payload, provider, model and prompt definition. Record dependency-intelligence retrieval time and enforce freshness. Recompute final policy and eligibility for every operation.

Planned `doctor`, scan timings and diagnostic JSON should report versions, configuration validity, policy and rule fingerprints, stages, readiness, resource use and cache statistics. Keep normal report stdout compatible. Make connectivity probes explicit. Test with synthetic sensitive markers and verify local-only behaviour. The current CLI does not ship these proposed commands.
