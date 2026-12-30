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

## Reproduce the M8-E01 CLI baseline

From a Git checkout with Python 3.10 or later and stable Rust, run the following command twice on the same host. Supply the actual storage class of the temporary directory and the power source. Save stdout separately for each run, outside the checkout. The command builds the locked release CLI. After fetching dependencies once, set `CARGO_NET_OFFLINE=true` to prevent Cargo downloads.

```sh
python3 -B experiments/baseline/measure.py --storage SSD --power AC
```

The [runner](../../experiments/baseline/measure.py) uses a fresh temporary home per workload. The child inherits only that home. Scans are offline and the scanner never executes generated content. The seed 801 fixes names and example values. Fixture SHA-256 covers generated relative paths and contents in creation order, including relative symlink targets. The registry's temporary home prefix is normalised to `$HOME`.

| Workload | Items | Reported files | Gaps | Expected exit |
| --- | ---: | ---: | ---: | ---: |
| Fresh CLI `--help` | 0 | 0 | 0 | 0 |
| Installed 100 | 100 | 230 | 20 | 3 |
| Installed 500 | 500 | 1,150 | 100 | 3 |
| Installed 1,000 | 1,000 | 2,300 | 200 | 3 |
| Local repository folder | 1 | 513 | 0 | 0 |

Each ten installed items contain eight Claude skills, a Codex link to one of them and a Claude plugin with Python and JavaScript. One skill contains Perl, another a package manifest with an unread dependency. These two intentional gaps make exit 3 a successful measurement. The linked copy counts again in reported files. The repository workload is one local tree with a Markdown entry point and 512 Python files. It excludes Git transfer.

Each sample spans process creation through exit, including report serialisation to a temporary file. Fixture creation, compilation and JSON validation are outside the interval. Startup has its own distribution and remains included in scan times. The first validated invocation warms each workload and is reported separately. The next 20 invocations supply the median, nearest-rank p95 and maximum per-child peak RSS from `wait4`, normalised to bytes on macOS and Linux. Use `--samples N` for larger sets. The first run does not imply cold filesystem caches.

The runner validates help output or the report's distinct identity count, names, per-item decisions, file and gap counts, summary, checks, problems, cancellation and exit. It aborts on the first failure without publishing a partial distribution. Empty or truncated samples are invalid. Run `python3 -B -m unittest discover -s experiments/baseline` to test these safeguards.

These are CLI process measurements. The desktop contract test checks decisions only. Service latency, usable desktop controls, watch delivery and concurrent memory need separate instrumentation under E10. The objectives above remain provisional.

## Recorded CLI baseline · 30 December 2026

Two consecutive runs after compilation on an Apple M4 Pro, 14 cores, 64 GB, macOS 27.3 arm64, SSD and AC power. Both used the same release binary built at `5fc47385c9a2e716cfa55c14d4855fb57e9b121b` with local test and experiment changes, Rust and Cargo 1.100.1, Python 3.15.3. All 200 measured samples and ten first invocations passed validation. Elapsed times are in milliseconds. Peak RSS is in MiB.

| Workload | Median A | p95 A | Peak A | Median B | p95 B | Peak B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Startup | 19.8 | 24.0 | 7.0 | 19.2 | 21.7 | 7.0 |
| Installed 100 | 191.4 | 302.2 | 71.3 | 100.4 | 121.2 | 69.2 |
| Installed 500 | 643.5 | 935.6 | 74.9 | 408.7 | 521.7 | 72.8 |
| Installed 1,000 | 671.6 | 804.3 | 78.8 | 864.6 | 1401.4 | 79.8 |
| Local repository | 302.8 | 368.6 | 26.2 | 266.3 | 478.1 | 26.3 |

The 100-item median almost halved between runs while the 1,000-item p95 rose from 804 to 1,401 ms. Both runs used identical inputs and binaries. Two preliminary runs during development also showed substantial variation. Investigate host load and repeat in alternating order before inferring a regression or setting a threshold.

The runner records the input SHA-256 values with each distribution. The recorded values are listed here in workload order, excluding startup.

```text
5ace8a08bd0c1c7f89f5baabe70c6516930017a7e69370dfb1010d950aa0b3e2
dbcba8e5afe4e3fed48672f76ff37aa5bed2c834719e8666fa8d609751b3704b
8c67946d5aedf23337e749861b2594ce8dda35e8bb568ff063883417e068dae5
1b3436447d51b19d56180a9be27da1eaf6e0339db02c5379a0c9899ffcdd4831
```

## Procedure for broader measurements

1. Record revision, release profile, OS, CPU, memory, storage class, fixture digest, toolchain and power state. Use an isolated home, synthetic skills and no provider calls.
2. Generate 100, 500 and 1,000 items with fixed input seed and documented mix. Include duplicates, mixed-language plugins, package manifests, unsupported files and a separate large repository fixture. Assert expected item and gap counts before timing.
3. Separate first run from warm runs. For each workload collect at least 20 measured samples after warm-up for a preliminary distribution. Record raw intervals, median, p95, failure count and peak memory. Repeat material changes in alternating baseline and candidate order.
4. Measure CLI, app and service independently and in a concurrent scan plus watch scenario. Record combined resident memory at the same instant, noting shared pages. Separate discovery, read, parse, rules, policy, serialisation and transfer where instrumentation permits.
5. Use the same host and input set. Compare `(candidate / baseline - 1) × 100` for elapsed time and memory. Investigate repeatable increases above 15%. If the baseline is zero, report the absolute delta. Explain noise and variance before enforcing budgets.

## Cache and diagnostic constraints

Only introduce persistent analysis caching after measurements show a benefit. Key parsed inputs by content and parser version, facts by relevant analyser version, rule results by rule fingerprint, and model answers by payload, provider, model and prompt definition. Record dependency-intelligence retrieval time and enforce freshness. Recompute final policy and eligibility for every operation.

Planned `doctor`, scan timings and diagnostic JSON should report versions, configuration validity, policy and rule fingerprints, stages, readiness, resource use and cache statistics. Keep normal report stdout compatible. Make connectivity probes explicit. Test with synthetic sensitive markers and verify local-only behaviour. The current CLI does not ship these proposed commands.
