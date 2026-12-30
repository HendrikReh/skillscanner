# How Skillscanner works

**Implementation baseline · 30 December 2026 · [fbbde2a](https://github.com/HendrikReh/skillscanner/tree/fbbde2a)**

A scan reads the files an agent can load. A trial runs selected material in a disposable guest. An installation is a separate, planned operation. A scan that finds nothing cannot establish that a skill will behave safely.

For changes agreed since this baseline, read the [target architecture](docs/architecture/target.md), [decision records](docs/decisions/README.md) and [roadmap](ROADMAP.md). The [assessment](docs/reviews/2026-12-30.md) explains the priorities.

## Where a request goes

```mermaid
flowchart TD
    CLI["CLI"] --> Local["LocalEngine"]
    CLI --> Client["Service client"]
    App["Desktop app"] --> Client
    Client --> Socket["Private Unix socket"]
    Socket --> Host["skillscannerd"]
    Host --> Local
    Local --> Jobs["Job registry"]
    Jobs --> Read["Discovery and source reading"]
    Read --> Analyse["Static analysis"]
    Analyse --> Evidence["Checks and saved trial evidence"]
    Evidence --> Policy["Policy and item decision"]
    Policy --> Report["Report or action plan"]
```

The diagram follows a scan. Both engine implementations expose the [Engine trait](crates/skillscanner-api/src/lib.rs). The CLI uses the local implementation by default. The desktop app ships the service in its own executable. The client library also translates engine results into Claude hook responses.

| Boundary | Ownership and entry point |
| --- | --- |
| [API](crates/skillscanner-api/src/lib.rs) | Requests, events, errors, reports and aggregated decision. The [v7 schema](crates/skillscanner-api/schema/v7.json) describes the current types. |
| [CLI](crates/skillscanner-cli/src/main.rs) | Argument validation, terminal prompts, exit codes, JSON and SARIF. Currently also checks evidence of unattended AI review. |
| [Desktop](app/src/window.rs) | GPUI views and user choices. The [app manifest](app/Cargo.toml) has its own workspace and lockfile. |
| [Client](crates/skillscanner-client/src/service.rs) and [daemon](crates/skillscannerd/src/server.rs) | Connection reuse, version checks, same-user socket access and dispatch. |
| [Engine](crates/skillscanner-engine/src/engine.rs) | Coordinates discovery, analysis, policy, comparisons, evaluation, monitoring, trials and actions. |
| [VM helper](crates/skillscanner-vm) | Apple Silicon virtualisation boundary. [Guest code](crates/skillscanner-engine/guest) runs within the trial environment. |

## From files to a verdict

1. [Discovery](crates/skillscanner-engine/src/agents/mod.rs) reads agent settings and installation locations. A [remote source](crates/skillscanner-engine/src/git.rs) is resolved to a commit and read without checkout. [Tree reading](crates/skillscanner-engine/src/tree.rs) applies size limits. [Splitting](crates/skillscanner-engine/src/split.rs) separates skills, plugins and loose files.
2. [Scanning](crates/skillscanner-engine/src/engine/scanning.rs) groups eligible installed copies by canonical location. Agent-specific settings may require separate analysis. [Component extraction](crates/skillscanner-engine/src/components.rs) and [analysers](crates/skillscanner-engine/src/analyse) produce abilities, findings and coverage. A display limit on the component map does not limit analysis.
3. [Item reports](crates/skillscanner-engine/src/scan.rs) combine file and component identity, requested [online checks](crates/skillscanner-engine/src/online/mod.rs) and [trial evidence](crates/skillscanner-engine/src/trial/results.rs). The engine can reuse matching earlier observations. [Policy](crates/skillscanner-engine/src/policy.rs) applies severity rules and accepted findings.
4. The highest applicable outcome wins in the order `Block`, `Review`, `Incomplete`, `Pass`. Review and block can coexist with gaps. Inspect coverage, lookup problems and report-level diagnostics alongside the summary. See [current and intended contracts](docs/reference/contracts.md).

## Action and job lifetimes

[Action preparation](crates/skillscanner-engine/src/engine/actions.rs) builds a visible plan and holds a single-use prepared operation. Planning an install or approval can run online checks. Applying consumes the prepared operation even when it fails. [Storage](crates/skillscanner-engine/src/store.rs) supports history and recovery. Permanent purge has a separate confirmation and cannot be undone.

[Jobs](crates/skillscanner-engine/src/engine/jobs.rs) expose ordered events, cancellation and bounded retention. One engine admits four concurrent jobs including up to two watches. Two additional workers are shared. Completed results are evicted by completion order with limits of 20 jobs and 512 MiB of estimated serialised payload. That number excludes working memory and transport copies. [Watching](crates/skillscanner-engine/src/watch.rs) combines notifications with periodic reconciliation.

See the [threat model](THREAT_MODEL.md), [engineering guide](CONTRIBUTING.md) and [original M0–M7 plan](PLAN.md) for boundaries, development practices and historical context.
