# Contributing to Skillscanner

Read the [current architecture](ARCHITECTURE.md) and [threat model](THREAT_MODEL.md). Check the [target design](docs/architecture/target.md) and [decision records](docs/decisions/README.md) before changing a public contract or trust boundary. Follow [private reporting](SECURITY.md) for suspected vulnerabilities.

## Start with one change

Use the local Beads database for work tracking. Run `bd prime`, `bd ready --type task` and `bd show ID`. Replace ID with the issue you intend to work on. Claim it with `bd update ID --claim`. Capture a regression example before a correction, keep each change independently testable and record validation in the issue. Close only after verifying acceptance criteria. Git operations and remote issue sync require separate authorisation in this repository.

The root Rust workspace contains the CLI, service, API, engine, client and VM helper. The desktop workspace has independent dependencies. See [platform prerequisites](README.md#use-it-on-another-system) for Linux and [VM requirements](README.md#try-it-in-a-virtual-machine) for macOS.

## Local checks

Run these commands from the repository root with stable Rust, rustfmt and Clippy. The second group targets the desktop workspace on macOS.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --no-fail-fast
cargo build --locked --release -p skillscanner-cli

(
  cd app && cargo fmt --all -- --check &&
  cargo clippy --locked --workspace --all-targets -- -D warnings &&
  cargo test --locked --workspace --no-fail-fast
)

python3 -B -m unittest discover -s tools
python3 -B -m unittest discover -s crates/skillscanner-engine/guest
python3 -B -m unittest discover -s experiments/skilltrustbench
```

Run the relevant checks for each change and the complete supported matrix for a release. Record failures, skipped suites and environment limitations. Socket, network-denial and filesystem notification tests need a host that supports their fixtures. Live comparisons incur costs and require specific permission. Use synthetic data for routine tests. Follow [dependency guidance](docs/dependencies.md) when changing manifests or lockfiles.

## Rust and architecture

- Keep decisions deterministic. Supply the timestamp and effective policy as data. Use typed reasons for gaps, domain errors and retry semantics. Convert to explanatory text at the boundary.
- Reserve `unwrap` and `expect` for tests or documented invariants. Handle cancellation, partial data and operational failures explicitly. Keep unsafe code isolated and justify any exception to the workspace policy.
- Document public semantics, side effects, errors and compatibility in Rustdoc. Bound concurrency and retained data. Avoid holding a lock across slow work unless the lock deliberately protects that transaction.
- Protect secrets and private paths in diagnostics. Use structured events and explicit redaction. Avoid introducing global runtime or network dependencies into the core.
- Justify new dependencies by maintenance, licence, footprint and test implications. Keep both workspaces in view. Apply these standards to new and substantially changed code.

## Evidence expected with a change

| Change | Required evidence and documentation |
| --- | --- |
| Detection rule or analyser | Positive example, benign counterpart, incomplete input, evidence location, rule explanation and [evaluation delta](docs/evaluation/README.md) |
| Agent | Discovery, capability, shared-reader, installation and negative contract tests. Follow [extension guidance](docs/development/extensions.md). |
| Policy or action | Original and effective findings, interactive and unattended paths, stale inputs, failure and recovery cases |
| External communication | Recipient, consent lifetime, payload description, unavailable-provider test and offline proof |
| Public types or storage | Released fixtures, compatibility assessment, migration, interruption and recovery evidence |
| Performance-sensitive change | Comparable before and after runs with [workload details](docs/development/performance.md) |
| User-visible behaviour | Update CLI help, [README](README.md), [guide](site/guide.html), [changelog](CHANGELOG.md) and screenshots where affected. Clearly label planned functionality. |
| New trust boundary | Decision record, updated threat model, independent review and human approval for changed fundamental guarantees |

Use example tests for user workflows, generated properties for invariants, and controlled failures for interrupted operations. Introduce `proptest` under M8 with bounded runs and replayable seeds. Continue [parser fuzzing](docs/parser-fuzzing.md). A fresh reviewer should reconstruct the intended outcome from the specification and evidence. Record the review separately from the implementation.

[Roadmap and ownership](ROADMAP.md) · [Release gates](docs/development/release-gates.md) · [Release verification](docs/releases.md)
