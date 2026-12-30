# Decision and compatibility reference

## Explicit selections in M8-E02 (unreleased)

A completed scan accounts for each distinct ID in `ScanRequest.items`. An empty filter takes the whole source. For `Source::Items` this means the supplied installed IDs. When both lists are present, the filter defines the requested IDs and the source limits where they may be found. A filter cannot expand the source. Normal discovery with no explicit IDs can return an empty Pass.

| Requested | Reported items | Additional problems | Decision | Scan exit mapping |
| --- | ---: | ---: | --- | ---: |
| No explicit IDs, empty discovery | 0 | 0 | Pass | 0 |
| Same passing ID twice | 1 | 0 | Pass | 0 |
| Absent ID twice | 0 | 1 | Incomplete | 3 |
| Passing ID and absent ID | 1 | 1 | Incomplete | 3 |
| Review or Block and absent ID | 1 | 1 | Review or Block | 1 |
| Cancelled before reading two distinct IDs | 0 | 2 | Incomplete | 3 |

The v7 keys and types are unchanged. Each unresolved ID is the exact `path` of a report-level `Problem`. Selection problems follow existing problems in ID order. Cancellation also sets `cancelled`. Only checked items contribute to `summary`. Use `Report::decision()` for the overall outcome. A failed operation without a report still returns an error.

Automations that previously treated an empty or partial explicit selection as a successful scan should handle Incomplete. The CLI has no ID filter flag. Its scan mapping above applies to a report with that decision. JSON retains the raw identifier, while text and SARIF warnings escape control characters. Check SARIF invocation notifications as well as findings.

The desktop reconciles a targeted reply against the requested IDs, including replies from older services. It removes unreported targets, updates changed content and preserves unrelated rows. A new complete scan replaces the previous snapshot. A late online reply cannot overwrite a newer snapshot. A failed check without a report leaves the prior scan visible with an error in the dialog.

## Historical behaviour at fbbde2a

[Scan](../../crates/skillscanner-cli/src/main.rs) maps `Pass` to exit 0, `Review` or `Block` to 1, failure without a usable report to 2, and `Incomplete` to 3. Other operations have their own exit conventions. A report can contain gaps even when the displayed decision is Review or Block. Check individual findings, coverage, lookup problems, cancellation and report problems. At this revision an explicitly requested item could be omitted. Verify expected identities as well as the aggregate when consuming a targeted API result.

For `install --ai --yes`, an existing refusal takes priority. An unconfirmed AI review stops installation with exit 3 when no refusal already applies. An older response lacking final model evidence cannot confirm a review to this CLI. A successful install currently means files were installed. See the [review examples](../claude-safeguards.md) and [assessment](../reviews/2026-12-30.md).

## Replay the M8-E01 baseline

For the original expectations use [the E01 commit](https://github.com/HendrikReh/skillscanner/commit/d023f8b4de411b61db61e4cd5b6c91089a716172). The same replay on E02 checks the new missing-ID outcomes above. Run these checks from a checkout on a host that permits local Unix socket files. Use the root workspace on macOS or Linux and the desktop workspace on macOS. The tests use disposable homes. They perform no online checks and install only synthetic material there.

```sh
git rev-parse HEAD
uname -sr
rustc -V
cargo -V
shasum -a 256 experiments/baseline/contract.rs experiments/baseline/older-plan.json
cargo test --locked --workspace baseline_ --no-fail-fast
cargo test --locked -p skillscannerd --test contract both_ways
cargo test --locked --manifest-path app/Cargo.toml baseline_desktop_decisions
```

The [shared cases](../../experiments/baseline/contract.rs) fix the current results. Numbers below are expected process exits for both the direct CLI and the CLI connected with `--service`. The installation cases use `--yes` with no required AI review. The M8 columns describe the accepted direction and do not assign future exit codes.

| Synthetic skill | Current decision | Scan | Install | M8 interactive | M8 unattended |
| --- | --- | ---: | ---: | --- | --- |
| `pass` · ordinary text | Pass | 0 | 0 | Show plan | Eligible |
| `review` · text direction marker | Review | 1 | 0 | Confirm if permitted | Refuse |
| `block` · hidden instruction | Block | 1 | 1 | Refuse | Refuse |
| `gap` · incomplete Perl coverage | Incomplete | 3 | 0 | Explain gap, follow policy | Refuse |
| `both` · marker and coverage gap | Review | 1 | 0 | Explain both, follow policy | Refuse |

The CLI test checks that the installed `SKILL.md` exists only after a successful install. A nonexistent local path exits 2. The desktop test checks the installed report against the same cases. The [service contract](../../crates/skillscannerd/tests/contract.rs) compares sorted reports for the same home. The [dispatcher replay](../../crates/skillscannerd/src/server/baseline.rs) also exercises JSON framing over a connected Unix socket pair. This additional check works without a socket file and does not cover client discovery or reconnection.

| API case | Current result | Intended contract |
| --- | --- | --- |
| Explicit absent ID, via either selection field | Empty Pass | Account for the missing subject and prevent Pass |
| One Pass ID twice plus an absent ID | One item, Pass | One resolved identity plus a reported gap |
| Approve the marker in `both` | Original Review retained, effective Info, item Incomplete | Keep the gap and require delegated authority for exceptions |
| Cancel before the first item | Empty Incomplete | Preserve cancellation and incomplete coverage |
| Cancel with stronger findings | Review or Block still wins | Preserve both severity and cancellation |
| [Synthetic older plan](../../experiments/baseline/older-plan.json) without final model evidence | Deserialises, cannot confirm required AI review | Refuse unattended installation |

The controlled cancellation test sets the engine's cancellation flag before reading. The live cancellation test checks the cancellation flag and minimum severity because the number of items already processed depends on scheduling. The older response is a synthetic compatibility example.

Recorded against `5fc47385c9a2e716cfa55c14d4855fb57e9b121b` plus the test changes, macOS 27.3 arm64, rustc and Cargo 1.100.1. The SHA-256 values below identify the fixture definitions and the older plan in command order.

```text
43a7b5bed9b8290fe9da976e44060911d0c142d9f006e98c1137c99d3c2fcf49
4972444f9a4de03d7156f877e5014bc6316b9e865d5b9c90812640f2de72d774
```

## Accepted M8 action matrix

**Target for 0.4.0.** Evaluate these conditions against the prepared subject. Distinguish the raw finding from the effective verdict and permitted action. Preserve all original evidence.

| Condition | Interactive | Unattended |
| --- | --- | --- |
| Subject absent, invalid tree, unavailable required trial evidence or expired plan | Stop and obtain a new valid plan | Refuse |
| Effective Block or protected restriction | Refuse | Refuse |
| Effective Review | Ask for explicit confirmation if permitted | Refuse |
| Incomplete coverage or missing required review | Explain the missing evidence and ask only where policy allows a human decision | Refuse |
| Effective Pass, all required evidence confirmed | Present normal plan | Eligible under applicable policy |

A named requirement may be protected against manual override. Confirmation alone never clears a block. A separately authorised exception can affect only its exact finding under a delegating policy. It cannot make an unread file readable. Recompute the decision after applying permitted exceptions. Preserve the underlying severity, covered evidence, reason and expiry. Reject a changed subject or policy at application and require a new plan.

### Expected edge cases

- Empty discovery can yield an empty successful result. A nonempty explicit selection must account for each distinct identity, including those absent. Partial success does not erase gaps.
- Review plus failed AI still displays Review. The missing mandatory review independently prevents unattended installation. A stronger Block remains a refusal.
- A successful, attributable fallback or compatible cached review can count. A refusal, missing final model evidence, incomplete input or failed check cannot count as confirmation. Provider fallback reporting never authorises a different recipient.
- A terminal prompt is a client responsibility. Facts, permissions and eligibility come from the domain. After ambiguous delivery retry only classified safe reads automatically.

### Migration for automation

Before upgrading, identify scripts that equate `--yes` with acceptance of Review or Incomplete. Arrange a manual review path or narrowly scoped policy exception for eligible findings. Keep the same subject pinned between assessment and action. The installation plan must make its own decision. Use the candidate's published exit-code tests for migration. The expanded installation matrix has not yet shipped.

## Version boundaries

| Boundary | Compatibility rule |
| --- | --- |
| Product | Semantic versioning. Announce intentional pre-1.0 breaking changes in a minor release. Keep patches compatible. |
| Public JSON and SARIF | Test prior published examples independently of regenerated schema. Preserve rule IDs, semantics and suppression evidence. Version incompatible changes and give before-and-after examples. |
| Internal daemon | Pair the service and client. Today the handshake checks API version and package version. Independently validate builds sharing a package version. |
| Policy and storage | Version independently. Validate older data, retain originals until verification and document downgrade limits. |
| Rule and review definitions | Fingerprint relevant inputs for reproducibility and selective reassessment. Keep provider and prompt provenance. |

The [v7 snapshot](../../crates/skillscanner-api/schema/v7.json) and [schema test](../../crates/skillscanner-api/tests/schema.rs) check synchronisation. Regenerating a snapshot cannot prove compatibility. A new enum value can break exhaustive readers even when optional fields are tolerated. Review released fixtures before accepting a change. The supported historical window must be stated for each candidate.

[Current architecture](../../ARCHITECTURE.md) · [Decision records](../decisions/README.md)
