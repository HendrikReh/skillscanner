# Release readiness

**Accepted process for M8 onward.** The current workflows automate only part of this matrix. A candidate needs evidence for the entire applicable matrix. Keep one readiness record per candidate in Beads or the reviewed release record. Never include sensitive reproductions or provider credentials.

## Candidate evidence

Record the tag proposal, full revision, release scope, host and toolchain matrix, artifact digests, relevant issue IDs and independent reviewer. For each row supply pass, hold or justified non-applicability, the test command or run URL, observed outcome and responsible reviewer. An unavailable required test remains a hold. Re-run affected checks after changing the candidate.

| Gate | Evidence to accept |
| --- | --- |
| Build and style | Both Rust workspaces on supported platforms, locked builds, formatting and strict Clippy. Linux covers the root workspace. |
| Unit, integration and parity | Mandatory suites pass. Compare in-process and socket results for the same fixtures, including cancellation, missing identities and failure precedence. |
| Security properties | Mandatory gaps preclude Pass, offline forbids external communication, changed content invalidates approval, protected restrictions survive delegation, and apply is single-use. |
| Failure and recovery | Simulate dropped replies, cancellation, provider failure, partial writes and interrupted upgrades. Verify retained evidence and recovery bytes in disposable storage. |
| Dependency and supply chain | Review [advisories, licences and notices](../dependencies.md). No unresolved disallowed findings. Validate proposed exceptions independently. |
| Detection and performance | Attach [case transitions](../evaluation/README.md) and [comparable measurements](performance.md). Explain material deltas and record the disposition of each regression. |
| Compatibility | Verify JSON and SARIF consumption, policy upgrade, data recovery, service version checks and script-facing exit behaviour against [supported contracts](../reference/contracts.md). |
| Specialised environments | Record relevant guest and Apple Silicon trial results for VM changes. Use provider fakes routinely. For changed live integration claims, record an authorised controlled check, model, date and result. Keep paid and external work opt-in. |
| Documentation and accessibility | Verify links and source archive navigation, examples and help. Exercise keyboard-only navigation, focus, readable status and warning text, accessible labels, light and dark appearance, confirmation and cancellation. |
| Independent review | Record an independent review of trust, actions, credentials, hooks, service, guest, persistence, online or release changes. Fundamental trust changes require human approval. |
| Artifact integrity | Exercise the packaging fixture, inspect allowed contents, compare digests and follow [release verification](../releases.md) for actual artifacts, including applicable provenance and signing checks. |
| Release disposition | No unresolved release blockers. Record remaining limitations, migration instructions, recovery or downgrade plan and human go or hold decision. |

## Regression and exception policy

A new false pass or false block puts a candidate on hold even if overall metrics improved. Investigate the specific case and record an independent decision. Explain whether it is a defect, a corrected label or a deliberate policy change. An approved exception needs evidence, affected scope, reviewer, expiry or review date and follow-up issue. Exceptions never convert a failed test into a pass. Unexplained regressions, broken mandatory invariants and missing required verification block release.

For 0.3.x select only compatible fixes after reviewing the diff against the previous tag. For 0.4.0 exercise the unattended migration separately. Readiness review, publication authorisation and verification of published assets are distinct stages. Keep candidate evidence and post-publication verification separate.

## Review sequence

The implementer supplies the specification, change, diagnostics and test evidence. A reviewer with fresh context examines the outcome and alternatives, using a different reviewer or model where practical. The maintainer resolves objections, confirms trust changes and authorises release separately. Verify the artifact against the reviewed revision before advertising it as verified.
