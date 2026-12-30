# Skillscanner roadmap

**Accepted direction · 30 December 2026.** Versions are provisional release targets. [Changelog](CHANGELOG.md) covers shipped and unreleased changes. [Architecture](ARCHITECTURE.md) describes the reviewed implementation. [Target design](docs/architecture/target.md) describes what changes and why.

## Release sequence

| Target | Scope | Exit evidence | Local Beads reference |
| --- | --- | --- | --- |
| 0.3.x | Compatible corrections eligible for a maintenance release | Review each fix against the last tag. Defer breaking behaviour. | `skillscanner-2rs.1` |
| 0.4.0 · M8 | Hardening and architecture consolidation | Complete the [release gates](docs/development/release-gates.md) and document changes to unattended installation. | `skillscanner-2rs.2` |
| 0.5.0 · M9 | Shared facts, capability catalogue, structured metadata and local audit | Detection parity and restart-safe migration. Retain recovery files. | `skillscanner-tml` |
| 0.6.0 · M10 | Local AI and independent provider evaluation | Measured incremental value and explicit recipient selection. | `skillscanner-sks` |
| 0.7.0 · M11 | Delegated policies, optional audit export and Linux core parity | Scope enforcement, offline use and platform coverage verified. | `skillscanner-z4l` |
| 0.8.0 · M12 | Stabilise public contracts and operations | Consumer, recovery and upgrade rehearsals. | `skillscanner-saw` |
| 0.9 series | Release candidate phase | Frozen protocol and independent evaluation. | `skillscanner-t7g` |
| 1.0.0 | Supported public guarantees | Publish measured limits, support matrix and compatibility policy after readiness review. | `skillscanner-zl5` |

## M8 execution

The [assessment](docs/reviews/2026-12-30.md) explains the priorities. Major unrelated features wait until M8 is complete. Keep the main branch releasable. Deliver fixes in small changes with independent tests, documentation and clear ownership. An epic describes scope. Work on its child tasks in dependency order.

| Epic | Priority | Scope | Beads |
| --- | --- | --- | --- |
| E01 | P1 | Establish contract and performance baselines | `skillscanner-b1t` |
| E02 | P1 | Account for requested items and refresh results | `skillscanner-4yu` |
| E03 | P1 | Scope consent and disclose provider communication | `skillscanner-8xu` |
| E04 | P1 | Classify retries and reconcile uncertain outcomes | `skillscanner-148` |
| E05 | P1 | Model typed evidence and review completeness | `skillscanner-7lf` |
| E06 | P1 | Centralise enforcement and scoped approvals | `skillscanner-5iq` |
| E07 | P2 | Establish compiled agent, rule and provider interfaces | `skillscanner-at6` |
| E08 | P1 | Verify public compatibility and upgrades | `skillscanner-sx7` |
| E09 | P2 | Generate invariant tests and inject controlled failures | `skillscanner-suu` |
| E10 | P2 | Measure representative workloads and add local diagnostics | `skillscanner-ob0` |
| E11 | P1 | Evaluate per-case changes and gate releases | `skillscanner-0v9` |
| E12 | P2 | Check examples, packaging and contributor guidance | `skillscanner-ba4` |
| E13 | P1 | Assess patch and minor candidates separately | `skillscanner-2rs` |

Start with `bd ready --label m8 --type task`. Use `bd show skillscanner-b1t.1` for the contract baseline and `bd show skillscanner-b1t.2` for the timing baseline. These can proceed independently. Beads holds changing status, blockers and detailed acceptance criteria. The identifiers refer to the project database and may be unavailable in a source distribution.

### Order of work

1. **M8.0** establishes reference outcomes and generated performance inputs. Preserve old and intended behaviour separately.
2. **M8.1** addresses explicit selections, consent and transport ambiguity in parallel. Assess a compatible maintenance candidate as soon as these paths have regression tests.
3. **M8.2** establishes typed evidence and common decisions. Capture released schema fixtures before changing public contracts.
4. **M8.3** introduces narrow compiled extension interfaces. Coordinate shared types before migrating one implementation per boundary.
5. **M8.4** exercises policy, migration, transport and recovery properties with controlled failures.
6. **M8.5** evaluates mixed workloads, diagnostic privacy and decision changes. Baseline collection can start earlier.
7. **M8.6** reconciles documentation and candidate behaviour. Record an explicit release or hold decision. A readiness assessment does not publish artifacts.

## Boundaries

Keep the core local and independently usable without a mandatory account, telemetry or hosted management service. macOS and Linux are core architecture targets. Linux still has [coverage gaps](README.md#use-it-on-another-system). The desktop remains macOS-first and VM trials require Apple Silicon. Reconsider Windows and other VM backends when demand and test capacity justify support.

Reconsider microservices only for independent deployment, distributed work for measured capacity limits, dynamic plugins for extension needs compiled adapters cannot meet, and a policy language when declarative rules become inadequate. Central management needs a concrete organisational use case. SQLite adoption requires recovery evidence. Multiple AI reviewers need measured value. Continuous interception, endpoint protection and traffic control remain outside the core product.

See the [decision index](docs/decisions/README.md) for the alternatives and rationale.
