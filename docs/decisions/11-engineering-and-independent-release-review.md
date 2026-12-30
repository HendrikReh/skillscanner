# ADR 11 · Engineering and independent release review

**Accepted · 30 December 2026** · M8 · E09, E11–E13

Review decisions Q15, Q33, Q34, Q35, Q40, Q41

## Context

Implementation, tests and self-review can share the same mistaken assumption.

## Decision

Require example tests, generated invariants and controlled failure cases where applicable. Update documentation with behaviour. Require an independent review context for changes to trust boundaries and human approval for changes to fundamental guarantees. Run the [release gates](../development/release-gates.md) against an identified candidate.

## Alternatives considered

One self-review or a coverage percentage alone cannot verify recovery, privacy or interoperability.

## Consequences and verification

Keep evidence of tests, exceptions, owners and release decisions. No claim of passing an unavailable check. Apply the [Rust standards](../../CONTRIBUTING.md) to new and substantially modified code.

[Decision index](README.md)
