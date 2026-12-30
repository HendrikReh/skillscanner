# ADR 04 · Domain boundaries and typed evidence

**Accepted · 30 December 2026** · M8 · E05, E09

Review decisions Q10, Q29, Q30, Q35

## Context

Presentation wording and transport details change more often than security semantics.

## Decision

Introduce internal modules with an I/O-free domain, explicit context and typed gap and error categories. Application workflows own side effects through interfaces. Adapters map domain outcomes to wire types and human text. A stored trial gap remains recognisable in every language.

## Alternatives considered

One crate per concept creates release and build overhead. Rewriting the whole engine would entangle unrelated behaviour changes.

## Consequences and verification

Keep dependency checks in CI where enforceable. Use module visibility and review for boundaries within a crate. Vary text, time, order and transport in tests. Extract a crate only where it buys meaningful isolation.

[Decision index](README.md)
