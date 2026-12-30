# ADR 06 · Compiled extensions and shared facts

**Accepted · 30 December 2026** · M8 · E07, M9

Review decisions Q5, Q11, Q21, Q22

## Context

Agent knowledge spans discovery, installation and readers. Analysers should be able to contribute equivalent evidence without repeatedly parsing the same file.

## Decision

Register compiled agent adapters and rule metadata. Share parse results and progressively introduce language-independent facts for observable operations, uncertainty and provenance. Distinguish declared, inferred and guest-observed capabilities in a versioned catalogue. Keep language-specific semantics when translation would lose meaning.

## Alternatives considered

Dynamic loading increases the trusted executable surface. A universal compiler would create a second large product to maintain.

## Consequences and verification

Prove one adapter and one rule family against existing fixtures before migrating another. Compare coverage and timings. An unknown operation remains unresolved. See [extension contracts](../development/extensions.md).

[Decision index](README.md)
