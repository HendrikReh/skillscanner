# ADR 12 · Product boundaries and phased delivery

**Accepted · 30 December 2026** · M8–1.0

Review decisions Q26, Q27, Q37, Q38, Q39, Q44, Q45, Q46, Q47, Q48

## Context

The product can improve assessment and enforcement without assuming responsibility for all runtime behaviour.

## Decision

Keep local assessment, installation control, hooks, monitoring and isolated trials in scope. Use macOS and Linux as core targets. Deliver small independently verifiable changes. Separate compatible maintenance fixes from stricter defaults. Maintain decisions in Git and execution dependencies in Beads.

## Alternatives considered

A single rewrite or premature enterprise infrastructure would delay correctness fixes. Continuous interception would require a distinct product decision.

## Consequences and verification

Follow the [roadmap](../../ROADMAP.md) and defer unrelated major features through M8. Milestone numbers are planning targets. Release only against evidence. Revisit postponed work when specific demand is known.

[Decision index](README.md)
