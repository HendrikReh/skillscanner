# ADR 01 · Decisions and installation authority

**Accepted · 30 December 2026** · M8 · E02, E05, E06

Review decisions Q1, Q2, Q4, Q7, Q9, Q16, Q30

## Context

A single severity cannot express both review completeness and permission to install. Different clients also need different prompts.

## Decision

Keep one deterministic assessment in the engine. Supply time, policy, evidence and mode explicitly. Source trust, integrity, coverage and content risk remain distinct inputs. Account for explicitly selected subjects. AI may raise Review by default. A required AI review can prevent unattended installation, even when another finding controls the displayed severity.

## Alternatives considered

Duplicating the predicate in each client makes semantics drift. Treating an AI response as sufficient for a block would give model variation direct authority over enforcement.

## Consequences and verification

Preserve the complete reason set. Test every row of the [action matrix](../reference/contracts.md) on both transports. A trusted source cannot clear a finding. Changing the wording of a confirmation dialog cannot change a decision.

[Decision index](README.md)
