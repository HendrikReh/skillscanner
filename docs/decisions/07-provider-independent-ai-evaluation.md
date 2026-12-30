# ADR 07 · Provider-independent AI evaluation

**Accepted · 30 December 2026** · M8 · E07, M10

Review decisions Q12, Q23, Q24

## Context

Provider transport, security evidence and usefulness comparisons have different outputs and failure modes.

## Decision

Separate model transport, validated review and benefit evaluation. Wrap the existing provider first. Add explicit offline, local and cloud strategies. The first new adapter is local. Defer escalation and multiple independent models until baseline evidence supports them. Never silently change a recipient.

## Alternatives considered

A single provider-specific pipeline makes comparison and independent evaluation difficult. Automatically falling back from local to cloud violates consent.

## Consequences and verification

Expose provider-reported model changes, completion, refusal and reuse. Keep comparisons outside the security verdict. Evaluate each recommended model with controlled inputs and report [quality and cost](../evaluation/README.md).

[Decision index](README.md)
