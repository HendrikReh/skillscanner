# ADR 10 · Independent detection evaluation

**Accepted · 30 December 2026** · M8 · E11, M10, 0.9

Review decisions Q6, Q24, Q42, Q43

## Context

Development-set improvements can overstate generalisation and average scores can hide individual regressions.

## Decision

Track case transitions, denominator changes and coverage. Keep the existing 115 reserved cases unscored during development. Freeze candidate, protocol and independent data before formal evaluation. Publish uncertainty and sample counts. Preserve another independent corpus for broader claims.

## Alternatives considered

Tuning against the reserve destroys its value as independent evidence. A block-rate target would reward unjustified escalation.

## Consequences and verification

New false passes and false blocks hold a release pending documented independent assessment. Validate the comparison using synthetic fixtures. [Targets](../evaluation/README.md) are provisional until measured.

[Decision index](README.md)
