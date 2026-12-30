# ADR 08 · Compatibility, persistence and audit

**Accepted · 30 December 2026** · M8 · E08, M9–M11

Review decisions Q19, Q20, Q25, Q31, Q32

## Context

External readers and recovery records can outlive any running daemon. Replaying a model request cannot reliably recreate a past decision.

## Decision

Use semantic product releases, public JSON and SARIF compatibility tests and an internal paired service protocol. Version policy and storage independently. Fingerprint rules and review definitions. Introduce SQLite behind a boundary for new metadata, with recovery copies and VM images remaining files. Separate append-only local audit events from operational undo records. Export is optional and later.

## Alternatives considered

Replacing old recovery files immediately would couple storage adoption to restoration. An API snapshot alone cannot test prior consumers.

## Consequences and verification

Preserve original data until validation, interrupt and resume migrations, and test prior records. Keep provenance sufficient to explain outcomes, with redaction and configurable retention. A user-controlled log cannot guarantee resistance to account compromise.

[Decision index](README.md)
