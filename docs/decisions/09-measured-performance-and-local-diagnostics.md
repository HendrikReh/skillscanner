# ADR 09 · Measured performance and local diagnostics

**Accepted · 30 December 2026** · M8 · E10, M9

Review decisions Q13, Q14, Q36

## Context

An isolated CLI run cannot predict responsiveness when the app, watcher and service share resources.

## Decision

Measure representative workload distributions before tuning. Add opt-in local structured tracing and diagnostics. Separate timing output from report stdout. Require separate authority to probe external providers. Introduce a persistent analysis cache only if a measured workload warrants it.

## Alternatives considered

Increasing worker counts without resource evidence can worsen peak memory. Reusing an old final decision would ignore current policy and time.

## Consequences and verification

Follow the [measurement protocol](../development/performance.md). Recompute eligibility and policy on every decision. Test diagnostic output with harmless private markers. Never send diagnostics automatically.

[Decision index](README.md)
