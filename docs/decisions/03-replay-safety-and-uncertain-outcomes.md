# ADR 03 · Replay safety and uncertain outcomes

**Accepted · 30 December 2026** · M8 · E04, E13

Review decisions Q34, Q39

## Context

A disconnected service may already have accepted work. An absent reply says nothing about whether a paid job started.

## Decision

Classify every request exhaustively. An unambiguously unsent operation may connect normally. After uncertain delivery automatically replay only explicitly safe reads. Surface an unknown outcome for starts and mutations, with a way to inspect the job or history where available. Consume prepared actions once.

## Alternatives considered

Transparent retry of every start risks duplicated work. Persistent deduplication keys require lifecycle and storage design. Introduce them only for a demonstrated need for automatic replay.

## Consequences and verification

Drop a simulated reply after dispatch and assert one start, no second apply and an actionable response. Exercise safe read reconnection separately. Patch candidates must preserve supported wire contracts.

[Decision index](README.md)
