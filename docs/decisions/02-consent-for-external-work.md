# ADR 02 · Consent for external work

**Accepted · 30 December 2026** · M8 · E03

Review decisions Q3, Q28

## Context

A cached result is useful evidence. The current item may have changed since that result was obtained.

## Decision

Keep local scanning independent of accounts, cloud services and telemetry. A fresh send requires specific authority covering the actual provider, operation and content version. Authorise a bounded payload before dispatch. Include recipient and cost implications in confirmation. Changed content, provider or purpose requires renewed authority unless an explicit trusted automation policy covers the exact request. Offline overrides all permissions.

## Alternatives considered

Remembering the last selected checkbox is convenient but grants more authority than the evidence supports. Asking before every cache read adds friction without protecting an external boundary.

## Consequences and verification

Use a recording fake to count transmissions during refresh, install and approval. A cache hit needs no new send. Git login permission, model review and usefulness evaluation remain separate. A local failure never triggers a cloud request.

[Decision index](README.md)
