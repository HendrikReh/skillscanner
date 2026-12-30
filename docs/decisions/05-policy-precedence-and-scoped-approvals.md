# ADR 05 · Policy precedence and scoped approvals

**Accepted · 30 December 2026** · M8 · E06, M11

Review decisions Q8, Q17, Q18

## Context

Identical bytes can become riskier when a rule, dependency advisory or trusted restriction changes.

## Decision

Resolve built-in constraints, organisation, user and explicitly trusted project policy in that order. Lower scopes may tighten. Relaxation requires explicit delegation and cannot override protected constraints. Keep original severity and reason. Bind exceptions to subject, finding, evidence scope and expiry. Default to 90 days. Allow an explicitly chosen permanent personal grant only within policy.

## Alternatives considered

Global suppression would conceal unrelated findings. Universal expiry without reassessment would accept new risk until the deadline.

## Consequences and verification

Changing content invalidates its approval. New findings, increased severity and new advisories require reassessment. Relevant rule or policy changes trigger reevaluation. Cosmetic upgrades preserve applicable grants. Test with an injected clock. Organisation distribution belongs to M11.

[Decision index](README.md)
