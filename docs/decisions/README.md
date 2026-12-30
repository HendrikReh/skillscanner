# Architecture decision records

All decisions below were accepted on 30 December 2026. Acceptance establishes direction. Check [current behaviour](../../ARCHITECTURE.md) or the [release history](../../CHANGELOG.md) before relying on a feature. The Q numbers identify the 48 questions in the design review. Some decisions affect more than one boundary.

| Decision | Delivery scope | Review questions |
| --- | --- | --- |
| [ADR 01 · Decisions and installation authority](01-decisions-and-installation-authority.md) | M8 · E02, E05, E06 | Q1, Q2, Q4, Q7, Q9, Q16, Q30 |
| [ADR 02 · Consent for external work](02-consent-for-external-work.md) | M8 · E03 | Q3, Q28 |
| [ADR 03 · Replay safety and uncertain outcomes](03-replay-safety-and-uncertain-outcomes.md) | M8 · E04, E13 | Q34, Q39 |
| [ADR 04 · Domain boundaries and typed evidence](04-domain-boundaries-and-typed-evidence.md) | M8 · E05, E09 | Q10, Q29, Q30, Q35 |
| [ADR 05 · Policy precedence and scoped approvals](05-policy-precedence-and-scoped-approvals.md) | M8 · E06, M11 | Q8, Q17, Q18 |
| [ADR 06 · Compiled extensions and shared facts](06-compiled-extensions-and-shared-facts.md) | M8 · E07, M9 | Q5, Q11, Q21, Q22 |
| [ADR 07 · Provider-independent AI evaluation](07-provider-independent-ai-evaluation.md) | M8 · E07, M10 | Q12, Q23, Q24 |
| [ADR 08 · Compatibility, persistence and audit](08-compatibility-persistence-and-audit.md) | M8 · E08, M9–M11 | Q19, Q20, Q25, Q31, Q32 |
| [ADR 09 · Measured performance and local diagnostics](09-measured-performance-and-local-diagnostics.md) | M8 · E10, M9 | Q13, Q14, Q36 |
| [ADR 10 · Independent detection evaluation](10-independent-detection-evaluation.md) | M8 · E11, M10, 0.9 | Q6, Q24, Q42, Q43 |
| [ADR 11 · Engineering and independent release review](11-engineering-and-independent-release-review.md) | M8 · E09, E11–E13 | Q15, Q33, Q34, Q35, Q40, Q41 |
| [ADR 12 · Product boundaries and phased delivery](12-product-boundaries-and-phased-delivery.md) | M8–1.0 | Q26, Q27, Q37, Q38, Q39, Q44, Q45, Q46, Q47, Q48 |

When changing a decision, add a new record describing context, options, consequences and verification. Link both records and mark the previous one superseded. Preserve its historical rationale. Track implementation and blockers in [Beads](../../ROADMAP.md).
