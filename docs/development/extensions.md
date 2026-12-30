# Extending the scanner

Use [current module ownership](../../ARCHITECTURE.md) when editing today's code. The compiled interfaces below are the agreed direction for M8. They do not imply an available dynamic plugin API.

## Agents

First establish the agent version, what loads by default, how settings alter loading and what can run automatically. Record sources and distinguish observation from documentation in [agent behaviour](../agent-behaviour.md). For plain skill folders, try [extra folders](../../README.md#your-own-folders-and-rules) first.

| Question | Existing touchpoint |
| --- | --- |
| What identity appears in reports and filters? | [Agent enum, labels and enumeration](../../crates/skillscanner-api/src/lib.rs) |
| Where does discovery look and who shares the result? | [Locations and discovery](../../crates/skillscanner-engine/src/agents/mod.rs), [configuration](../../crates/skillscanner-engine/src/config.rs) and [overlap](../../crates/skillscanner-engine/src/evaluate/overlap.rs) |
| What can be switched off, installed or restored? | Agent-specific discovery module, [destinations](../../crates/skillscanner-engine/src/install.rs) and [actions](../../crates/skillscanner-engine/src/actions.rs) |

Test a disposable home with default and moved folders, shared readers, absent configuration, disabled content and unsupported operations. Exercise installation and recovery only where supported. The planned adapter matrix should make every supported combination explicit.

## Analysers and rules

Start with [rule definitions](../../crates/skillscanner-engine/src/rules.rs) and [analysis](../../crates/skillscanner-engine/src/analyse). Give each rule a stable ID, category, default severity, applicability, evidence requirements, remediation, positive sample and benign counterpart. Keep version metadata tied to changes in detection behaviour. Check [rule tests](../../crates/skillscanner-engine/tests/rules.rs) and per-case deltas. Preserve uncertainty when language semantics cannot be resolved.

Parse each input once where practical. In M9, produce shared observations for file operations, processes, communications, credential access, configuration changes, automatic starts and unknown behaviour. Preserve language-specific evidence and source positions. A declared capability, inferred operation and guest observation carry different evidence. None alone establishes that all possible runtime behaviours were covered.

## Model providers

The existing [online module](../../crates/skillscanner-engine/src/online/mod.rs) coordinates external checks. Introduce a provider adapter for transport and usage, a reviewer for grounded findings and a separate evaluator for usefulness. A recording fake should exercise a complete reply, refusal, cancellation, invalid output, a model change and a cache hit. Compare recipient and payload against the grant on every fresh send. Never infer provider consent from a stored result.

Document any new data recipient in the [user guide](../../site/guide.html) and [threat model](../../THREAT_MODEL.md). Use the [model evaluation protocol](../evaluation/README.md) before recommending a provider.
