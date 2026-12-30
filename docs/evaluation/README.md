# Detection and model evaluation

Use the [measured results](../detection.md) for the history of rule changes. This document defines comparisons for future candidates. The [frozen split procedure](../../experiments/skilltrustbench/README.md) governs corpus handling. Never run or install untrusted benchmark skills.

## Development reference

The [recorded environment run](../../experiments/skilltrustbench/environment.json) used 438 measured cases. Three potential overlaps were excluded and 115 reserved cases remain unscored. This is a historical regression reference. It is not a new measurement of HEAD.

| Metric | Definition | Recorded | Provisional 1.0 objective |
| --- | --- | ---: | ---: |
| Alert recall | Review or Block among suspicious and malicious | 237 / 306 = 77.5% | ≥ 90% |
| Alert precision | Suspicious or malicious among Review or Block | 237 / 246 = 96.3% | ≥ 95% |
| Malicious passes | Pass among malicious | 27 / 250 = 10.8% | ≤ 3% |
| Normal blocks | Block among normal | 0 / 132 = 0% | ≤ 1% |
| Coverage gaps | Cases with at least one gap, regardless of verdict | 138 / 438 = 31.5% | ≤ 15% |

The scanner blocked 56 of 250 malicious cases. Review also counts as an alert and requires judgement. An Incomplete verdict counts as a missed alert. Count gaps separately, including those behind Review or Block. Never optimise for a particular block rate.

## Release comparison

Pin the candidate, reference binary, fixture manifest, split, policy and measurement protocol. Compare matched cases and publish the full decision matrix with counts, class and category breakdowns, coverage, wall time and peak memory. Flag offsetting changes even when totals are unchanged. Report the denominator for every proportion. Use 95% intervals with the method stated. For related items, resample by family where possible and describe correlation and small groups. Mark undefined metrics when their denominator is zero.

Routine CI uses synthetic fixtures. Development measurements use the approved development partition. A new false pass or false block requires the [independent disposition process](../development/release-gates.md). Value changes in terms of risk, user workload and remaining unknowns.

Keep the reserve away from engineering, threshold selection and prompt tuning. Freeze a candidate and protocol before the formal independent evaluation. Separate evaluation authority from development. After results guide development, retire that set from independent claims. Obtain a further independent corpus and check for overlap before generalising beyond these data.

## AI review comparison

Use controlled, authorised material and a fixed static baseline. Give each provider the same eligible cases under a documented prompt version, model and settings. Track newly detected cases over the static baseline, changes in precision and recall, refusal and valid completion rates, unsupported allegations, evidence locations, disagreement across repeated runs, latency, peak local resources and cloud charges. Report failures as outcomes. Separate cached and fresh attempts and report the actual model used.

Do not upload the offline benchmark corpus to a model provider. A usefulness trial measures task performance separately. A security review can add concerns. It cannot remove deterministic evidence. A local strategy may never silently escalate to cloud review.
