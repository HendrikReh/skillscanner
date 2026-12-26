# Claude Opus 5.6 and cybersecurity safeguards

Imagine a release-notes skill that also reads a login file. A local rule flags the access.
You ask Claude for a second opinion. Claude declines. Should the scanner block the skill,
clear it, or tell you what it could still verify?

**Keep the finding and show the gap.** The file access is evidence about the skill. The refusal
tells us how far the review got. Treating the refusal as evidence of harm would penalise legitimate
security tools. Treating it as a clean review would hide a missing check.

This is how the development version of Skillscanner handles that distinction. The provider
behaviour described here comes from Anthropic's December 2026 System Card and API documentation.
The examples below illustrate possible responses. We have no measured refusal rate for security skills.

## Where Claude enters the picture

| Operation | What Claude sees | What can change |
| --- | --- | --- |
| Local scan, watch, Claude Code guard, ordinary VM trial | No request from Skillscanner | Local rules and recorded behaviour determine the findings. |
| Package lookup with `--osv` | No request to Claude | OSV can add package findings. |
| `scan --ai`, `install --ai`, `approve --ai` | Readable text and the capabilities the scanner identified | Claude can add a concern. A missing review prevents a pass. |
| `try --ai` | A task, skill material, command output and results from isolated machines | Claude compares usefulness. The comparison cannot change the safety decision. |

The two uses of Claude have different failure modes. A failed **review** leaves a gap in
coverage. A model change during a **comparison** can change how much the result tells you
about the skill, even if every request succeeded.

## Why a defensive review can trigger a safeguard

Anthropic describes three stages in [section 3.2, page 48][mitigations]. A first check looks
for cyber-related activity inside the model. A smaller classifier scores flagged traffic.
A separate model considers the cases that need further review. A request can reach the last
stage even when the person asking has a legitimate defensive purpose.

[Section 1.5, page 12][summary] acknowledges that the classifiers also catch a substantial
amount of defensive security work. [Sections 3.4 and 3.4.1, pages 57–58][coverage] draw a
distinction between looking for flaws in source code and doing so in compiled binaries.
Anthropic allows the former and restricts the latter. It also restricts some work that has
both defensive and offensive uses. The [release announcement][release] gives malware analysis
and reverse engineering as examples. Verified organisations can have different access.

Our review asks whether a skill acts against the user's interests. Comparing a description
with a short script is close to an ordinary code review. Explaining a suspicious script bundled
with a security tool may look more like malware analysis. We cannot predict the classifier's
decision from a file name or a local rule. We also cannot infer that a refusal was about
cybersecurity unless the provider supplies that category.

### What the reviewer actually receives

The [reviewer](../crates/skillscanner-engine/src/online/claude.rs) has no tools. The engine
sends numbered lines from [readable text files](../crates/skillscanner-engine/src/analyse/mod.rs)
and a list of observed capabilities. It masks recognised secrets and makes invisible characters
visible. It does not send compiled files for disassembly. Text can still contain private
information that the masking rules missed.

The author of a skill can write instructions aimed at the reviewer. Skillscanner tells Claude
to treat the files as untrusted data and asks for a file, line and quotation for each concern.
The engine checks the quotation against the text it sent. A missing quotation lowers confidence.
By default an AI concern asks for human review. Claude cannot remove local findings.

There are other ways to lose coverage. The text budget is 400,000 bytes including an allowance
for line numbers and paths. A file that does not fit is left out. A mask can also hide something
that might matter to the review. Either case can leave a review incomplete even when Claude
returned valid results. Check the reported reason before attributing a gap to a safeguard.

## A fallback and a final refusal mean different things

Skillscanner requests `claude-opus-5-6` and opts in to Anthropic's [default fallback routing][routing].
A classifier can decline a request and the provider can pass it to another model. The System Card
names Opus 4.8 as the usual cyber fallback at release. Routing can change. Read the model in the
report instead of hard-coding that pair.

| What happened | How to read the review |
| --- | --- |
| The requested model returned a valid answer | Check its concerns and any omitted content. An empty list means the model added nothing. |
| A second model returned a valid answer | The review can complete. The report retains the handoff and the model that answered. |
| The last model refused | The review has no usable answer. A fallback and a final refusal can both appear. |
| The stream broke after a handoff | The handoff remains visible. A broken connection alone does not count as a refusal. |
| The service was unavailable | The problem explains the failure. There may be no reported model or category. |

For a structured answer the engine uses only the last attempt. It can repeat a malformed
response once. A final refusal ends the request. A review of identical text can reuse a previous
answer within the same engine. The model details travel with it. A failed answer does not
populate the successful review cache.

## Read the decision and the review together

The [decision code](../crates/skillscanner-engine/src/scan.rs) gives findings priority over
coverage gaps. Here is what happens when the same AI review fails in three different scans of
a single item.

| Remaining evidence | Scan decision | Scan exit code | `install --ai --yes` if the review fails again |
| --- | --- | --- | --- |
| A blocking finding | `BLOCK` | 1 | Refused, exit 1 |
| A finding that needs a person | `REVIEW` | 1 | Stops, exit 3 |
| No finding above informational | `INCOMPLETE` | 3 | Stops, exit 3 |

The table assumes no other installation restriction or setup error. **An unattended install
checks the AI review in its own plan.** It does not rely on an earlier scan or just the decision
label. A complete review can come from a fallback or the cache. An older service that cannot
supply model details cannot confirm a complete review to the new CLI. Update the CLI and
service together.

In a terminal, `install --ai` without `--yes` asks whether to proceed if the review is missing.
An existing block still prevents installation. The app shows the check in the confirmation
dialog. Local installation without `--ai` keeps its existing rules. A successful install
means the files were installed. If automation requires a `PASS`, enforce that separately.

### Inspect a review in JSON or SARIF

The following example makes a **paid** request using your Claude account. Use only material
you are authorised to send. Save the scan exit code before inspecting the JSON with `jq`.

```sh
status=0
skillscanner scan ./release-notes --ai --format json > review.json || status=$?
printf 'Scan exit code %s\n' "$status"
jq '.items[] | {name: .item.name, decision,
    ai: [.lookups[] | select(.check == "ai") | {problem, reused, model_calls}]}' review.json
```

A successful handoff could produce this entry in `model_calls`.

```json
{
  "requested_model": "claude-opus-5-6",
  "model": "claude-opus-4-8",
  "fallback": true,
  "fallback_category": "cyber",
  "refusal": false,
  "refusal_category": null
}
```

- `problem` on the lookup describes missing coverage. Check it even when the decision is `REVIEW` or `BLOCK`.
- `reused: true` means the answer came from an earlier check. Count it once when measuring provider behaviour.
- Each entry records a request. A server-side handoff stays in the same entry. `model` is the last
  model reported, which can be known even when a stream fails. A missing category stays `null`.
- In SARIF, check `runs[].invocations[].toolExecutionNotifications[]` for `not-checked`.
  An incomplete lookup gets its own warning alongside any findings in `results`.

The [API v7 schema](../crates/skillscanner-api/schema/v7.json) makes the extra fields optional.
Older reports may have no model history. The provider's explanation and retry token are excluded
from this metadata. The rest of the report can still contain sensitive excerpts.

## When the skill appears to lose a comparison

Suppose you ask Claude to write release notes with and without a skill. Both machines start
from the same project. Only the first run reads the additional instructions. During that run
another model takes over. The judge prefers the second result.

| Phase | Example model history | JSON path under `provider_models` |
| --- | --- | --- |
| Optional task proposal | Opus 5.6 | `proposal[]` |
| First task with the skill | Opus 5.6, then Opus 4.8 | `tasks[0].with_skill[]` |
| First task without the skill | Opus 5.6 | `tasks[0].without_skill[]` |
| Independent judgement | Opus 5.6 | `tasks[0].judge[]` |

The judge saw the results in random order. That reduces order bias but cannot separate the
effect of the skill from the effect of the model change. The CLI and app warn when more than
one model was reported across the two worker runs. A change confined to the proposal or judge
is shown separately. Check whether the worker actually opened the skill, too.

The [worker](../crates/skillscanner-engine/src/online/worker.rs) can run up to 20 shell commands
per side in a fresh VM without internet. The engine sends command output to Claude from outside
the VM. The [judge](../crates/skillscanner-engine/src/trial/benefit.rs) receives the task,
answers and selected changed file contents. Isolation protects the host. The provider still
checks the requests. Only commands from the final attempt can run. A final refusal stops the
comparison and leaves the reported usage and model history available.

The summary flags in `provider_events` cover the entire comparison. Use the phase history to
locate an event, including one in an unfinished task. [How trials work](trials.md#comparison-with-claude)
explains the limits and cost accounting.

## What we have tested

The [offline provider fixtures](../crates/skillscanner-engine/src/online/tests.rs) feed simulated
streams through the SDK. They cover a fallback visible only in usage, an interrupted handoff,
a subsequent refusal with a different category, cache reuse and two tasks with different model
histories. [CLI tests](../crates/skillscanner-cli/tests/cli.rs) check that an unavailable
review leaves the installation untouched and remains visible in SARIF beside a blocking finding.

Two earlier live comparisons on a trivial task completed without a reported fallback or final
refusal. Those runs tell us very little about security reviews. To estimate impact, record
completed reviews, final refusals, successful handoffs and other failures separately for ordinary
and security-related skills. Exclude reused answers from request counts. Keep incomplete items
in the denominator when measuring coverage. Otherwise, a set of reviews that omits its hardest
cases can look better than it is.

For the provider's wire format, see [fallback responses][responses] and [refusal categories][categories].
The [detection results](detection.md) describe the separate, offline measurements.

[summary]: https://assets.claude.com/7996e9381a207d0a7254bfc3aa6d8a39cb4f5fa9.pdf#page=12
[mitigations]: https://assets.claude.com/7996e9381a207d0a7254bfc3aa6d8a39cb4f5fa9.pdf#page=48
[coverage]: https://assets.claude.com/7996e9381a207d0a7254bfc3aa6d8a39cb4f5fa9.pdf#page=57
[release]: https://www.anthropic.com/claude-opus-5-6-and-sonnet-5-6
[routing]: https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/server-side-fallback/requests
[responses]: https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/server-side-fallback/responses
[categories]: https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/reference/categories
