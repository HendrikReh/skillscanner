# Independent detection benchmark

[SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/blob/main/README.md)
by cuhk-zhuque and collaborators, fixed 556-case v1.1 subset, [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/).
This is an offline, noncommercial research evaluation. The [baseline](baseline.json) contains aggregate
measurements only. See [detection results](../../docs/detection.md#skilltrustbench) for interpretation.
The full v1.0 release overlaps this subset and has different labels. Never combine them.

## Reproduce on macOS

Use a disposable, restricted environment with no secrets and a trusted checkout. Some cases contain real
malicious code. Keep the archives opaque. Never install, import, extract or run the skills. No online
scan, agent, model or trial is needed. The runner requires macOS sandbox support and Python 3.10+.
Use only for purposes permitted by the dataset terms.

From the repository root, build the trusted scanner and generate the same development fixtures used in
the original comparison. The following subshell deletes its temporary inputs on exit.

```sh
(
  set -eu
  umask 077
  inputs=$(mktemp -d /private/tmp/skilltrustbench.XXXXXXXX)
  trap 'rm -rf "$inputs"' EXIT
  cargo build --locked --release -p skillscanner-cli
  SKILLSCANNER_SAMPLES="$inputs/fixtures" cargo test --locked -p skillscanner-engine --test attacks
  base=https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/resolve/ef338a55117c6039de7f408c24b3f05eedf0a6e3
  curl --proto '=https' -fsSL "$base/data/evaluation_subset_556_v1_1.jsonl" -o "$inputs/labels"
  curl --proto '=https' -fsSL "$base/skilltrustbench_556_v1_1.zip" -o "$inputs/cases.zip"
  curl --proto '=https' -fsSL https://codeload.github.com/NVIDIA/SkillSpector/zip/c41a67a6e4a1832d0af964e4880f3f930863f602 -o "$inputs/previous.zip"
  python3 -IBS experiments/skilltrustbench/benchmark.py "${CARGO_TARGET_DIR:-target}/release/skillscanner" "$inputs"
)
```

[The runner](benchmark.py) checks SHA-256 digests of the three downloads and the generated fixtures.
It applies a deny-by-default sandbox before parsing the inputs, denies networking and allows execution
only of the supplied scanner. Each invocation gets a fresh home and a neutral `case.zip` written to
that home, containing just the package files. Only `scan --offline --format json` runs.
A changed input or split, failed scan, timeout, empty report or inconsistent exit status aborts the run.
For ordinary CI, `python3 -B -m unittest discover -s experiments/skilltrustbench` uses synthetic data only.

## Frozen split

The release lacks a family ID. Before scoring, group cases transitively by any of these signals.

- Equal normalized name lines or matching normalized file contents (the skill document or files of at least 256 bytes).
- At least 65% of the smaller set of five-word sequences shared between skill documents, with at least
  30 distinct sequences in both. Normalization lowercases ASCII and collapses whitespace.

Exclude a whole group if it matches the local development fixtures or any skill document in
[SkillSpector's test fixtures](https://github.com/NVIDIA/SkillSpector/tree/c41a67a6e4a1832d0af964e4880f3f930863f602/tests/fixtures).
This conservative heuristic may group unrelated packages and miss rewritten ones. It cannot prove
independence from every source used during development.

Reserve groups where the SHA-256 of `skillscanner-8ah:` plus the smallest case ID, read as a
big-endian integer, is divisible by five. No judgments or predictions enter this choice.
Only grouping and integrity checks process reserved data. The runner checks the fingerprint of all
three lists before invoking the scanner. It offers no way to score the reserve. Keep those 115 cases
for a future milestone. The measured set is now a regression baseline.

## Reading the baseline

The December 2026 run used the local M7 snapshot based on `f30bb76dc14b15175847bd3c56321bce59ddba8f`,
API v7, Rust 1.100.1, release profile, macOS 27.3 arm64. The working tree included uncommitted changes.
The SHA-256 of the source manifest was `6ca7c0a63ac032aba7a5f9e5a6c8ca69d371987f34442978f60c49d563dbff55`.
The manifest is one `sha256sum`-style line per file (two spaces before each relative path, LF terminated)
for `Cargo.toml`, `Cargo.lock` and files under `crates/`, sorted by path components. The JSON records
the release binary digest and the split fingerprint. Both runs produced identical counts. The JSON
uses the second run's timing and memory. Seconds sum wall time for all child processes, including
startup, excluding dataset preparation. Peak bytes are macOS child-process maximum RSS.

- `classes` evaluates each judgment against its corresponding decision. An incomplete decision
  predicts no class and still counts against recall.
- `flagged` counts review or block against suspicious or malicious. `categories` repeats that
  calculation within each base category. For every score, precision is `tp / predicted` and recall
  is `tp / actual`. A zero denominator yields `null`.
- `risk_vs_normal` compares each risk-tagged subset with all measured normal cases. A package can
  carry multiple tags. This measures whether it raised any alert, even for an unrelated reason.
  The scanner does not predict SkillTrustBench tags. Do not sum these rows or compare them with
  tag classification scores.
- `partial` includes coverage gaps even when the most severe decision is review or block.
  A false block is a normal case that received a block.

## Follow-up measurement

[The recall run](recall.json) used the same runner, input digests, split and build settings.
The updated M7 source manifest digest was
`7a08cd2e7095aa4982edd3142db966e31e100ac2f79ab9c0afe302f979dc28ae`.
Compare the [before and after counts](../../docs/detection.md#offline-recall) as a regression
check. We used aggregate indicators from the measured split to choose behaviors to test. Keep
the original baseline and the split fingerprint unchanged for subsequent comparisons.

## Coverage measurement

[The coverage run](coverage.json) used the same build settings, downloads and frozen split.
The source manifest digest was `d17d5453d0cfced860de056cd05900da54b1dee0d8dc13a91f6ef6b81a3e6edd`.
The runner now records `gap_cases` for every decision, including reviews and blocks. Each package
counts once per applicable cause. The labels group scanner messages without saving filenames,
package names or diagnostic text. Unrecognized reasons count as `other`.

We reran the recall binary with the new counters and reproduced the published scores. See
[offline coverage](../../docs/detection.md#offline-coverage) for the comparison. The earlier JSON
files retain their original format.

## File operation checks

[The file operation run](file-operations.json) used the same runner, input digests, frozen split
and build settings. The source manifest digest was
`f979ca94fa9729c964cdcf859b3cdb0b83b1de29fc9a413f07c7a571a0cc6ae8`.
The previous binary reproduced the counts in [coverage.json](coverage.json). We compared
decisions, review and block counts by rule, and coverage gap categories for each measured
package. The fully scanned subset includes only results where the runner returned `partial` as
false. It contained the same 300 cases in both runs. See [the comparison](../../docs/detection.md#file-operations) for aggregate changes.
We used the measured split to choose behaviors to test. The 115 reserved cases remain unscored.

## Subprocess transfer checks

[The transfer run](transfers.json) used the same build settings, runner and pinned inputs.
The source manifest digest was
`e18deb6f5cbd84ff50ab42ae50078e5eab62ceb6a8682f2d58b3a8538fe5337d`.
The previous release build reproduced the scores in [file-operations.json](file-operations.json).
We compared alert counts by rule and severity, decisions and gap categories for each measured
package. See [subprocess transfers](../../docs/detection.md#subprocess-transfers) for the results.
The measured split guided development. The 115 reserved cases remain unscored.

## Environment variable checks

[The environment run](environment.json) used the same build settings, runner and pinned inputs.
The source manifest digest was
`c3a5dac501ec158ceef5bde1e68039aed3dbfd6fa07edd6e89eabc106d96c0b6`.
The previous binary reproduced the scores in [transfers.json](transfers.json). We compared
alerts by rule and severity, decisions and coverage gap categories for each measured package.
See [environment variables](../../docs/detection.md#environment-variables) for the changes.
We used the measured split during development. The 115 reserved cases remain unscored.
