# Parser fuzzing

The engine uses Proptest in unit tests. Every normal workspace test run checks the fixed file corpus and
32 generated cases for each of four properties with seed `20261225`. The [nightly workflow](../.github/workflows/parser-fuzz.yml)
runs 1,024 cases per property at 03:37 UTC or on manual dispatch. The GitHub run ID is the seed, so a rerun
uses the same inputs. The job has a 30-minute timeout, including compilation.

| Property | What it checks |
| --- | --- |
| `files` | Edits JSON with comments, TOML, YAML, Markdown with front matter, shell, Python, JavaScript and TypeScript. The scanner must account for each file, including unreadable data. |
| `settings` | Equivalent JSON, TOML and YAML must preserve the same MCP server name, command and enabled state. |
| `archives` | Stored and deflated ZIP files must preserve paths, content and file modes. Truncating the archive before its end record must produce an error. |
| `guest_frames` | The recorder decoder must preserve fields and frame boundaries, count bytes and events, and reject partial bodies and mistyped fields. |

These are bounded property tests with generated inputs. They use synthetic data, temporary archives and
in-memory recorder messages. They do not execute the generated scripts, run a VM or contact a model.

## Reproduce a run

Use the same revision and lockfile. Replace the example seed with the run ID from the log.

~~~sh
SKILLSCANNER_FUZZ_SEED=1784304281 SKILLSCANNER_FUZZ_CASES=1024 \
  cargo test --locked -p skillscanner-engine --lib parser_fuzz -- --test-threads=1 --nocapture
~~~

Use a decimal unsigned 64-bit seed and 1 to 4,096 cases per property. Remove both variables for the default run.

## Retain a regression

Proptest tries up to 512 shrink steps per failure. Each property has a separate file under
`crates/skillscanner-engine/proptest-regressions/`. The line contains the replay seed and a comment
describing the reduced input. The nightly job keeps these files as a regression artifact for 30 days
when a failure produces one. A hard timeout may leave only the run ID and log.

Copy the new seed line into the corresponding file, preserving any existing cases. Rerun the test
before and after the fix, then commit the reviewed regression with the fix. Saved seeds replay before
new cases. If the generator needs to change, preserve the reduced input as an explicit unit test first,
because the same seed can produce a different input with a new strategy.
