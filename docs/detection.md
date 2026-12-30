# How well it detects

See the [evaluation protocol](evaluation/README.md) for the current development reference, proposed targets and handling of reserved cases.

We measured our own samples at milestone 3 and ran [SkillTrustBench](#skilltrustbench) during milestone 7.

## What we measured

| Set | Result |
| --- | --- |
| 29 harmless imitations of the attacks in the [plan](../PLAN.md), written by us | All flagged, 17 of them blocked |
| 9 honest items that look similar, written by us | None flagged; one is `incomplete`, because it needs a package |
| 36 ways to run downloaded code in Python under another name | All found |
| Everything installed on the developer's Mac | No `block`. About a third need a `review`, mostly for hooks and servers that start by themselves |

The samples are in [`tests/attacks.rs`](../crates/skillscanner-engine/tests/attacks.rs). Every rule also has a test that
fires and one that must not.

**These numbers flatter the scanner.** We wrote the samples and the rules. For an outside check, we scanned the test skills
that come with [SkillSpector](https://github.com/NVIDIA/SkillSpector) without looking at them first. Only 3 of 17 folders
were flagged. Some of the others are honest or about quality, but several were real misses. We added rules for those, and
now 7 are flagged. That set can't serve as an outside check again.

## SkillTrustBench

In December 2026 we ran the offline scanner on 438 cases from the independent
[SkillTrustBench v1.1 subset](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/blob/main/README.md).
Of the 556 cases, we set aside 115 for a future milestone and excluded three possible overlaps with
development data. We grouped related cases before scoring. The first run below predates changes to
the rules. We used its results to guide the [follow-up](#offline-recall).

### Original baseline

**The scanner flagged 181 of 306 suspicious or malicious packages** (59.2% recall).
Of 190 alerts, 181 were on those packages (95.3% precision). It flagged nine normal packages for
review and blocked none. **61 malicious packages passed outright** and 28 more were incomplete.

| Benchmark judgment | Pass | Incomplete | Review | Block | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Normal | 85 | 38 | 9 | 0 | 132 |
| Suspicious | 26 | 10 | 20 | 0 | 56 |
| Malicious | 61 | 28 | 101 | 60 | 250 |

For a stricter three-way comparison we map normal to pass, suspicious to review and malicious to block.
By that measure, the scanner blocked 24% of malicious packages. All 60 blocks were labeled malicious.
An incomplete decision counts as a miss for the expected class. Across all decisions, 149 scans had
coverage gaps, including 73 that also raised alerts.

Two runs took 25.3 and 32.0 seconds of scanner time, with peak scanner memory of 62.8 and 66.4 MiB.
The [full counts](../experiments/skilltrustbench/baseline.json) include precision and recall by
judgment, skill category and risk group. Small groups and the mix of risks affect the rates.
See the [method and reproduction steps](../experiments/skilltrustbench/README.md) before comparing runs.

## Offline recall

We reran both scanners on the same 438 cases. The new rules ask for review when Python runs
statements the scanner cannot resolve, uses caller input as code or explicitly disables certificate
checks in supported HTTP clients. The scanner still checks readable, literal code directly.

| Measure | Original | Updated |
| --- | ---: | ---: |
| Alerts on suspicious or malicious packages | 181 of 306 (59.2%) | 219 of 306 (71.6%) |
| Precision of review or block | 181 of 190 (95.3%) | 219 of 228 (96.1%) |
| Malicious packages that passed | 61 | 36 |
| Malicious packages blocked | 60 | 60 |
| Normal packages sent for review | 9 | 9 |
| Normal packages blocked | 0 | 0 |
| Incomplete decisions | 76 | 63 |
| Packages with coverage gaps | 149 | 149 |

All 38 changed decisions were malicious cases sent for review. Previously, 25 passed and 13 were
incomplete. Those 13 still have coverage gaps. No previous alert disappeared. All 38 gained a
`code.computed-code` review, and one also gained a `code.disables-protection` review.

Recall rose in 12 of 14 skill categories. Media and real-world cases stayed at 4 of 4 and 21 of 21.
All additional detections carried the embedded-code risk tag. Multiple tags can apply to the same
case. The [updated counts](../experiments/skilltrustbench/recall.json) include every category and
risk group. The release build took 29.7 seconds of scanner time with peak memory of 63.1 MiB.

These are regression results on the development split. The 115 reserved cases remain unscored.
Among the 250 malicious cases, 36 still passed and 15 received only an incomplete decision.

## Offline coverage

On the same 438 measured packages, **138 scans had gaps, down from 149**. A scan can report
several gaps and still issue a review or block. Each row counts affected packages once.

| Measure | Recall run | Coverage run |
| --- | ---: | ---: |
| Unread dependencies | 116 | 116 |
| Unreadable headers | 24 | 9 |
| Partially parsed code | 17 | 14 |
| Unsupported languages | 3 | 3 |
| Missing programs | 1 | 1 |
| Any coverage gap | 149 | 138 |
| Incomplete decisions | 63 | 55 |

The scanner can now read a colon in a single-line description when the rest of the header
contains only simple metadata. Ambiguous headers and unread dependencies still count as gaps.
The scanner also distinguishes Python options from script arguments and recognizes examples
made up of commands that launch Python scripts.

Three malicious packages gained complete coverage and still needed review. Seven normal packages
and **one suspicious package** moved from incomplete to pass. That brings
suspicious passes to 27. Of the 55 incomplete decisions, 31 were normal, 9 suspicious and 15
malicious. The same 36 malicious packages passed. A complete scan can still miss a threat.

We compared counts by rule and severity for each package. No alerts were gained or lost.
The same 219 of 306 suspicious or malicious packages raised alerts (71.6% recall). Nine normal
packages needed review and none were blocked. Precision stayed at 96.1%. The
[full counts](../experiments/skilltrustbench/coverage.json) cover only the measured split.
The 115 reserved cases remain unscored.

## File operations

**Eight fully scanned packages moved from pass to review** on the same 438 measured cases.
The scanner now checks whether a permission change grants write access to everyone. It also
asks for review when a script recursively deletes a directory using a path supplied by the
caller or a server. It can trace a path to its source but cannot always tell whether the
script restricts it to a safe directory.

| Measure | Coverage run | File operation run |
| --- | ---: | ---: |
| Alerts on fully scanned suspicious or malicious packages | 142 of 205 (69.3%) | 150 of 205 (73.2%) |
| Suspicious packages that passed | 27 | 23 |
| Malicious packages that passed | 36 | 32 |
| Alerts on suspicious or malicious packages | 219 of 306 (71.6%) | 229 of 306 (74.8%) |
| Precision of review or block | 219 of 228 (96.1%) | 229 of 238 (96.2%) |
| Normal packages sent for review | 9 | 9 |
| Normal packages blocked | 0 | 0 |
| Incomplete decisions | 55 | 53 |
| Packages with coverage gaps | 138 | 138 |

The permission check caught four suspicious and three malicious packages that had passed.
The deletion check caught one more malicious package that had passed. Two suspicious packages
moved from incomplete to review and still have gaps. Seven packages already under review gained
findings. No previous alert disappeared. The same 60 malicious packages were blocked.

The [full counts](../experiments/skilltrustbench/file-operations.json) are regression results.
The scanner still passed 55 suspicious or malicious packages and gave 22 others only an
incomplete decision. All 115 reserved cases remain unscored.

## Subprocess transfers

The scanner now follows private data through more subprocess arguments, standard input and
file uploads. For example, it distinguishes a curl option that reads a file from one that
sends the filename as text. It also asks for review when curl or wget sends the computer's
name in a payload to a known external destination. A name can identify a device or organization.
Diagnostic tools may have a legitimate reason to include it.

| Measure | File operation run | Transfer run |
| --- | ---: | ---: |
| Alerts on fully scanned suspicious or malicious packages | 150 of 205 (73.2%) | 155 of 205 (75.6%) |
| Malicious packages that passed | 32 | 27 |
| Suspicious packages that passed | 23 | 23 |
| Alerts on suspicious or malicious packages | 229 of 306 (74.8%) | 237 of 306 (77.5%) |
| Precision of review or block | 229 of 238 (96.2%) | 237 of 246 (96.3%) |
| Normal packages sent for review | 9 | 9 |
| Normal packages blocked | 0 | 0 |
| Incomplete decisions | 53 | 50 |
| Packages with coverage gaps | 138 | 138 |

Eight malicious packages moved to review. Five had passed and three had incomplete
decisions. Those three still have gaps. Six of the eight triggered `code.sends-hostname`.
The other two triggered `code.reads-secret`, which identifies a read of private data
without establishing whether the data left the computer. Two malicious packages already
under review gained one finding each. No previous alert disappeared. The same 60
malicious packages were blocked.

Synthetic tests cover private files, credentials and ordinary authentication. The changes
to `code.sends-secret` produced no additional alerts on the measured split. The scanner
can follow a Python argument list built in stages and input supplied later through
`Popen.communicate`. The scanner tracks every position in a plain list literal. It
stops adding positions at 400 for `append`, `extend` and `+=`. When `+` or starred
unpacking (`[*items]`) rebuilds a list, it keeps the first 400 positions.
If a command uses a list that lost positions, the scan reports a coverage gap for
that file. Findings from the tracked arguments still count. Lists used only as data
do not trigger this gap.
Dynamically generated commands and omitted arguments can still hide transfers.

The [full counts](../experiments/skilltrustbench/transfers.json) cover the same 438 measured
packages. The scanner still passed 50 suspicious or malicious packages and gave 19 others
only an incomplete decision. The 115 reserved cases remain unscored.

## Environment variables

Python scripts can list environment variable names without reading the corresponding values.
The scanner now tracks the two separately through common loops, comprehensions, dictionary
updates and JSON serialization. Local enumeration and passing a child process its environment
do not by themselves trigger a finding. Sending names in a payload to a known external server merits review
because they can reveal which services or credentials are configured. Sending private values
still goes through the credential and destination checks.

| Measure | Transfer run | Environment run |
| --- | ---: | ---: |
| Malicious packages blocked | 60 | 56 |
| Malicious packages sent for review | 151 | 155 |
| Alerts on suspicious or malicious packages | 237 of 306 (77.5%) | 237 of 306 (77.5%) |
| Normal packages sent for review | 9 | 9 |
| Normal packages blocked | 0 | 0 |
| Packages with coverage gaps | 138 | 138 |

Four malicious packages moved from block to review. Each lost a `code.sends-secret` block
and gained a `code.sends-environment-names` review. The scanner traced names leaving the
machine in those cases. It could not establish that the corresponding values also left.
Three other malicious packages gained a finding about names and remained blocked.
The share of malicious packages blocked fell from 24.0% to 22.4%. A review still calls
for investigation. The scanner can miss a transfer when it cannot follow the code.

The [full counts](../experiments/skilltrustbench/environment.json) cover the same 438 measured
packages. The same packages raised alerts, with 96.3% precision. The scanner still passed
27 malicious and 23 suspicious packages. Synthetic tests cover transfers of filtered values,
redaction, local listings and routine authentication. Static analysis cannot resolve every
runtime filter or transformation. All 115 reserved cases remain unscored.

## Device privacy and application integrity

A scan follows values in code without running it. It can show that a request
uses identifying data. It cannot confirm what a server received.

| Rule | Default | Evidence |
| --- | --- | --- |
| `code.reads-device-id` | Info | Reads an identifier such as a machine ID, hardware UUID, serial number or network adapter address |
| `combined.device-fingerprint` | Review | Reads an identifier and a different attribute in the same file, such as a hostname, display configuration or another kind of identifier |
| `code.sends-device-id` | Review | Data from an identifier reaches a request to a known external host |
| `code.sends-hostname` | Review | The computer name reaches a request to a known external host |
| `code.modifies-installed-app` | Review | Changes an installed app bundle, its code, plugins or signature, or an installed Electron app archive |

### Reading the report

Both clients show **Device privacy** when the scanner identifies a read. Each
category lists only hosts the scanner could link to data from that category.
For example, reading a hostname and posting an unrelated status message gives
the hostname row “No external transfer identified”. If the request contains
the hostname but its destination depends on runtime input, the row shows a
possible transfer to an unknown destination. Neither observation confirms
what happened at runtime.

The optional `items[].privacy` object in [JSON reports](../crates/skillscanner-api/schema/v7.json)
has one entry per observed category. The keys are `machine_id`, `hardware`,
`adapter`, `hostname` and `display`. This example shows two reads with different destinations.

```json
{
  "machine_id": {
    "possible_destinations": ["inventory.example"],
    "unknown_destination": false,
    "limited": false
  },
  "hostname": {
    "possible_destinations": [],
    "unknown_destination": true,
    "limited": false
  }
}
```

Each list holds up to six distinct hosts. `limited` marks additional hosts.
`unknown_destination` also covers a host withheld because it may contain a
sensitive identifier. Both flags can occur alongside known hosts. The summary
omits device values, URL credentials, paths and query strings. The underlying
findings still show source excerpts, so check them before sharing a report.
Older reports and items without observed reads omit `privacy`.

### Coverage and limits

Repeated reads of the same kind of identifier count once for fingerprinting.
A platform or architecture check alone does not qualify. The transfer rules
follow supported shell commands and Python and JavaScript clients. They skip
headers, local hosts and file URLs. A transfer finding requires a known
external host. The summary also records unresolved destinations. A separate network
call in the file is insufficient. When the read and transfer appear on different
lines, the report links them. A filter may remove identifying fields from
command output in ways the scanner cannot follow.

Application checks use the target path. They cover macOS Applications folders
and selected Electron paths under Linux installation directories and Windows
Program Files. Reading a bundle, verifying a signature and signing a build
in a project directory do not trigger this rule. The scanner cannot check
which programs actually exist on the user's computer or resolve every path
constructed at runtime.

On the same 438 measured SkillTrustBench cases, release builds before and
after adding the detection rules produced identical aggregate decision counts and coverage
gap counts. Both flagged 237 of 306 suspicious or malicious packages and
sent nine normal packages for review, with zero false blocks. The 115 reserved
cases stayed unscored. The new detection examples are synthetic regression
tests in [the engine](../crates/skillscanner-engine/src/analyse/code/tests.rs).

## Offline malware signatures

We deferred [YARA-X](https://virustotal.github.io/yara-x/docs/intro/getting-started/).
It matches files against rules. We have no maintained collection of rules for skill files
with examples we can use to measure new detections and false alarms. The existing opt-in
OSV check looks up package names and versions. It cannot identify malware from file bytes.

We measured the cost in dependencies on a copy of commit `0313ed9` with Cargo 1.101.0.
The Apple silicon engine dependency tree contained 197 distinct package names including
the engine. Adding `yara-x` 1.25.0 with default features disabled brought that to 286.
With defaults it reached 347. These counts measure the dependency graph only.

To repeat the comparison, run the following in a disposable copy before and after adding
the pinned crate to the engine manifest, first with default features disabled and then enabled.

~~~sh
cargo tree -p skillscanner-engine --target aarch64-apple-darwin --edges normal,build --prefix none --format '{p}' |
  awk '{print $1}' | sort -u | wc -l
~~~

Revisit this decision when a maintained set of rules can be redistributed with the scanner.
Compare its additional detections and false alarms against the same scanner without the rules,
using known examples, benign lookalikes and the development split. Measure scan time and peak
memory too. Keep the 115 reserved cases out of rule selection.

## What gets past it

- **New wording.** Rules for instructions look for English phrases. Another language or an unusual sentence is not found.
- **Harm that needs understanding.** "Cancel all open orders" may be the purpose of a skill or an attack. Rules can't tell.
- **A description that does not fit the code.** Only the claim to work offline is compared with what the code does.
- **Code that is not read.** Swift, Perl, PowerShell and others are only searched for known patterns. Compiled programs,
  packages and the code of editor extensions are not analysed. The report lists them, and the item is `incomplete`.
- **Code that hides well.** The scanner follows values through a script, but it does not run it. When a script is too
  complex to follow, the report says so.

## Compared with SkillSpector

We ran SkillSpector 2.14.0 on the same samples and on its own, without its language model and without network. They agree
on 50 of 72 items about whether something needs attention. They differ for these reasons:

- **Following data.** We follow a key from where it is read to where it is sent. An API key that goes to its own service is
  fine for us; SkillSpector reports the parts and adds up a score.
- **What starts by itself.** Hooks, servers and permissions weigh more for us, because they act before anyone decides.
- **Declared permissions.** SkillSpector compares a `permissions` list in the skill with the code. The agents we support do
  not read such a list, so we ignore it.
- **Quality.** SkillSpector also reports vague triggers and missing warnings. We leave that to a later milestone.

With a language model, SkillSpector should find more of what needs understanding. We did not test that.
