# Changelog

## Unreleased

### Added

- The CLI and desktop app group device details by category under **Device privacy**.
  Each row shows possible destinations when the code links that detail to a
  request. JSON reports include the optional `items[].privacy` field.

- Offline scans flag device identifiers and computer names sent to external
  servers, including through Python and JavaScript HTTP requests. A single
  local identifier read is informational. Collecting additional identifying
  details in the same file can prompt a review.
- Scans ask for review when code changes an installed macOS app, replaces
  its signature or writes to a recognized Electron application archive.
  See [device privacy and application integrity](docs/detection.md#device-privacy-and-application-integrity).

- Scan or compare private HTTPS repositories with a saved Git login. Type the
  exact host, including any port, in **Remote** or **Compare → Another address**,
  or pass `--git-auth-host HOST` with the URL. Access stays anonymous by default.
  Authenticated requests refuse redirects. Marketplace links and automatic
  comparisons never inherit permission.

- Claude comparison reports in the app and CLI now show when the provider
  reports a fallback or a final refusal. This includes task proposals. JSON
  reports include the optional `provider_events` field when either occurs.

- AI reviews retain the reported models and refusal categories, including on cache hits.
  Comparisons show the models used in each phase and flag differences between workers.
  SARIF reports incomplete checks even alongside blocking findings.
  See [Claude Opus 5.6 and cybersecurity safeguards](docs/claude-safeguards.md).

- In **Activity**, choose **Delete permanently…** on a completed quarantine,
  or run `skillscanner purge NUMBER` with the number from `skillscanner history`.
  Review the saved items and confirm to delete the entire quarantine and its
  recovery record. **This cannot be undone.** Current settings and installed
  items stay as they are.

- On macOS, **Activity → Keep watching in menu bar** keeps the watch running
  after you close the window. Choose **Show Activity** from the shield to review
  changes. With permission, Skillscanner.app sends a local alert while hidden
  without showing item names or paths. Quitting ends the watch and clears the
  setting.

- Plugin reports in the desktop app group recognized components by type and
  show where each is defined. Hooks and servers show their enabled state.
  Indented paths link components to local files they reference. JSON reports
  include the same information in the optional `plugin_map` field.

- Linux CI now runs the workspace tests, including checks that the command-line
  tool and service stay offline. Running these tests on Debian or Ubuntu requires
  `python3-seccomp`.

### Changed

- `install --ai --yes` leaves files untouched and returns exit code 3 when the requested AI
  review cannot be confirmed. Existing installation refusals still return 1. In a terminal,
  omit `--yes` to decide whether to proceed with an incomplete review.

- The engine now manages job limits, cancellation and progress separately
  from scans, actions, comparisons, evaluations and VM trials. The app,
  command-line tool and service continue to use API v7.

### Fixed

- A scan with unresolved item IDs now reports each missing ID once. The result
  is incomplete unless Review or Block takes precedence. The desktop removes
  stale verdicts when a refresh omits a requested item and ignores late replies.

- The CLI now rejects `--service` together with `--offline`, `--config` or
  `--policy` even when the flags appear on opposite sides of a command.
  Previously, the service could use the network despite `--offline`.

- Claude comparisons now count tokens from earlier attempts when another model
  takes over. Skillscanner skips commands from a model that declined and stops
  the comparison on a final refusal. The confirmation explains that costs can
  exceed the $5 estimate per task.

- Undo and automatic rollback now check that an installed folder still matches
  what Skillscanner wrote. This protects edits and replacement folders even
  when the filesystem reuses a folder's inode number. For older installation
  records, move the current folder aside before undoing the installation.

- On older Git versions, a repository scan could stop at the first file omitted
  by the download size limit. The scanner now reports that gap and continues
  checking the remaining files without fetching the omitted file.

- Repeatedly rebuilding a Python list with `+` or `[*items]` could exhaust
  memory during an offline scan. The scanner now tracks the first 400 positions
  in rebuilt lists. It still tracks every item in a plain list literal.

- Offline scans now report a coverage gap when a Python subprocess uses an
  argument list that exceeded the tracking limit. Findings from the retained
  arguments still count. Long lists used only as data do not trigger this gap.

## [0.3.0](https://github.com/HendrikReh/skillscanner/releases/tag/v0.3.0) (2026-12-26)

This release changes the license, adds an About dialog and puts the license texts of all
libraries into the Mac app. The scanner finds the same things as in 0.2.0, and the interface is
still [API v7](crates/skillscanner-api/schema/v7.json).

### Added

- The desktop app has an About dialog with the version, copyright, licenses and technical
  details: system, graphics, engine, detection rules, agents and what it is built with.
  Open it with **About Skillscanner** in the app menu or with the version in the sidebar.
  **Copy details** copies the technical details for a problem report.
- The Mac app contains the [copyright notices and license texts](THIRD_PARTY_NOTICES.txt) of its
  libraries and icons. Open them with **Copyright notices and licenses** in the About dialog. The
  source archive has the same file, which also covers the command-line programs. The app of version
  0.2.0 does not have it.

### Changed

- Skillscanner is now under the [PolyForm Noncommercial License 1.0.0](LICENSE). You can still read,
  use, change and share it, but not for commercial purposes. Versions 0.1.0 and 0.2.0, and
  the source code up to commit `bef7fb1`, stay under the MIT License.

### Fixed

- Local HTTP test servers now close their listeners and cancel unfinished
  requests when tests finish, freeing ports and worker threads immediately.
- Provider unit tests now use in-memory HTTP responses to avoid intermittent
  connection timeouts during parallel builds. The live VM comparison still
  exercises a local HTTP server.
- Fixed a Clippy 1.101 warning in the desktop app’s scan progress calculation.
  The app still shows a loading indicator while fetching a repository or
  waiting for the item count.

## [0.2.0](https://github.com/HendrikReh/skillscanner/releases/tag/v0.2.0) (2026-12-25)

This release adds an Apple silicon app, disposable virtual machine trials and
broader offline checks. The desktop app, CLI and background service use
[API v7](crates/skillscanner-api/schema/v7.json). Upgrade them together.

### Added

- Install the signed and notarized Apple silicon app from
  `Skillscanner-v0.2.0-macos-arm64.zip`. [Verify the download](docs/releases.md#download-and-verify),
  then move `Skillscanner.app` to `/Applications` or `~/Applications`.
  The virtual machine helper is included.
- An [independent SkillTrustBench baseline](docs/detection.md#skilltrustbench) measures offline
  detection on 438 packages. The scanner flagged 181 of 306 suspicious or malicious packages
  and blocked none of the 132 normal packages. Another 115 cases are reserved for later testing.
- [Parser fuzz tests](docs/parser-fuzzing.md) now check file formats, ZIP archives and guest
  messages on every test run. A nightly workflow varies the seed and saves reduced failure
  cases for replay.
- Installed scans now list local and remote MCP servers from editor profiles and flag rules
  that let tools run without approval. The watch detects new settings and changes to approval
  scope. See [editor coverage](docs/agent-behaviour.md#editor-settings) for the files checked.
- The optional home search also checks project MCP files in `.vscode` and `.cursor` and
  project allowlists in `.cursor/permissions.json`.
- Try a skill or plugin in a disposable Linux virtual machine from the desktop app or with
  `skillscanner try`. The [trial guide](docs/trials.md) describes what the recorder can observe.
- Optionally compare the same task with and without a skill using `try --ai`. This requires
  confirmation and a paid Claude API account.
- `scan --installed --everywhere` now checks project hooks, MCP servers and safety settings
  in Claude Code, Codex and Gemini CLI projects. Project entries are read-only. The scanner
  reports uncertain activation as unknown and flags skipped scripts or search limits.

### Changed

- Offline scans now handle colons in simple skill descriptions and distinguish Python
  commands from script arguments. On the [438 measured packages](docs/detection.md#offline-coverage),
  scans with gaps fell from 149 to 138. Seven normal packages and one suspicious package
  moved from incomplete to pass. All previous alerts remained.
- A shared engine accepts up to four simultaneous jobs, including at most two watches.
  When it is busy, wait for a job to finish or cancel one before retrying. It retains up to
  20 completed jobs within a 512 MiB payload budget.

### Security

- App releases require the expected Apple team, signed source revision, stapled
  notarization ticket and Gatekeeper approval. The release workflow records the
  verified ZIP's digest in a GitHub attestation.
- The bundled app only sets up the Claude Code skill check from `/Applications` or
  `~/Applications` so updates can keep the same executable path.
- [Private vulnerability reporting](SECURITY.md) is available on GitHub. Security fixes
  target the latest tagged release.
- [Release verification](docs/releases.md) now checks the tagged source archive, checksum
  and GitHub build provenance. The workflow tests both archived workspaces before signing
  and checks the uploaded files again after publication.
- Offline Python scans now distinguish environment variable names from their values through
  filtering and JSON serialization. Sending names to an external server prompts review.
  On the [measured SkillTrustBench split](docs/detection.md#environment-variables), four
  malicious packages moved from block to review. Recall stayed at 77.5% and no normal
  packages were blocked.
- Offline scans now trace private data through more subprocess arguments, standard input
  and file uploads. They also flag curl and wget uploads that send the computer's name
  to an external server. On the [measured SkillTrustBench split](docs/detection.md#subprocess-transfers),
  eight more malicious packages needed review. Recall rose from 74.8% to 77.5%.
  The same nine normal packages needed review and none were blocked.
- Offline scans now flag permission changes that grant everyone write access and recursive
  deletion when a caller or server supplies the path. On the [measured SkillTrustBench split](docs/detection.md#file-operations),
  eight passes and two incomplete decisions changed to review. Recall rose from 71.6% to
  74.8%. The same nine normal packages needed review and none were blocked.
- Offline scans now flag unresolved Python `exec` calls, caller input used as code or shell
  commands, and disabled certificate checks in supported Python HTTP clients. On the
  [frozen SkillTrustBench split](docs/detection.md#offline-recall), recall rose from 59.2% to
  71.6%. The same nine normal packages needed review and none were blocked.
- [Reviewed five desktop dependency maintenance notices](docs/dependencies.md#desktop-maintenance-review).
  The affected crates remain in the dependency graph. The review required no dependency upgrades.
- The guest must finish its isolation and network setup before a trial starts. Missing inputs,
  lost events and incomplete tool discovery are reported as gaps.
- Saved trial findings follow the scanned content into installation. The installer rechecks
  the evidence before applying a plan.
- Comparisons check the item, content and source revision again before using a proposed task.
  Incomplete recordings stop the comparison before judging.
- Comparison requests mask recognized secrets and account for JSON escaping and previous
  usage when checking the token budget. Interrupted calls retain the usage reported so far.

## [0.1.0](https://github.com/HendrikReh/skillscanner/releases/tag/v0.1.0) (2026-12-25)

### Added

- Scan installed items, local folders, archives and public Git repositories from the CLI or
  desktop app. Compare an installed item with an upstream revision.
- Review instructions, scripts, dependencies, hidden text and automatic startup commands.
  Customize decisions with a policy file and export findings as SARIF.
- Install scanned files, quarantine items, undo changes and watch for updates. A Claude Code
  hook can check a skill before use.
- Evaluate quality and overlap. Opt in to OSV package checks or a paid Claude review.
