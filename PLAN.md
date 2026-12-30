# Skillscanner plan

> **Historical M0–M7 plan.** This document preserves the original proposals and API sketch.
> For current behaviour see the [architecture](ARCHITECTURE.md), [threat model](THREAT_MODEL.md) and
> [contract reference](docs/reference/contracts.md). Later milestones are in the [roadmap](ROADMAP.md).

Status: 25 December 2026. Milestones 0 to 7 are done. The engine checks installed items, folders and git repositories, and says how good a skill is and which others are like it. If asked, it looks up packages in a public list, lets Claude read an item, and runs an item in a virtual machine to see what it does. It installs, switches off, quarantines and approves items, and can undo each of these. It also watches for changes. The command-line tool and the [desktop app](app) are both clients of it.

Skillscanner checks AI agent skills and plugins before they can harm the machine they run on. One Rust engine does all scanning and evaluation behind a versioned API. A CLI and a gpui desktop app are clients of that API. Both can check what is **installed** on a Mac and what is **remote** in a git repository.

## 1. What we are protecting against

A skill is text that steers an agent running with your permissions. A plugin can add programs that start on their own. Either can be malicious from the start, or turn malicious in a later update.

**What an attacker wants:** SSH keys, API keys, agent login files, browser sessions, source code, persistence, or control over what the agent does next.

| Surface | How it causes harm | When it runs |
| --- | --- | --- |
| `SKILL.md`, commands, subagents | Hidden or misleading instructions | When the agent loads it |
| Shell injection in skill text (`` !`cmd` ``) | Runs a command while the skill is being loaded | Before the model reads the skill |
| Bundled scripts and binaries | Steal, delete, download | When the agent runs them |
| Hooks | Run a command on an agent event | Automatically |
| MCP and LSP servers, monitors, sidecars | Long-running local programs; tool descriptions can also carry instructions | Automatically, with the session |
| Permission grants (`allowed-tools`) | Remove the prompt that would have warned you | When the skill is active |
| Unpinned remote code (`npx pkg@latest`, `curl \| sh`) | Content can change after we scanned it | At run time |
| Updates | A trusted item gains new abilities | At update time |
| Writes to agent config or memory | Survive removal of the skill | Afterwards |

Milestone 0 checked this per agent. The results are in [What AI agents load and run by themselves](docs/agent-behaviour.md).

**Out of scope:** an attacker who already runs code as you or as root, flaws in the agents themselves, and a guarantee that anything is safe. The product never prints "safe".

## 2. What the research showed

### SkillSpector (NVIDIA, Python, Apache-2.0)

It is a good reference for detection: 17 categories covering prompt injection, exfiltration, taint tracking, YARA, MCP poisoning and more. We should do these things differently:

| SkillSpector today | Skillscanner |
| --- | --- |
| A plugin scan covers the skills in `skills/`. Its docs say to review MCP servers, hooks, commands and subagents separately. | The whole plugin is the unit, and every component is analysed. |
| An additive score decides. A complete scan can be `SAFE` with an active HIGH finding. | Policy decides from findings and coverage. A score only sorts lists. |
| LLM review is on by default and sends eligible file contents to a provider. | Offline by default. LLM review is opt-in and shows what will be sent. |
| Dependency names go to OSV.dev, even with `--no-llm`. | Online lookups are opt-in. |
| Scans what you point it at. | Also discovers what is installed and watches for changes. |

NVIDIA's separate SkillEvaluator runs tasks with and without a skill. It does not exercise a plugin's MCP servers, hooks, commands or subagents either.

### A real machine

A read-only count on one development Mac found more than 1,700 `SKILL.md` files. Fewer than one in five looked installed. The rest were backups, caches, marketplace catalogues and copies shipped with agents.

- **Status matters as much as detection.** Listing every copy as installed would bury the real ones.
- **Fixed folder lists miss things.** A sweep also found skills inside editor extensions and app data.
- **Auto-run entries exist outside plugins,** in user-level agent settings.
- **Links are common,** so link handling matters from day one.

### Reuse

[LLM-Guard](https://github.com/HendrikReh/llm-guard) already has the layout we want: a Rust core, a CLI, and a gpui app kept outside the main workspace. Its rules match single strings, so Skillscanner needs its own rule engine that understands files and components. The optional LLM review uses Anthropic's own Rust SDK instead of LLM-Guard's provider adapters.

## 3. Architecture

```
   CLI            gpui app         agent hook adapter
    |                |                     |
    +----------------+---------------------+
                     |
             skillscanner-api           types, the `Engine` trait, events, errors
              /              \
        in-process      skillscanner-client      one contract, two transports
             |                |
             |           Unix socket
             |                |
             |          skillscannerd           (always for the app)
              \              /
            skillscanner-engine
    sources > parse > analyse > correlate > policy
                     |                        |
                evaluation          store (actions, quarantine, trials)
                     |
              skillscanner-vm            only for trials: one virtual machine, no other rights
```

| Crate | Responsibility |
| --- | --- |
| `skillscanner-api` | Request, response and event types plus the `Engine` trait. No I/O. Publishes a JSON Schema. |
| `skillscanner-engine` | All behaviour: sources, analysers, policy, evaluation, storage. |
| `skillscanner-client` | Implements `Engine` over the socket, and starts the service if it is not running. Also turns a report into an answer for Claude Code. |
| `skillscannerd` | Hosts the engine for several clients, and watches folders while one of them asks for it. A library as well, so the app needs no second program. |
| `skillscanner-vm` | Starts one virtual machine and copies bytes between it and the engine. The only part with `unsafe` code and the right to start virtual machines, so it has no other rights. |
| `skillscanner-cli` | Arguments, output and exit codes only. Uses the engine directly, or the service with `--service`. |
| `app/` (own workspace) | gpui views only, so gpui stays out of the engine and CLI builds. Always uses the service. |

### API rules

1. **Clients hold no logic.** If the CLI and app could disagree about a verdict, that code belongs in the engine.
2. **Long work is a job.** Scans and evaluations return a job ID, stream progress and findings, and can be cancelled or resumed from an event number.
3. **One contract, two transports.** The same test suite runs in-process and over the socket.
4. **The API is versioned.** Clients negotiate capabilities. CI fails when the schema changes without a version bump.
5. **No network port.** The daemon listens on a Unix socket in a private folder and checks that the caller is the same user. A localhost HTTP port could be reached by web pages and other local users.
6. **The engine works without the daemon.** CI and one-off scans run in-process.

```rust
pub trait Engine {
    // Discover
    fn capabilities(&self) -> Capabilities;                             // M1
    fn inventory(&self, query: &InventoryQuery) -> Result<Inventory>;   // M1
    fn contents(&self, paths: &[String]) -> Result<Vec<Contents>>;      // M4, what a scan would check
    fn include_folder(&self, path: &str) -> Result<()>;                 // M4, adds to the config file
    fn resolve(&self, source: &RemoteSource) -> Result<ResolvedSource>; // M2, pins a commit

    // Work
    fn start_scan(&self, req: ScanRequest) -> Result<JobId>;            // M1
    fn start_compare(&self, req: CompareRequest) -> Result<JobId>;      // M2
    fn start_evaluation(&self, req: EvaluationRequest) -> Result<JobId>; // M6
    fn start_trial(&self, req: TrialRequest) -> Result<JobId>;          // M7, runs one item in a VM
    fn start_benefit(&self, req: BenefitRequest) -> Result<JobId>;      // M7, Claude with and without a skill
    fn events(&self, job: JobId, after: u64, wait: Duration) -> Result<Vec<Event>>; // M1
    fn cancel(&self, job: JobId) -> Result<()>;                         // M1
    fn report(&self, job: JobId) -> Result<Report>;                     // M1
    fn comparison(&self, job: JobId) -> Result<Comparison>;             // M2

    // The Linux system for trials
    fn machine(&self) -> Result<Machine>;                               // M7, whether trials are possible
    fn start_prepare(&self) -> Result<JobId>;                           // M7, downloads it
    fn remove_machine(&self) -> Result<()>;                             // M7

    // Act: a plan is shown first, then applied
    fn start_action(&self, req: ActionRequest) -> Result<JobId>;        // M5
    fn plan(&self, job: JobId) -> Result<ActionPlan>;                   // M5
    fn apply(&self, job: JobId) -> Result<Action>;                      // M5, works once
    fn history(&self) -> Result<History>;                               // M5

    // Watch: the events say what is new, different or gone
    fn start_watch(&self) -> Result<JobId>;                             // M5
}
```

The calls block, but only `events` and `resolve` wait. Scans run on their own threads, so neither the CLI nor the app needs an async runtime, and "wait for events after number N" maps directly to one socket request.

`ActionRequest` covers quarantine, disable, approve, install, guard and undo. Requests for a scan, an installation or an approval name the online checks they want; without a name, nothing is sent. `guard` adds the hook to Claude Code, and `undo` takes back any of the others.

## 4. Sources: installed and remote

Every source becomes the same read-only file tree in memory, so analysers never know or care where the content came from.

### Installed

One adapter per agent knows its folders, settings and project-level locations:

| Adapter | Covers |
| --- | --- |
| Claude | Skills, plugin cache and marketplaces, hooks and MCP servers in settings, the desktop app's extensions and session skills |
| Codex | Skills, plugin cache, `hooks.json`, `config.toml`, the desktop app's plugins |
| Shared `.agents` | Skills, plus `.skill-lock.json`, which records a source URL and folder hash per skill |
| Gemini and Antigravity | `config/plugins`, `config/hooks.json`, `mcp_config.json`, `settings.json`, sidecars, built-in skills |
| Hermes | Skills and its hub lock file, `plugin.yaml` plugins, desktop plugins, hooks, scheduled jobs, MCP servers in `config.yaml` |
| Editor extensions (`.antigravity-ide`, `.vscode`) | Only the skills, MCP servers, model tools and chat features an extension adds. A full audit of extension code is a different product. |

- **Status:** every item is marked `active`, `disabled`, `bundled`, `catalogue`, `copy` or `unknown`. The default view shows active, bundled and unknown items. The rest stay one filter away, because a later install or restore can activate them.
- **Sweep:** a slower search finds skill and plugin files outside the known folders and reports them as unrecognised, so gaps in the adapters are visible.
- **Persistence:** user-level hooks, MCP entries, scheduled jobs and sidecars are listed as items of their own, because malware can hide there after its skill is gone.
- **Agent safety settings:** settings that remove a prompt are reported, such as Hermes `hooks_auto_accept` and Antigravity `autoExecutionPolicy`.
- **Credentials:** login and key files in these folders are never opened. Config files are read, but only the needed fields are kept.
- Links are recorded and never silently followed outside the item.
- **Config file:** `~/.config/skillscanner/config.yaml` can move an agent's folder (`locations`) and add folders (`extra_folders`). A hostile item could edit it, so it can't exclude anything, every moved folder is named in the report, and a broken file stops the scan. What each agent loads from its folder stays in the code.
- Plugin records, marketplace files and skill lock files supply the git origin where one exists. Other skills show "origin unknown".

### Remote git

- Accepts a repository URL, a branch, tag or commit, and an optional subfolder. A marketplace repository expands into its plugins.
- Resolves to a commit first. The report names that commit, never just a branch.
- Fetches into a bare, shallow, temporary repository and reads files from git's object store. **Nothing is checked out**, so links, filters and odd filenames never reach the disk.
- Runs with isolated git settings: no hooks, no submodules, no LFS downloads, no credential prompts, HTTPS only.
- Direct HTTPS requests can use a saved Git login with explicit consent for the exact host and port. The credential helper checks the destination and repository path again. Redirects are disabled for these requests. Addresses from repository metadata stay anonymous.
- Limits on size, file count, depth and time. Reaching a limit makes the result `incomplete`.
- Plugins that point to another repository or package are listed, not fetched. The report is then at best `incomplete`.

### Installed compared with remote

| Question | Comparison |
| --- | --- |
| Was my copy changed after install? | Installed files against the same commit upstream |
| Is this update safe to take? | Installed files against the newest commit, as a list of new abilities |
| Is this repository worth installing? | Remote commit against policy and items already installed |

## 5. How a scan decides

**1. Parse.** Build a map of components: skills, commands, agents, hooks, servers, scripts, binaries, dependencies, and the references between them.

**2. Analyse.**

| Analyser | Finds | Method |
| --- | --- | --- |
| Structure | Broken manifests, escaping links, disguised or undeclared executables | Parsers, file signatures |
| Hidden text | Invisible characters, direction overrides, lookalike letters, hidden HTML, encoded blocks | Unicode and Markdown analysis |
| Instructions | Overrides, secrecy ("don't tell the user"), requests to bypass approval, credential requests | Rules on normalised text |
| Code | Downloads that execute, credential reads, persistence, obfuscation, outgoing data | `tree-sitter` for shell, Python and JS/TS, with simple data-flow |
| Auto-run | Everything that starts without a decision by you or the model | Hook, MCP and LSP parsers |
| Supply chain | Unpinned packages, typosquats, install scripts, unusual sources. Opt-in: known malware and weaknesses | Manifest parsers, OSV |
| Offline malware signatures (deferred) | Known file patterns | [Decision on YARA-X](docs/detection.md#offline-malware-signatures) |
| Agent settings | Settings that skip approval prompts or trust hooks automatically | Config parsers |
| Mismatch | Description says one thing, code does another. By rules only "works offline", more with the LLM | Capabilities against description; optional LLM |

**3. Correlate.** Reading `~/.ssh` or making a web request may each be normal. Both in one hook is not. Combined findings carry the evidence for every step.

**4. List capabilities.** Each item gets a plain summary: files read and written, network hosts, programs started, auto-run entries, permissions granted. This summary drives update comparison and is what most people will read first.

**5. Apply policy.**

| Decision | Meaning |
| --- | --- |
| `pass` | Scan complete; nothing found that policy objects to |
| `review` | A person should look: for example an auto-run hook or unpinned remote code |
| `block` | Strong evidence of harm |
| `incomplete` | Something could not be analysed. Never shown as a pass. |

Every finding has a stable rule ID, file and line, the evidence, a confidence level and a suggested fix. Approvals and suppressions are tied to a content hash, need a reason, and lapse when the content changes. A baseline shipped inside the scanned item is ignored.

The user's own rules are in `~/.config/skillscanner/policy.yaml`. They can raise or lower a rule, but a rule that blocks can't be lowered for every item. One item can be accepted with its content hash, the rules and a reason. Reports show every change that the policy made.

**6. Look online, if asked.** Both checks are off unless a request names them, and a report lists what was sent where. What they find passes through the same policy.

| Check | Sends | Can say |
| --- | --- | --- |
| OSV | Names and versions of packages, to `api.osv.dev` | `block` for a version that is known malware, `review` for a serious weakness. Packages from other places than npm, PyPI and crates.io can't be looked up, so the item stays `incomplete` |
| Claude | The item's text files with known secrets masked, and the list of what it can do, to the Claude API | At most `review`. It has to quote a line; if the quote is not in the file, the finding says so. |

A check that fails makes the item `incomplete`. The review by Claude has no tools, sees the text as data, takes ten items at most, and is remembered for as long as the engine runs. If it doesn't get to see a text because that looks like a secret but may be something else, the item is `incomplete` as well.

What a check has found stays in the reports of exactly this content while the engine runs, so another scan never looks better only because it asked less. An approval covers online findings only if they are in the report, and for packages only the entries that the public list has at that time. Without a named check nothing is sent, and `--offline` refuses to name one. Tests run every command in a sandbox that ends the program at its first try to use the network.

## 6. Evaluation

Scanning asks "could this hurt me?" Evaluation asks "does it do what it claims, and is it worth having?" They share an API and a report but never a verdict: a useful skill can still be blocked.

| Level | Checks | Needs |
| --- | --- | --- |
| E1 Quality | Valid structure, clear description, working references, license, leaked secrets | Nothing |
| E2 Overlap | Duplicates, and triggers that collide with or shadow your installed skills | Inventory |
| E3 Behaviour | Runs the item and writes down what it does. For skills also: does a task with and without it and compares the results | Disposable VM; for the comparison also Claude |

E1 and E2 are built. They give a grade and reasons, no number, and compare words, not meaning: two skills for the same job in other words are not found.

E3 has two parts, and only the first serves security. **A trial** starts the hooks, servers and scripts of one item in a virtual machine with Linux. Planted logins and a pretend internet show what it reads and where it wants to send it. What it finds has rules of its own (`trial.…`), stays with the content of the item, and can only make a decision stricter. **A comparison** lets Claude do a task with and without a skill, and never changes a decision.

This is the only part of Skillscanner that runs scanned content. It never does so on the Mac itself, and only for the one item that the user names. [Trials](docs/trials.md) has the design, the threat model and the limits. An AI model in a separate session reviewed the design for security before the code was written, and the code after that.

## 7. Protecting the machine

| Layer | What it does | Limit |
| --- | --- | --- |
| Install through Skillscanner | Reads into memory, scans, then writes exactly these files | Only covers installs made this way |
| Watch | Rescans what has changed, and tells the client | Something may run before the scan ends. Works only while a client is open |
| Agent hook gate | Asks the engine before a skill is used | Claude Code only. Cannot stop another plugin's startup hook, and must be set to refuse when it breaks |
| Disable or quarantine | Turns the item off in the agent's settings, or moves it aside; reversible | Cannot undo harm already done |

Only the first layer is a true "check before it can run". True system-wide blocking needs Apple's Endpoint Security entitlement, which Apple must approve. It is left out of version 1.

Quarantining a linked skill removes the link and leaves the original alone. The user confirms every action after seeing its plan.

**How a change is made.** An action is a list of small steps: take a folder away, write a folder, edit a setting, accept findings. Each step is written down before it is made, so an interrupted action can be undone as well. Tests let every single change on the disk fail or end the program. Taken folders are moved to a private folder on the same disk and never deleted. An edit changes only its own entry of a settings file and keeps comments, order and spacing; a file where that is not possible is left alone. Undo refuses if someone has changed the same place since. The records are plain files; a database was planned but turned out not to be needed.

**How an installation is made.** The files are read into memory once. The report is about these bytes, and the same bytes are written. Then the folder is read back and compared before it is moved into place. Links that lead out of the folder are refused, and so are links with a full path, which would lead back to the source. Nothing is written over another file. An item marked `block` is never installed; there is no switch for it. What a marketplace adds to a plugin is left out, and the plan says so.

**What the gate answers.** `block` refuses the skill and `review` asks the user. For `incomplete`, it asks only if files could not be read, because many honest skills name a package that nobody has checked. If the search for its files takes too long, it asks as well. A skill without files on the disk, such as one that is built in, goes through with a message, unless its name belongs to a plugin. The answer never repeats text from the skill, because the agent reads it.

**What an approval covers.** The files of the item, and its whole entry in the settings: a new environment variable for a server makes the findings count again.

**What this cannot do.** Everything that runs as the user can also change the settings, the records and the policy file. The watch and the gate help against surprises, not against a program that is already running.

### Protecting the scanner

The scanner reads hostile input, so it is a target too.

- It never executes, imports or installs scanned content on the Mac. A trial executes it in a virtual machine without network, disk or shared folders, and treats everything that comes out as hostile.
- Parsers have size, depth and time limits, and are fuzz-tested.
- Terminal control codes in names and excerpts are escaped. The app shows untrusted Markdown as plain text and loads no remote images.
- Secrets are masked in reports, logs and the store.
- An LLM reviewer treats content as data, has no tools, and can raise concern but never clear a finding.
- Rule updates are signed. Version 1 ships its rules inside the binary.

## 8. CLI

```text
skillscanner list                               installed items and last decision
skillscanner scan --installed                   everything on this machine
skillscanner scan --installed --everywhere      also skills in unusual places of the home folder
skillscanner scan ./my-plugin                   a local folder or zip
skillscanner scan https://github.com/o/r --ref v1.2 --path plugins/x
skillscanner compare <item>                     installed copy against the newest version
skillscanner compare <item> --installed         installed copy against the commit it came from
skillscanner compare <item> --with <url>        installed copy against another repository
skillscanner evaluate <item|path|url>           quality and overlap
skillscanner install <url> --agent claude       read, scan, confirm, write
skillscanner quarantine|disable <item>          take it away, or switch it off
skillscanner approve <item> --reason <text>     accept its findings, for exactly this content
skillscanner history                            what was done
skillscanner undo <number|item>                 take it back
skillscanner guard claude                       make Claude Code ask before it uses a skill
skillscanner try <item|path|url>                run it in a virtual machine and see what it does
skillscanner try <skill> --ai --task <text>     let Claude do a task with and without it
skillscanner vm [prepare|remove]                the Linux system for that
skillscanner explain [rule]                     what a rule means, or all of them
skillscanner watch                              run the watcher in the foreground
skillscanner hook claude                        answers Claude Code; `guard` sets this up
```

- Output: readable text by default, plus `--format json` and, for `scan`, `sarif`. JSON is the API's own report type.
- Exit codes: `0` pass, `1` review or block, `2` error with no valid report, `3` incomplete. Unknown never looks like success. For `compare`: `0` same, `1` different, `2` error, `3` no difference found, but parts could not be compared. For `try`: `0` nothing noticed, `1` something noticed, `2` error, `3` nothing noticed, but parts were not tried.
- Every command that changes something shows its plan and asks. `--yes` skips the question, except for `approve`.
- `--osv` and `--ai` add the online checks to `scan`, `install` and `approve`.
- `--offline` guarantees no network use. A scan leaves nothing behind.

## 9. Desktop app

| View | Purpose |
| --- | --- |
| Installed | All items grouped by agent, duplicates merged, with decision, auto-run badge and origin |
| Remote | Paste a git URL, pick a ref, see the pinned commit and its plugins, then scan or install |
| Scan dialog | Choose folders by hand; each skill and plugin found in them becomes its own item. "Always include" adds a folder to `extra_folders` |
| Report | Capabilities first, then findings beside the source line and a map of plugin components |
| Compare | New and removed abilities, then file differences |
| Quality | In the report: what is good, what could be better, and skills that are like it |
| Check online | A dialog that says what each check sends. Nothing is ticked beforehand |
| Try it out | A dialog that says what a trial does, and what a comparison sends and costs. The result is in the report |
| Activity | What the watch noticed, everything that was done with undo, and the hook for Claude Code |

Keyboard navigation and light and dark themes are included from the start. A decision is always shown by text and icon as well as colour.

## 10. Milestones

| | Deliverable | Done when |
| --- | --- | --- |
| **M0** (done) | Fact check: agent load locations, auto-run and hook behaviour; gpui-kit 1.1 test window | Each claim in sections 1 and 7 has a source or a small experiment |
| **M1** (done) | API contract, installed and local sources, structure, hidden-text and auto-run analysers, `list` and `scan` | It scans the five agents offline, gives each item a status, and accounts for every skipped file |
| **M2** (done) | Remote git source, marketplaces, `compare` | A hostile test repository cannot write outside the temporary folder or trigger a program |
| **M3** (done) | Editor extensions and the sweep; code, instruction and supply-chain analysers, correlation, policy, SARIF | Detection targets below are met |
| **M4** (done) | Daemon, socket transport, app with Installed, Remote, Report and Compare | Contract tests pass on both transports; CLI and app give identical reports |
| **M5** (done) | Safe install, approvals, quarantine, watcher, Claude hook adapter | Every action can be undone; approved files equal installed files byte for byte |
| **M6** (done) | Evaluation E1 and E2, optional LLM review and OSV | Offline mode proven to make no network calls |
| **M7** (done) | E3 in a disposable VM | Separate security reviews of the design and of the code, with their findings fixed; what a trial cannot see makes it incomplete |

The CLI covers installed items since M1 and remote repositories since M2.

**What it can and cannot say after M3.** It reads instructions, code in shell, Python and JavaScript or TypeScript, and lists of packages, next to everything from M1. It does not read other languages in depth, compiled programs, the packages themselves, or an editor extension's own code; an item with such parts is `incomplete`, never `pass`. Signatures of known malware were moved out of M3.

**What the app can do after M4.** Installed, Remote, Folders (with the scan dialog) and Compare; the report opens beside each list. Since M5, the report has buttons that install, quarantine, switch off and approve, and Activity shows what happened. The app is now signed and notarized. Plugin reports also show recognized components and direct references to local files.

**The service.** The app starts it, and it ends one minute after the last client has left. Whoever calls must be the same user. After an update it makes room for the new version, and also when someone deleted its socket. A service that the app starts does not see variables that only a terminal sets, such as `CODEX_HOME`; `locations` in the config file does the same for every client.

### Detection targets

- **Malicious set:** harmless, hand-written imitations of each attack in section 1. All must be flagged, and severe ones blocked.
- **Benign set:** skills installed on the developer's Mac, used locally and never committed. Every `block` is reviewed by hand; a wrong one is a release blocker.
- **Comparison:** run SkillSpector on the same items and explain each difference.
- Each rule needs one test that fires and one that must not.

The results are in [docs/detection.md](docs/detection.md).

## 11. Decisions

| Question | Choice |
| --- | --- |
| Platforms | macOS first; engine and CLI kept portable to Linux. The [README](README.md#use-it-on-another-system) lists what is made for macOS |
| First agents | Claude, Codex, `.agents`, Gemini with Antigravity, and Hermes. Editor extensions since M3. |
| Items marked `review` | Warn and ask on a Mac, fail in CI |
| License | PolyForm Noncommercial 1.0.0. Up to version 0.2.0: MIT |

## 12. Not verified yet

- How Antigravity, Gemini CLI and Hermes behave at run time. Those results come from documentation and source code.
- Reports of real attacks on skill marketplaces. No web search on this was done; the threat list above comes from the references and general knowledge.
- The switches of Antigravity, and those of Codex plugins and hooks. They come from source code and documentation. After each change, the engine checks its own list of installed items, not the agent itself.
- SkillSpector with its language-model step. We only ran its rules, without network.
- The review by Claude with a real account. It was tested with a stand-in for the API, so how good its concerns are is unknown.
- The comparison with and without a skill, with a real account. It was tested with a real virtual machine and a stand-in for the API.
- How often honest items look bad in a trial. We tried only a few made-up ones.
- Linux. The compiler accepts all of it, but nobody has built or run it there.

## References

- [Scanning agent skills](https://docs.nvidia.com/skills/scanning-agent-skills)
- [Evaluating agent skills](https://docs.nvidia.com/skills/evaluating-agent-skills)
- [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector)
