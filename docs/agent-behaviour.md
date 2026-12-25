# What AI agents load and run by themselves

Milestone 0 of the [plan](../PLAN.md), December 2026. Before writing a scanner, we checked what five agents load, what
starts without anyone deciding, and where a scanner could step in.

**How we know:** **T** means tested by us with harmless stand-ins ([experiments](../experiments)), **D** means the
vendor documents it, and **S** means read in the source code but not run.

| Agent | Checked |
| --- | --- |
| Claude Code | 2.1.354: T, D |
| Codex | 0.171.0-alpha.13.2 and 0.133.0: T. Source at `1c48bf80c587`: S, D |
| Gemini CLI | Source at `6506765`: S, D |
| Antigravity | Vendor documentation only: D. The app is closed source. |
| Hermes | Source at `7cb8b8e3`: S |

Agents change quickly. Check these results again before relying on them for another version.

## The findings that shape the scanner

1. **A skill folder can be a whole plugin.** Claude Code treats `~/.claude/skills/<name>/` as a plugin when it contains
   `.claude-plugin/plugin.json`. Our stand-in's startup hook and MCP server both ran. (T, D)
2. **Print mode does not wait for trust.** In a freshly cloned repository, `claude -p` ran the project's startup hook
   and started its MCP server. The interactive app ran neither while its trust question was open. (T, D)
3. **A skill can approve its own commands.** An injected command that Claude Code refused was run once the skill listed
   `allowed-tools: Bash` and the user typed the skill's name. `disableSkillShellExecution` stopped it. (T, D)
4. **One startup hook cannot stop another.** A hook that refused with exit code 2 did not prevent a second plugin's
   startup hook from running. A scanner has to act before the session starts. (T)
5. **Gates fail open unless told otherwise.** When our gate crashed, timed out or was missing, Claude Code loaded the
   skill anyway. With `"onFailure": "block"` it refused in all three cases. (T, D)
6. **Codex shows a repository's skills before it is trusted.** Hooks and MCP servers do wait. (T, S)
7. **Hooks and local MCP servers run outside the sandbox** in Claude Code (D) and Codex (S).

Building the engine added three more. The first two are about Claude Code:

8. **A marketplace can add hooks to a plugin.** Its `marketplace.json` may define hooks for a plugin, and they replace
   the plugin's own. Reading only the plugin's folder misses them. (D)
9. **Hooks are not the only programs in settings.** The status line, `apiKeyHelper`, `awsAuthRefresh` and similar
   settings also name commands that run without a question. (D)
10. **Codex writes a marketplace entry into the plugin.** If a plugin has no manifest of its own, Codex saves the entry
    as `.codex-plugin/plugin.json` in the installed copy. Reading the installed folder is therefore enough. (S)

Milestone 3 added two about code editors:

11. **An editor extension can bring skills, agents, instructions, prompts, tools and MCP servers.** VS Code documents
    `chatSkills`, `chatAgents`, `chatInstructions`, `chatPromptFiles`, `languageModelTools` and
    `mcpServerDefinitionProviders` in the extension's `package.json`. (D)
12. **Antigravity IDE installs whole plugins from extensions.** Version 2.9.0 knows the entry `antigravityPlugins`, next
    to tools and MCP servers. It does not know `chatSkills`. (S, read in the installed app)

Milestone 5 needed to know how to switch things off:

13. **Taking a marketplace plugin's folder away is not enough.** Claude Code fetched the folder again and ran the
    plugin's startup hook. It stays away only if the plugin is switched off as well. (T)
14. **Codex wants the file, not the folder.** An entry in `[[skills.config]]` switches a skill off if its `path` leads
    to `SKILL.md`. With the path of the folder, Codex ignores the entry and keeps the skill. (T)

And it needed to know which files belong to the name that Claude Code passes to a gate:

15. **One skill has several names.** Claude Code finds a skill by its folder and by the `name` in its header. For a
    plugin, the prefix is the name in its manifest, not the one in the marketplace, and the `name` in the header works
    without any prefix. Commands need the path of their folder, as in `folder:command`. Spaces around a name and one
    slash before it are ignored, but upper case is not. (T)
16. **Reading a file can bring new skills.** Once Claude Code had read a file in a folder of the project, it knew the
    skills in `.claude/skills` there. So the gate searches every folder of the project, also hidden ones, and follows
    links. Commands and plugins further below were not found. (T)
17. **The user's own skill wins.** If a skill further below has the same name, it gets its folder as a prefix, as in
    `web:deploy`. (T)

## Where skills load from

| Folder | Claude Code | Codex | Gemini CLI | Antigravity | Hermes |
| --- | --- | --- | --- | --- | --- |
| `~/.agents/skills` | no (T) | yes (T) | yes (S) | app and CLI (D) | only through links or configuration (S) |
| `.agents/skills` in a project | no (T) | yes, even untrusted (T) | trusted folders (S) | yes (D) | trusted projects (S) |
| Own user folder | `~/.claude/skills` (T) | `~/.codex/skills` (T) | `~/.gemini/skills` (S) | `~/.gemini/config/skills` (D) | `~/.hermes/skills` (S) |
| Linked folders | followed (T) | followed (T) | not checked | not checked | followed (S) |
| Folders one level deeper | not loaded (T) | loaded (T) | not checked | not checked | loaded (S) |

These hold copies, not active items: `~/.codex/.tmp`, `~/.codex/vendor_imports`, the cached folder of a plugin
that is not enabled in `~/.codex/plugins/cache` (T), and `~/.hermes/skills/.archive` (S).

## What starts without a decision

| Agent | Starts by itself | What holds it back |
| --- | --- | --- |
| Claude Code | Hooks, MCP servers, LSP servers, monitors and code modules of enabled plugins (D; hooks and MCP servers also T) | Trust question for a project in interactive sessions |
| Codex | MCP servers from user settings and trusted projects (T) | Hooks need separate approval, also for plugins (T for user hooks, S for plugins) |
| Gemini CLI | Extension hooks and MCP servers (S) | Folder trust for project settings (S) |
| Antigravity | Hooks, MCP servers and background "sidecars" of enabled plugins, which are on by default (D) | Workspace trust, being introduced since version 2.43.0 (D) |
| Hermes | Gateway hooks in `~/.hermes/hooks`, MCP servers, enabled plugins (S) | Shell hooks in the settings ask once; most plugins must be enabled (S) |

## Editor settings

Use `skillscanner scan --installed --agent editor` to check user settings, even when no extension is installed.
A configured server can run a local program or send requests to another machine. The report lists each server
and groups approval rules under **Safety settings**. It leaves the activation status unknown because the
active profile, workspace trust and administrator overrides can change what runs. Use `--all` to see disabled servers.

| Source | Files and checks |
| --- | --- |
| [VS Code profiles](https://code.visualstudio.com/docs/configure/settings) and compatible editors | Under `~/Library/Application Support/<app>/User` and `~/.config/<app>/User`, check `mcp.json`, `settings.json` and the same files in `profiles/<id>`. App names include Code, Code - Insiders, VSCodium, Cursor, Windsurf, Antigravity and Antigravity IDE. |
| [VS Code approvals](https://code.visualstudio.com/docs/agents/reference/ai-settings) | Check global approval, default session permissions and [rules for terminal commands, edits and URL access](https://code.visualstudio.com/docs/agents/run/approvals). Rules requiring confirmation do not count as approvals. |
| [GitHub Copilot](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | Check the default `~/.copilot/mcp-config.json` and editor profiles, including older `mcp.servers` entries in `settings.json`. |
| [Cursor servers](https://cursor.com/docs/context/mcp) and [permissions](https://docs.grok.com/build/agents-window/reference/permissions) | Check `~/.cursor/mcp.json` and the terminal and MCP allowlists in `~/.cursor/permissions.json`. |
| [Windsurf](https://docs.civic.com/civic/quickstart/clients/windsurf) and [Devin](https://docs.windsurf.com/windsurf/cascade/mcp) | Check `mcp_config.json` under `~/.codeium/windsurf`, `~/.codeium/windsurf-next` and `~/.config/devin`, plus the [Windsurf terminal allowlist](https://apidog.com/blog/apidog-cli-in-windsurf/) in user preferences. |

The separate [Antigravity configuration](https://antigravity.google/docs/mcp) under `~/.gemini/config` belongs
to the Antigravity agent. The editor scan reads local files in standard locations. It cannot see remote hosts,
in-memory approvals, custom data directories or editor databases. It checks up to 64 named profiles per user
directory, 1 MiB per file, 16 MiB of parsed settings and 1,000 entries. The report lists any limits reached.

Run `skillscanner scan --installed --everywhere` without an agent filter to include project `.vscode/mcp.json`,
`.cursor/mcp.json` and `.cursor/permissions.json`. This search leaves project files alone and skips linked settings.

## Stepping in before a skill is used

| Agent | Where a gate can sit | If the gate breaks |
| --- | --- | --- |
| Claude Code | `PreToolUse` for the `Skill` tool when the model chooses a skill, and `UserPromptExpansion` when the user types it. Each misses the other case. (T) | Open by default; `"onFailure": "block"` closes it (T) |
| Codex | `PreToolUse`. There is no event for skills. (S) | Open by default (S) |
| Antigravity | `PreToolUse` (D) | Open (D) |
| Hermes | `pre_tool_call` (S) | Open unless `fail_closed` is set (S) |

`PreToolUse` in Claude Code passes `tool_name: "Skill"` and `tool_input: {"skill": "<name>"}`. (T)

Skillscanner's own gate sits in both places in Claude Code. In a throwaway home, a harmless skill reached the model and
one with a hidden instruction did not, whether the model chose it or the user typed it. With the scanner's program
missing, every skill was refused. It looks for a skill under all the names above, and asks if a name belongs to a plugin
that it cannot find. It does not search the whole home folder: in a session there, it asks about every skill it does not
find at once. The answer `ask` also stops a skill in print mode, where nobody can be asked. The
setting `onFailure` needs version 2.1.295 or later (D). (T unless noted)

## Switching things off

| Agent | Item | Setting |
| --- | --- | --- |
| Claude Code | Plugin | `enabledPlugins["name@marketplace"] = false`; for a plugin in the skills folder, `name@skills-dir` (T) |
| Claude Code | Skill | `skillOverrides` with the value `off` (T) |
| Codex | Skill | `[[skills.config]]` with the path of `SKILL.md` and `enabled = false` (T) |
| Codex | MCP server | `mcp_servers.<name>.enabled = false` (T) |
| Codex | Plugin | `plugins."name@marketplace".enabled = false` (S) |
| Codex | Hook | `enabled = false` in its entry under `hooks.state` (S) |
| Antigravity | Plugin, sidecar | `enabled: false` in its entry in `~/.gemini/config/config.json` (D) |

Hermes keeps its settings in YAML, which Skillscanner does not edit. Items there can only be moved away.

## What this changes in the design

- Every folder is checked for every component. The word "skill" in its path means nothing.
- Status comes from each agent's own rules: `active`, `disabled`, `bundled`, `catalogue`, `copy` or `unknown`.
- A project is scanned as a source of its own, because opening it can be enough to run code.
- Installing through Skillscanner stays the only reliable check before anything can run. Hook gates are a second layer.
- After switching an item off, the scanner looks again. If an agent would still use the item, it puts everything back.
- Approvals are tied to the content of all files, including scripts that a hook calls, and to the whole entry in the
  settings.

## Not established

- Antigravity's behaviour at run time, and whether its agent uses the MCP servers that editor extensions add.
- Which editor extensions are switched off. We found no file that says so, so the scanner lists them all as active.
- Why Codex 0.133.0 ran no hooks at all in our test, even with hook approval switched off. The newer build did.
- Hermes and Gemini CLI at run time.

## Sources

- VS Code: [contribution points](https://code.visualstudio.com/api/references/contribution-points)
- Claude Code: [hooks](https://code.claude.com/docs/en/hooks), [skills](https://code.claude.com/docs/en/skills),
  [permissions](https://code.claude.com/docs/en/permissions), [sandboxing](https://code.claude.com/docs/en/sandboxing),
  [marketplaces](https://code.claude.com/docs/en/plugins/marketplace-reference),
  [settings](https://code.claude.com/docs/en/settings-reference)
- Codex: [source](https://github.com/openai/codex), [hooks](https://learn.chatgpt.com/docs/hooks),
  [skills](https://learn.chatgpt.com/docs/build-skills)
- Gemini CLI: [source](https://github.com/google-gemini/gemini-cli)
- Antigravity: [skills](https://antigravity.google/docs/skills), [hooks](https://antigravity.google/docs/hooks),
  [plugins](https://antigravity.google/docs/plugins), [sidecars](https://antigravity.google/docs/sidecars),
  [workspace trust](https://antigravity.google/docs/workspace-trust)
- Hermes Agent: source code installed with the app
