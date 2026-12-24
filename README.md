<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/skillscanner-banner-dark.svg">
    <img alt="Skillscanner. Know what a skill can do before it runs." src="branding/skillscanner-banner.svg" width="100%">
  </picture>
</h1>

<p align="center">
  <a href="https://hendrikreh.github.io/skillscanner/"><strong>Website</strong></a> ·
  <a href="https://hendrikreh.github.io/skillscanner/guide.html">User guide</a> ·
  <a href="#try-the-interface-preview">Try the preview</a> ·
  <a href="PLAN.md">Plan</a> ·
  <a href="docs/agent-behaviour.md">What agents run by themselves</a>
</p>

Skillscanner is a local security scanner for AI agent skills and plugins. It is designed to check what is already
installed on your Mac and what is waiting in a git repository, and to tell you in plain words what each item can do.

> [!IMPORTANT]
> **In development: there is no working scanner yet.** You can run an interface preview with sample data. Do not rely
> on it to judge a real skill.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/assets/screens/report-dark.png">
  <img alt="Report for a made-up plugin named release-notes, marked block. It lists what the plugin can do and shows the startup hook that sends a login file over the network." src="site/assets/screens/report-light.png">
</picture>

*The planned report, shown with sample data.*

## Why

A skill is text that steers an agent running with your permissions. A plugin can also bring programs that start on their
own. We tested what that means in practice, with harmless stand-ins:

- In Claude Code, a folder in `~/.claude/skills` can be a whole plugin. Its startup hook ran without a question.
- `claude -p` in a freshly cloned repository ran the project's hook and started its MCP server without asking for trust.
- One plugin's startup hook cannot stop another's. A check has to happen before the session starts.

The [full results](docs/agent-behaviour.md) cover Claude Code, Codex, Gemini CLI, Antigravity and Hermes, and say which
were tested and which come from documentation or source code.

## How it is designed to work

1. **Find.** List every skill, plugin, hook and server your agents can load, or read a git repository at an exact commit.
2. **X-ray.** Analyse the whole plugin without running any of it: instructions, scripts, hooks, servers, dependencies.
3. **Decide.** Show what it can do and why it needs attention: `pass`, `review`, `block` or `incomplete`. Never "safe".

One Rust engine does the work behind a versioned API. A command-line tool and this gpui app are its clients, so both
give the same answer. It works offline unless you switch an online check on.

## Try the interface preview

You need a Mac and a current stable [Rust](https://rustup.rs) toolchain. It was built and tested with Rust 1.100 on
Apple silicon; Xcode's Command Line Tools are enough.

```bash
git clone https://github.com/HendrikReh/skillscanner.git
cd skillscanner/app
cargo run --release
```

The first build takes a few minutes. The preview reads none of your skills and changes nothing. Buttons that would act
are switched off.

## Status

| Milestone | |
| --- | --- |
| M0 Check what agents load and run; test the app toolkit | Done |
| M1 Engine API, installed items, first analysers, `list` and `scan` | Next |
| M2 Remote git repositories and comparison | Planned |
| M3 Code and supply-chain analysis, policy | Planned |
| M4 Working desktop app | Planned |

The [plan](PLAN.md) has the threat model, architecture and later milestones.

## In this repository

| Folder | Contents |
| --- | --- |
| [`app`](app) | Interface preview in Rust and gpui |
| [`docs`](docs/agent-behaviour.md) | Findings about agent behaviour |
| [`experiments`](experiments) | The tests behind those findings |
| [`site`](site) | Website and user guide |
| [`branding`](branding) | Icon, logo and banners, with the script that builds them |

## License

[MIT](LICENSE). The website includes IBM Plex fonts under the
[SIL Open Font License 1.1](site/assets/fonts/OFL-1.1.txt).
