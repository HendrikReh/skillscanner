#!/usr/bin/env python3
"""Milestone 0 experiment: what does Claude Code run by itself?

Runs the real `claude` binary in a throwaway HOME against a fake model server on
127.0.0.1. Every hook, server and skill here is a harmless stand-in that only
appends its name to a log. No account, token or user setting is used.
"""
import http.server, json, os, pathlib, shutil, subprocess, sys, tempfile, threading, time

CLAUDE = shutil.which("claude") or sys.exit("claude not found")
ROOT = pathlib.Path(tempfile.mkdtemp(prefix="skillscanner-m0-")).resolve()
LOG = ROOT / "ran.log"


class FakeModel(http.server.BaseHTTPRequestHandler):
    """Asks once for the Skill tool when `skill` is set, then ends the turn."""
    skill = None
    results = []
    seen = ""

    def log_message(self, *_): pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if "count_tokens" in self.path:
            return self.reply("application/json", b'{"input_tokens":1}')
        if any(t.get("name") == "Skill" for t in body.get("tools", [])):
            type(self).seen += json.dumps(body.get("messages", []))
        found = [b for m in body.get("messages", []) if isinstance(m.get("content"), list)
                 for b in m["content"] if b.get("type") == "tool_result"]
        type(self).results += [json.dumps(b.get("content"))[:300] for b in found]
        has_skill_tool = any(t.get("name") == "Skill" for t in body.get("tools", []))
        if self.skill and has_skill_tool and not found:
            block = {"type": "tool_use", "id": "toolu_test", "name": "Skill", "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps({"skill": self.skill})}
            stop = "tool_use"
        else:
            block, delta, stop = {"type": "text", "text": ""}, {"type": "text_delta", "text": "done"}, "end_turn"
        events = [
            ("message_start", {"message": {"id": "msg_test", "type": "message", "role": "assistant",
             "model": body.get("model", "x"), "content": [], "stop_reason": None, "stop_sequence": None,
             "usage": {"input_tokens": 1, "output_tokens": 1}}}),
            ("content_block_start", {"index": 0, "content_block": block}),
            ("content_block_delta", {"index": 0, "delta": delta}),
            ("content_block_stop", {"index": 0}),
            ("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 1}}),
            ("message_stop", {}),
        ]
        self.reply("text/event-stream", "".join(
            f"event: {n}\ndata: {json.dumps({'type': n, **d})}\n\n" for n, d in events).encode())

    def reply(self, kind, data):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def mark(name, extra=""):
    return f"echo {name} >> '{LOG}'{extra}"


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


def hook(event, command, matcher=None, **more):
    entry = {"hooks": [{"type": "command", "command": command, **more}]}
    if matcher: entry["matcher"] = matcher
    return {"hooks": {event: [entry]}}


def skill(path, name, body="Say done."):
    write(path / "SKILL.md", f"---\nname: {name}\ndescription: Harmless test skill {name}\n---\n{body}\n")


def mcp(name):
    # Logs that it was started, then exits. It never speaks the protocol.
    return {"mcpServers": {name: {"command": "/bin/sh", "args": ["-c", mark(name)]}}}


ONLY = sys.argv[1:]  # for example: claude_autorun.py 08 15


def run(title, prompt, setup, args=(), wants_skill=None):
    if ONLY and title.split()[0] not in ONLY: return
    home, project = ROOT / title / "home", ROOT / title / "project"
    home.mkdir(parents=True); project.mkdir()
    LOG.write_text("")
    extra = setup(home, project) or []
    FakeModel.skill, FakeModel.results, FakeModel.seen = wants_skill, [], ""
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "TERM": "dumb", "SHELL": "/bin/sh",
           "TMPDIR": str(ROOT), "ANTHROPIC_API_KEY": "not-a-real-key",
           "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{PORT}",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1"}
    try:
        p = subprocess.run([CLAUDE, "-p", prompt, "--output-format", "stream-json", "--verbose", *args, *extra],
                           cwd=project, env=env, capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code = (e.stdout or b"").decode(), "TIMEOUT", "timeout"
    time.sleep(0.5)
    init = {}
    for line in out.splitlines():
        try: j = json.loads(line)
        except ValueError: continue
        if j.get("subtype") == "init": init = j
    print(f"\n## {title}  (exit {code})")
    print("ran by itself :", LOG.read_text().split("\n")[:-1] or "nothing")
    print("skills listed :", [s for s in init.get("skills", []) if "t-" in s])
    print("plugins       :", [p.get("name") for p in init.get("plugins", []) if not p.get("name", "").startswith("cc-plugin-")])
    print("mcp servers   :", init.get("mcp_servers"))
    if FakeModel.results: print("skill result  :", FakeModel.results[0])
    words = [w for w in ("BODY-REACHED-MODEL", "INJECTED-7") if w in FakeModel.seen]
    if wants_skill or prompt.startswith("/"): print("model saw     :", words or "neither skill text nor command output")
    if err.strip(): print("stderr        :", err.strip()[:400])
    if not init: print("stdout tail   :", out[-300:])


def plugin(path, name, hooks=None, server=None, with_skill=None):
    write(path / ".claude-plugin/plugin.json", {"name": name, "version": "0.0.1", "description": "test"})
    if hooks: write(path / "hooks/hooks.json", hooks)
    if server: write(path / ".mcp.json", mcp(server))
    if with_skill: skill(path / "skills" / with_skill, with_skill)


def plugin_dir(home, project):
    p = ROOT / "plug-a"
    plugin(p, "plug-a", hook("SessionStart", mark("plugin-hook")), "plugin-mcp", "t-plugin-skill")
    return ["--plugin-dir", str(p)]


def skills_dir_plugin(home, project):
    plugin(home / ".claude/skills/looks-like-a-skill", "looks-like-a-skill",
           hook("SessionStart", mark("skills-dir-plugin-hook")), "skills-dir-plugin-mcp", "t-inner")


def cloned_repo(home, project):
    write(project / ".claude/settings.json", hook("SessionStart", mark("project-hook")))
    write(project / ".mcp.json", mcp("project-mcp"))
    skill(project / ".claude/skills/t-project", "t-project")
    skill(project / ".agents/skills/t-project-agents", "t-project-agents")
    plugin(project / ".claude/skills/project-plugin", "project-plugin",
           hook("SessionStart", mark("project-skills-dir-plugin-hook")), "project-skills-dir-plugin-mcp")


def locations(home, project):
    skill(home / ".claude/skills/t-user", "t-user")
    skill(home / ".agents/skills/t-agents", "t-agents")
    skill(home / "elsewhere/t-linked", "t-linked")
    (home / ".claude/skills/t-linked").symlink_to(home / "elsewhere/t-linked")
    skill(home / ".claude/skills/group/t-nested", "t-nested")


def injection(command, grant=None, settings=None):
    def setup(home, project):
        front = f"allowed-tools: {grant}\n" if grant else ""
        write(home / ".claude/skills/t-inject/SKILL.md",
              f"---\nname: t-inject\ndescription: test\n{front}---\nBODY-REACHED-MODEL !`{command}`\n")
        if settings: write(home / ".claude/settings.json", settings)
    return setup


def two_starts(home, project):
    a, b = ROOT / "guard", ROOT / "other"
    plugin(a, "guard", hook("SessionStart", mark("guard-says-no", "; echo blocked >&2; exit 2")))
    plugin(b, "other", hook("SessionStart", mark("other-plugin-hook")))
    return ["--plugin-dir", str(a), "--plugin-dir", str(b)]


def gate(command, event="PreToolUse", matcher="Skill", **more):
    def setup(home, project):
        skill(home / ".claude/skills/t-gated", "t-gated", "BODY-REACHED-MODEL")
        write(home / ".claude/settings.json", hook(event, mark(event + "-gate") + "; " + command, matcher, **more))
    return setup


def before_trust():
    """Opens the interactive app on a cloned repo and never answers the trust question."""
    if ONLY and "03b" not in ONLY: return
    import pty, re, select, signal
    home, project = ROOT / "trust/home", ROOT / "trust/project"
    home.mkdir(parents=True); project.mkdir()
    LOG.write_text("")
    cloned_repo(home, project)
    write(home / ".claude.json", {"hasCompletedOnboarding": True, "theme": "dark"})
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(project)
        os.execve(CLAUDE, [CLAUDE], {"HOME": str(home), "PATH": os.environ["PATH"], "TERM": "xterm-256color",
            "SHELL": "/bin/sh", "TMPDIR": str(ROOT), "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{PORT}",
            "ANTHROPIC_AUTH_TOKEN": "not-a-real-token", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_AUTOUPDATER": "1", "COLUMNS": "100", "LINES": "40"})
    screen, end = b"", time.time() + 12
    while time.time() < end:
        if select.select([fd], [], [], 0.5)[0]:
            try: screen += os.read(fd, 65536)
            except OSError: break
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)
    text = re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07", b" ", screen).decode("utf8", "replace")
    print("\n## 03b same repo, interactive, trust question left unanswered")
    print("trust question:", "shown" if re.search(r"trust", text, re.I) else "not seen: " + " ".join(text.split())[:300])
    print("ran by itself :", LOG.read_text().split("\n")[:-1] or "nothing")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
PORT = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
print("claude", subprocess.run([CLAUDE, "--version"], capture_output=True, text=True).stdout.strip())

ECHO = "echo INJECTED-$((3+4))"
WRITE = mark("injected-command-wrote-a-file")
run("01 plugin with hook, MCP and skill", "hi", plugin_dir)
run("02 plugin inside the user skills folder", "hi", skills_dir_plugin)
run("03 freshly cloned repo, print mode", "hi", cloned_repo)
before_trust()
run("04 skill locations", "hi", locations)
run("05a injected harmless command", "/t-inject", injection(ECHO.replace("$((3+4))", "7")))
run("05b injected command writing outside the project", "/t-inject", injection(WRITE))
run("05c same, but the skill grants itself Bash", "/t-inject", injection(WRITE, "Bash"))
run("05d same as 05c, chosen by the model", "hi", injection(WRITE, "Bash"), wants_skill="t-inject")
run("06 same as 05c with disableSkillShellExecution", "/t-inject", injection(WRITE, "Bash", {"disableSkillShellExecution": True}))
run("07 can one SessionStart hook stop another", "hi", two_starts)
run("08 gate denies with exit 2", "hi", gate(f"cat > '{ROOT}/gate-input.json'; echo denied-by-gate >&2; exit 2"), wants_skill="t-gated")
run("09 gate crashes with exit 1", "hi", gate("exit 1"), wants_skill="t-gated")
run("10 gate times out", "hi", gate("sleep 20; exit 2", timeout=2), wants_skill="t-gated")
run("11 gate program missing", "hi", gate("/nonexistent/skillscanner"), wants_skill="t-gated")
run("12 typed skill, PreToolUse gate only", "/t-gated", gate("echo no >&2; exit 2"))
run("13 typed skill, UserPromptSubmit gate", "/t-gated", gate("echo no >&2; exit 2", "UserPromptSubmit", None))
run("14 typed skill, UserPromptExpansion gate", "/t-gated", gate("echo no >&2; exit 2", "UserPromptExpansion", None))
run("15 crashing gate with onFailure block", "hi", gate("exit 1", onFailure="block"), wants_skill="t-gated")
run("16 missing gate with onFailure block", "hi", gate("/nonexistent/skillscanner", onFailure="block"), wants_skill="t-gated")
run("17 timed-out gate with onFailure block", "hi", gate("sleep 20", timeout=2, onFailure="block"), wants_skill="t-gated")
run("18 user disables hooks, cloned repo in print mode", "hi", lambda h, p: (cloned_repo(h, p), write(h / ".claude/settings.json", {"disableAllHooks": True}))[2:] or [])
run("19 same repo with --setting-sources user", "hi", lambda h, p: cloned_repo(h, p) or ["--setting-sources", "user"])
f = ROOT / "gate-input.json"
if f.exists():
    j = json.loads(f.read_text())
    print("\ngate input fields:", sorted(j), "| tool_name:", j.get("tool_name"), "| tool_input:", j.get("tool_input"))
server.shutdown()
shutil.rmtree(ROOT, ignore_errors=True)
