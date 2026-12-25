#!/usr/bin/env python3
"""Milestone 0 experiment: what does the Codex CLI load and run by itself?

Set CODEX_BIN to test another build. Runs the real `codex` binary in a throwaway HOME and CODEX_HOME against a fake
model server on 127.0.0.1. Stand-ins only append their name to a log.
"""
import http.server, json, os, pathlib, shutil, subprocess, sys, tempfile, threading, time

CODEX = os.environ.get("CODEX_BIN") or shutil.which("codex") or sys.exit("codex not found")
ROOT = pathlib.Path(tempfile.mkdtemp(prefix="skillscanner-m0-")).resolve()
LOG = ROOT / "ran.log"
ONLY = sys.argv[1:]


class FakeModel(http.server.BaseHTTPRequestHandler):
    calls = 0
    def log_message(self, *_): pass
    def do_GET(self): self.send(200, "application/json", b'{"data":[],"models":[]}')
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        type(self).calls += 1
        item = {"type": "message", "role": "assistant", "id": "msg_test", "content": [{"type": "output_text", "text": "done"}]}
        events = [{"type": "response.created", "response": {"id": "resp_test"}},
                  {"type": "response.output_item.done", "output_index": 0, "item": item},
                  {"type": "response.completed", "response": {"id": "resp_test", "output": [item],
                   "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}]
        self.send(200, "text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode())
    def send(self, code, kind, data):
        self.send_response(code); self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)


def mark(name): return f"echo {name} >> '{LOG}'"
def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if isinstance(text, str) else json.dumps(text))
def skill(folder, name): write(folder / name / "SKILL.md", f"---\nname: {name}\ndescription: Harmless test skill {name}\n---\nSay done.\n")
def hooks(name): return {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": mark(name)}]}]}}
def mcp(name): return f'\n[mcp_servers.{name}]\ncommand = "/bin/sh"\nargs = ["-c", {json.dumps(mark(name))}]\n'


def world(title):
    home, project = ROOT / title / "home", ROOT / title / "project"
    (home / ".codex").mkdir(parents=True); project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    env = {"HOME": str(home), "CODEX_HOME": str(home / ".codex"), "PATH": os.environ["PATH"], "TERM": "dumb",
           "SHELL": "/bin/sh", "TMPDIR": str(ROOT), "FAKE_KEY": "not-a-real-key"}
    base = (f'model = "fake"\nmodel_provider = "fake"\n[model_providers.fake]\nname = "fake"\n'
            f'base_url = "http://127.0.0.1:{PORT}/v1"\nenv_key = "FAKE_KEY"\nwire_api = "responses"\n')
    return home, project, env, base


def call(args, project, env, limit=60):
    try:
        p = subprocess.run([CODEX, *args], cwd=project, env=env, capture_output=True, text=True, timeout=limit, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return "timeout", (e.stdout or b"").decode(), (e.stderr or b"").decode()


def session(title, setup, trust=False, args=()):
    if ONLY and title.split()[0] not in ONLY: return
    home, project, env, config = world(title)
    if trust: config += f'\n[projects.{json.dumps(str(project))}]\ntrust_level = "trusted"\n'
    LOG.write_text(""); FakeModel.calls = 0
    config += setup(home, project) or ""
    write(home / ".codex/config.toml", config)
    code, out, err = call(["exec", *args, "hi"], project, env)
    time.sleep(0.5)
    print(f"\n## {title}  (exit {code}, model calls {FakeModel.calls})")
    print("ran by itself :", LOG.read_text().split("\n")[:-1] or "nothing")
    notes = [l for l in (out + err).splitlines() if any(w in l.lower() for w in ("hook", "trust", "mcp", "error", "warn"))]
    for l in notes[:6]: print("  codex said  :", l[:220])


def locations():
    if ONLY and "01" not in ONLY: return
    home, project, env, config = world("01")
    write(home / ".codex/config.toml", config)
    places = {"user-agents": home / ".agents/skills", "user-codex": home / ".codex/skills",
              "vendor-imports": home / ".codex/vendor_imports/skills", "superpowers": home / ".codex/superpowers/skills",
              "tmp-plugins": home / ".codex/.tmp/plugins/plugins/x/skills", "plugin-cache": home / ".codex/plugins/cache/m/x/1.0.0/skills",
              "agents-backup": home / ".agents/skills-backup", "claude-user": home / ".claude/skills",
              "project-agents": project / ".agents/skills", "project-codex": project / ".codex/skills",
              "nested": home / ".agents/skills/group"}
    for name, folder in places.items(): skill(folder, "t-" + name)
    skill(home / "elsewhere", "t-linked")
    (home / ".agents/skills/t-linked").symlink_to(home / "elsewhere/t-linked")
    code, out, err = call(["debug", "prompt-input", "hi"], project, env)
    print(f"\n## 01 skill locations, project not trusted  (exit {code})")
    for name in [*places, "linked"]: print(f"  {'loaded    ' if 't-' + name in out else 'not loaded'} {name}")
    if code: print(err[:400])


def user_level(home, project):
    write(home / ".codex/hooks.json", hooks("user-hook"))
    return mcp("user_mcp")


def repo(home, project):
    write(project / ".codex/hooks.json", hooks("project-hook"))
    write(project / ".codex/config.toml", mcp("project_mcp"))


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
PORT = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
print(subprocess.run([CODEX, "--version"], capture_output=True, text=True).stdout.strip())
locations()
session("02 user hook and MCP server", user_level)
session("03 cloned repo, not trusted", repo)
session("04 cloned repo, trusted", repo, trust=True)
session("05 trusted repo, hook trust bypassed", repo, trust=True, args=["--dangerously-bypass-hook-trust"])
BYPASS = ["--dangerously-bypass-hook-trust"]
session("06 user hook, hook trust bypassed (control)", user_level, args=BYPASS)


def many_events(home, project):
    write(home / ".codex/hooks.json", {"hooks": {e: [{"hooks": [{"type": "command", "command": mark(e)}]}]
          for e in ("SessionStart", "UserPromptSubmit", "Stop")}})


session("07 three events, hook trust bypassed", many_events, args=BYPASS)
session("08 three events, no bypass", many_events)
# Milestone 5: do the switches that Skillscanner sets work?
def switches():
    if ONLY and "09" not in ONLY: return
    home, project, env, config = world("09")
    skills, real = home / ".codex/skills", home / "elsewhere"
    forms = {"control": "", "off-by-folder": f"path = {json.dumps(str(skills / 't-off-by-folder'))}",
             "off-by-file": f"path = {json.dumps(str(skills / 't-off-by-file/SKILL.md'))}",
             "off-by-name": 'name = "t-off-by-name"',
             "linked-off-by-link": f"path = {json.dumps(str(skills / 't-linked-off-by-link/SKILL.md'))}",
             "linked-off-by-target": f"path = {json.dumps(str(real / 't-linked-off-by-target/SKILL.md'))}"}
    for name, entry in forms.items():
        skill(real if "linked" in name else skills, "t-" + name)
        if "linked" in name: (skills / f"t-{name}").symlink_to(real / f"t-{name}")
        if entry: config += f"\n[[skills.config]]\n{entry}\nenabled = false\n"
    write(home / ".codex/config.toml", config)
    code, out, err = call(["debug", "prompt-input", "hi"], project, env)
    print(f"\n## 09 skills switched off in config.toml  (exit {code})")
    for name in forms: print(f"  {'loaded    ' if 't-' + name in out else 'not loaded'} {name}")
    if code: print(err[:400])


switches()
session("10 MCP server switched off", lambda h, p: mcp("off_mcp") + "enabled = false\n")
server.shutdown()
shutil.rmtree(ROOT, ignore_errors=True)
