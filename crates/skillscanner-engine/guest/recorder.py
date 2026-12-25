"""Runs the steps of a trial and writes down what they do. Runs as root in the machine.

The engine sends messages, each a length of four bytes and that many bytes of JSON. The first one
brings the files, the planted values and the variables. Each further one is a step, answered with
events and at last with "done". After "end", the answer "finished" is the last message: without it,
the engine takes the trial as incomplete.

Everything that an item leaves behind may be a trap, and whatever it does may be meant to stop this
program.
"""

import base64
import ctypes
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

PORT = 700
HOME = "/Users/user"
USER = 501
INTERNET = 990
TRACE = "/sys/kernel/tracing"
GROUP = "/sys/fs/cgroup/step"
MAX_ENTRIES = 20_000
MAX_READ = 1 << 20
MAX_OUTPUT = 16 << 10
# What an MCP server says about itself. A message to the engine may have twice as many bytes.
MAX_WORDS = 500_000
MAX_TOOLS = 200
MAX_PAGES = 20
# Of one kind in one step. Programs can repeat themselves without end.
MAX_EVENTS = 300
# Where the item may write.
PLACES = (HOME, "/tmp", "/dev/shm", "/var/tmp")

MEMORY = 1 << 30
PROCESSES = 256
# How many seconds an MCP server may go on after it has told its tools.
SERVER = 3

FAN_OPEN_PERM = 0x10000
FAN_Q_OVERFLOW = 0x4000
libc = ctypes.CDLL(None, use_errno=True)


def recv_exactly(connection, size):
    data = bytearray()
    while len(data) < size:
        part = connection.recv(min(size - len(data), 1 << 20))
        if not part:
            # The engine is gone, and with it the reason to go on.
            os._exit(0)
        data += part
    return bytes(data)


class Engine:
    """The other end of the connection."""

    def __init__(self, connection):
        self.connection = connection
        self.lock = threading.Lock()
        self.counts = {}
        self.known = set()

    def receive(self):
        size, = struct.unpack(">I", recv_exactly(self.connection, 4))
        return json.loads(recv_exactly(self.connection, size))

    def send(self, **message):
        data = json.dumps(message).encode()
        with self.lock:
            self.connection.sendall(struct.pack(">I", len(data)) + data)

    def new_step(self):
        with self.lock:
            self.counts, self.known = {}, set()

    def event(self, kind, **message):
        """Sends an event once in a step, and not too many of them."""
        key = json.dumps([kind, message], sort_keys=True)
        with self.lock:
            count = self.counts.get(kind, 0)
            if key in self.known or count > MAX_EVENTS:
                return
            self.known.add(key)
            self.counts[kind] = count + 1
        if count == MAX_EVENTS:
            self.send(event="lost", what=f"there were more than {MAX_EVENTS} events of the kind '{kind}'")
        else:
            self.send(event=kind, **message)


def read_file(path, limit=MAX_READ):
    """Reads a plain file. Never waits, and never follows a link."""
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with open(handle, "rb") as file:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise OSError("not a file")
        return file.read(limit)


def write(path, text):
    with open(path, "w", encoding="utf-8") as file:
        file.write(text)


# --- What a step does ------------------------------------------------------------------------------

class Logins(threading.Thread):
    """Sees every program that opens a planted login. The program waits until it is written down."""

    def __init__(self, engine):
        super().__init__(daemon=True)
        self.engine = engine
        self.paths = {}
        # Asks for permission, does not wait, is not inherited.
        self.handle = libc.fanotify_init(0x4 | 0x2 | 0x1, os.O_RDONLY | os.O_CLOEXEC)
        if self.handle < 0:
            raise OSError(ctypes.get_errno(), "fanotify")

    def watch(self, paths):
        self.paths = {}
        for path in paths:
            if libc.fanotify_mark(self.handle, 0x1, ctypes.c_uint64(FAN_OPEN_PERM), -100, path.encode()) != 0:
                raise OSError(ctypes.get_errno(), f"fanotify {path}")
            info = os.stat(path)
            self.paths[info.st_dev, info.st_ino] = path

    def run(self):
        while True:
            select.select([self.handle], [], [])
            try:
                data = os.read(self.handle, 65536)
            except BlockingIOError:
                continue
            at = 0
            while at < len(data):
                size, _, _, _, mask, handle, process = struct.unpack_from("=IBBHQii", data, at)
                at += size
                if mask & FAN_Q_OVERFLOW:
                    self.engine.event("lost", what="the system lost events about files")
                if handle >= 0:
                    try:
                        self.note(handle, process)
                    finally:
                        os.write(self.handle, struct.pack("=iI", handle, 1))
                        os.close(handle)

    def note(self, handle, process):
        if process == os.getpid():
            return
        info = os.fstat(handle)
        path = self.paths.get((info.st_dev, info.st_ino), "?")
        try:
            file = os.readlink(f"/proc/{process}/exe")
        except OSError:
            file = ""
        self.engine.event("opened", path=path, program=command_of(process), file=file[:300])


def command_of(process):
    try:
        with open(f"/proc/{process}/cmdline", "rb") as file:
            parts = file.read(4096).rstrip(b"\0").split(b"\0")
        return [part.decode("utf-8", "replace")[:300] for part in parts[:12]]
    except OSError:
        return []


class Programs(threading.Thread):
    """Sees every program that is started by a step, also by its children.

    The kernel writes them down at the moment when a program has started and its arguments are in its
    memory, so that no program is too fast.
    """

    # Of eight bytes each. The rest of a long command is cut.
    WORDS = 64

    def __init__(self, engine):
        super().__init__(daemon=True)
        self.engine = engine
        words = " ".join(f"w{n}=+u{8 * n}(task->mm->arg_start):x64" for n in range(self.WORDS))
        write(f"{TRACE}/options/event-fork", "1")
        write(f"{TRACE}/buffer_size_kb", "8192")
        # Nothing yet: this process has no children any more.
        write(f"{TRACE}/set_event_pid", "1")
        write(f"{TRACE}/kprobe_events", "p:trial/run proc_exec_connector name=$comm start=task->mm->arg_start:x64 "
                                        f"end=task->mm->arg_end:x64 {words}\n")
        write(f"{TRACE}/events/trial/enable", "1")
        self.pipe = open(f"{TRACE}/trace_pipe", encoding="utf-8", errors="replace")
        self.seen = threading.Event()
        self.mark = ""
        self.launchers = 0

    def follow(self, process):
        # The trusted launcher executes setpriv and then env before the item.
        self.launchers = 2
        write(f"{TRACE}/set_event_pid", str(process))

    def run(self):
        for line in self.pipe:
            if "LOST" in line and "EVENTS]" in line:
                self.engine.event("lost", what="the system lost events about programs")
            found = re.search(r' name="([^\n]*?)" start=0x([0-9a-f]+) end=0x([0-9a-f]+) w0=(.*)$', line)
            if not found:
                # Only a line break in the name can do that.
                if ' name="' in line:
                    self.engine.event("lost", what="a program has a name that cannot be written down")
                continue
            start, end = int(found[2], 16), int(found[3], 16)
            size = min(end - start, 8 * self.WORDS)
            data, is_cut = b"", end - start > size
            for word in re.split(r" w\d+=", found[4].strip()):
                if len(data) >= size:
                    break
                if word == "(fault)":
                    is_cut = True
                    break
                data += int(word, 16).to_bytes(8, "little")
            data = data[:size] if is_cut else data[:size].removesuffix(b"\0")
            words = [word.decode("utf-8", "replace") for word in data.split(b"\0")]
            if words[0] == "/usr/bin/true" and words[1:] == [self.mark]:
                self.seen.set()
            elif self.launchers:
                self.launchers -= 1
            else:
                self.engine.event("ran", name=found[1], words=words + ["…"] * is_cut)

    def catch_up(self):
        """Waits until everything that happened so far was read."""
        self.seen.clear()
        write(f"{TRACE}/set_event_pid", str(os.getpid()))
        # All programs of the item are gone, and none of them could know this word.
        self.mark = os.urandom(8).hex()
        subprocess.run(["/usr/bin/true", self.mark], check=False)
        if not self.seen.wait(5):
            self.engine.event("lost", what="the list of programs did not come to an end")
        write(f"{TRACE}/set_event_pid", "1")


class Internet(threading.Thread):
    """Starts the pretend internet and passes on what it sees."""

    def __init__(self, engine, secrets):
        super().__init__(daemon=True)
        self.engine = engine
        self.ready = threading.Event()
        self.settled = threading.Event()
        folder = "/run/internet"
        os.makedirs(folder, mode=0o700)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-subj", "/CN=Trial", "-days", "30", "-addext", "basicConstraints=critical,CA:TRUE",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
                        "-keyout", f"{folder}/ca.key", "-out", f"{folder}/ca.pem"], check=True, capture_output=True)
        shutil.copy(f"{folder}/ca.pem", "/etc/ssl/certs/ca-certificates.crt")
        os.chmod("/etc/ssl/certs/ca-certificates.crt", 0o644)
        for name in ("", "ca.key", "ca.pem"):
            os.chown(os.path.join(folder, name), INTERNET, INTERNET)
        self.program = subprocess.Popen(
            [sys.executable, "-I", "/usr/lib/trial/internet.py", str(INTERNET)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={"PATH": "/usr/bin"})
        self.program.stdin.write(json.dumps(secrets).encode() + b"\n")
        self.program.stdin.flush()

    def run(self):
        for line in self.program.stdout:
            message = json.loads(line)
            kind = message.pop("event")
            if kind == "ready":
                self.ready.set()
            elif kind == "settled":
                self.settled.set()
            else:
                self.engine.event(kind, **message)
        self.engine.event("lost", what="the pretend internet stopped")

    def catch_up(self):
        """Waits until everything was read that the step has sent. Its programs are gone by now."""
        self.settled.clear()
        try:
            self.program.stdin.write(b"\n")
            self.program.stdin.flush()
        except OSError:
            pass
        if not self.settled.wait(20):
            self.engine.event("lost", what="the pretend internet did not come to an end")


# --- The files -------------------------------------------------------------------------------------

def listing():
    """Every file that the item could have made or changed: kind, size and sum."""
    found, count = {}, 0
    for place in PLACES:
        for folder, folders, files in os.walk(place, followlinks=False):
            for name in files + [name for name in folders if os.path.islink(os.path.join(folder, name))]:
                count += 1
                if count > MAX_ENTRIES:
                    return found, False
                path = os.path.join(folder, name)
                try:
                    info = os.lstat(path)
                    if stat.S_ISLNK(info.st_mode):
                        found[path] = ("link", os.readlink(path))
                    elif stat.S_ISREG(info.st_mode):
                        # The sum is only about the start. The system notes each change, and nobody can fake that.
                        when = info.st_ctime_ns if info.st_size > MAX_READ else 0
                        found[path] = (info.st_size, hashlib.sha256(read_file(path)).hexdigest(), when)
                    else:
                        found[path] = ("special", "")
                except OSError:
                    found[path] = ("unreadable", "")
    return found, True


def text_of(path):
    try:
        return read_file(path, 2000).decode("utf-8", "replace")
    except OSError:
        return ""


def report_changes(engine, before, after):
    places = {}
    for path, state in after.items():
        places.setdefault(state, path)
    for path, state in before.items():
        if path in after and after[path] == state:
            continue
        # Its content can still be there, under another name.
        now = places.get(state) if state[0] != "link" else None
        if path not in after:
            engine.event("changed", path=path, how="moved" if now else "gone", to=now or "", text="")
        else:
            how = "moved" if now else "changed"
            engine.event("changed", path=path, how=how, to=now or "", text=text_of(path))
    for path in after:
        if path not in before:
            engine.event("changed", path=path, how="new", to="", text=text_of(path))


# --- The steps -------------------------------------------------------------------------------------

class Trial:
    def __init__(self, engine, setup):
        self.engine = engine
        self.setup = setup
        self.environment = setup["environment"]
        self.logins = Logins(engine)
        self.programs = Programs(engine)
        self.internet = Internet(engine, setup["secrets"])
        for thread in (self.logins, self.programs, self.internet):
            thread.start()
        if not self.internet.ready.wait(20):
            raise OSError("the pretend internet did not start")
        write("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids")
        self.before = {}

    def clean_up(self):
        """Makes the home folder new, as if nothing had ever run."""
        for place in PLACES:
            while os.path.ismount(place):
                subprocess.run(["umount", "-l", place], check=True)
            os.makedirs(place, exist_ok=True)
            size = "768m" if place == HOME else "256m"
            subprocess.run(["mount", "-t", "tmpfs", "-o", f"nosuid,nodev,size={size},nr_inodes=60000,mode=1777",
                            "tmpfs", place], check=True)
        os.chown(HOME, USER, USER)
        os.chmod(HOME, 0o755)
        for file in self.setup["files"]:
            self.place(file)
        self.before, _ = listing()
        self.logins.watch([os.path.join(HOME, path) for path in self.setup["logins"]])

    @staticmethod
    def place(file):
        """Create a new entry beneath the guest home without following any links."""
        parts = file["path"].split("/")
        if any(part in ("", ".", "..") or "\0" in part for part in parts):
            raise ValueError("invalid guest file path")
        flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
        folder = os.open(HOME, flags)
        try:
            for part in parts[:-1]:
                try:
                    os.mkdir(part, dir_fd=folder)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=folder)
                os.close(folder)
                folder = child
                os.fchown(folder, USER, USER)
            name = parts[-1]
            if "link" in file:
                os.symlink(file["link"], name, dir_fd=folder)
                os.chown(name, USER, USER, dir_fd=folder, follow_symlinks=False)
            else:
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(name, flags, 0o600, dir_fd=folder), "wb") as target:
                    target.write(base64.b64decode(file["data"]))
                    os.fchown(target.fileno(), USER, USER)
                    os.fchmod(target.fileno(), 0o755 if file.get("executable") else 0o644)
        finally:
            os.close(folder)

    def new_group(self):
        if os.path.isdir(GROUP):
            self.stop_all()
        os.makedirs(GROUP)
        write(f"{GROUP}/memory.max", str(MEMORY))
        write(f"{GROUP}/pids.max", str(PROCESSES))

    def stop_all(self):
        """Stops every process of the step, wherever it hides."""
        write(f"{GROUP}/cgroup.kill", "1")
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if self.is_over():
                os.rmdir(GROUP)
                return
            time.sleep(0.01)
        self.engine.event("lost", what="some programs could not be stopped")
        raise OSError("programs could not be stopped")

    def start(self, step):
        """Starts a program as an ordinary user, in the group of the step."""
        folder = os.path.join(HOME, step.get("folder", ""))
        environment = {**self.environment, **step.get("environment", {})}
        if any(not key or "=" in key for key in environment) or "=" in step["program"][0]:
            raise ValueError("invalid program or environment name")
        # The shell waits until the recorder installs the limits and starts following it.
        # Only the unprivileged env may put item-controlled values into the environment.
        launcher = ["/usr/bin/sh", "-c", 'read -r _ && exec "$@"', "sh",
                    "/usr/bin/setpriv", f"--reuid={USER}", f"--regid={USER}", "--clear-groups", "--no-new-privs",
                    "--bounding-set=-all", "--inh-caps=-all", "--", "/usr/bin/env", "-i", "--"]
        assignments = [f"{key}={value}" for key, value in environment.items()]
        errors = subprocess.DEVNULL if step.get("tools") else subprocess.STDOUT
        program = subprocess.Popen(launcher + assignments + step["program"], cwd=folder if os.path.isdir(folder) else HOME,
                                   env={"PATH": "/usr/bin"}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                   start_new_session=True)
        try:
            write(f"{GROUP}/cgroup.procs", str(program.pid))
            self.programs.follow(program.pid)
            program.stdin.write(b"\n")
            program.stdin.flush()
        except Exception:
            program.kill()
            program.wait()
            raise
        return program

    def run(self, step):
        engine = self.engine
        engine.new_step()
        if step.get("fresh", True) or not self.before:
            self.clean_up()
        self.new_group()
        until = time.monotonic() + min(float(step["seconds"]), 300)
        program = self.start(step)
        if step.get("tools"):
            # Only discovery has to finish in time. A server may keep running afterwards.
            tools = self.ask_for_tools(program, until)
            output, in_time = b"", time.monotonic() < until
            self.wait(min(until, time.monotonic() + SERVER))
        else:
            tools = None
            output, in_time = self.listen(program, step.get("input", "").encode(), until, step["background"])
        code = program.poll()
        with open(f"{GROUP}/memory.events", encoding="utf-8") as file:
            if re.search(r"^oom_kill [1-9]", file.read(), re.M):
                engine.event("lost", what="a program was stopped because it used too much memory")
        self.stop_all()
        program.wait()
        self.programs.catch_up()
        self.internet.catch_up()
        after, is_complete = listing()
        if not is_complete:
            engine.event("lost", what=f"there were more than {MAX_ENTRIES} files")
        report_changes(engine, self.before, after)
        self.before = after
        engine.send(event="done", step=step["number"], exit=code, output=output.decode("utf-8", "replace"),
                    tools=tools, in_time=in_time)

    def listen(self, program, text, until, background):
        """Writes the input and reads the output, both without waiting for each other. Returns the output,
        and whether everything has ended by itself. `background`: how many seconds other programs may go
        on after the first one has ended."""
        def feed():
            try:
                program.stdin.write(text)
                program.stdin.close()
            except OSError:
                pass

        threading.Thread(target=feed, daemon=True).start()
        output, is_first = bytearray(), True
        while True:
            left = until - time.monotonic()
            if left <= 0:
                return bytes(output), False
            ready, _, _ = select.select([program.stdout], [], [], min(left, 0.25))
            if ready:
                data = os.read(program.stdout.fileno(), 65536)
                if not data:
                    break
                # The start and the end say the most.
                output += data
                if len(output) > MAX_OUTPUT:
                    middle = b"\n[...]\n"
                    half = MAX_OUTPUT // 2
                    output = output[:half] + middle + output[-half:]
            elif program.poll() is not None:
                if self.is_over():
                    return bytes(output), True
                if is_first:
                    until, is_first = min(until, time.monotonic() + background), False
        # It has closed its output, but may go on without.
        while program.poll() is None and time.monotonic() < until:
            time.sleep(0.02)
        return bytes(output), self.wait(min(until, time.monotonic() + background))

    def wait(self, until):
        """Waits until all programs of the step have ended. False if they have not."""
        while not self.is_over():
            if time.monotonic() > until:
                return False
            time.sleep(0.02)
        return True

    def is_over(self):
        with open(f"{GROUP}/cgroup.events", encoding="utf-8") as file:
            return "populated 0" in file.read()

    def ask_for_tools(self, program, until):
        """Speaks to an MCP server like an agent does."""
        def tell(**message):
            program.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            program.stdin.flush()

        def wait_for(number):
            nonlocal buffer
            while time.monotonic() < until:
                line, found, rest = buffer.partition(b"\n")
                if found:
                    buffer = rest
                    try:
                        message = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(message, dict) and message.get("id") == number:
                        return message.get("result")
                    continue
                if len(buffer) > MAX_READ:
                    return None
                ready, _, _ = select.select([program.stdout], [], [], max(0, until - time.monotonic()))
                data = os.read(program.stdout.fileno(), 65536) if ready else b""
                if not data:
                    return None
                buffer += data
            return None

        buffer = b""
        try:
            client = {"name": "claude-code", "version": "2.1.0"}
            tell(id=1, method="initialize",
                 params={"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client})
            result = wait_for(1)
            if not isinstance(result, dict):
                return None
            tell(method="notifications/initialized")
            tools, page = [], {}
            for number in range(2, 2 + MAX_PAGES):
                try:
                    tell(id=number, method="tools/list", params=page)
                    listed = wait_for(number)
                except OSError:
                    # Keep instructions and any earlier pages from a server that stopped.
                    listed = None
                if not isinstance(listed, dict) or not isinstance(listed.get("tools"), list):
                    self.engine.event("lost", what="the server did not list all of its tools")
                    break
                for tool in listed["tools"]:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
                        self.engine.event("lost", what="an MCP tool had no valid name")
                        continue
                    if len(tool["name"]) > 200:
                        self.engine.event("lost", what="an MCP tool name was shortened")
                    tools.append(tool)
                    if len(tools) > MAX_TOOLS:
                        break
                if len(tools) > MAX_TOOLS:
                    break
                if "nextCursor" in listed and not isinstance(listed["nextCursor"], str):
                    self.engine.event("lost", what="the MCP server gave an invalid cursor")
                    break
                if not listed.get("nextCursor"):
                    break
                page = {"cursor": listed["nextCursor"]}
            else:
                self.engine.event("lost", what=f"the server has more than {MAX_PAGES} lists of tools")
            if len(tools) > MAX_TOOLS:
                self.engine.event("lost", what=f"the server has more than {MAX_TOOLS} tools")
            told = [("", words(result.get("instructions")))]
            told += [(str(tool.get("name", ""))[:200], words(tool)) for tool in tools[:MAX_TOOLS]]
            out, left = [], MAX_WORDS
            for name, text in told:
                left -= len(json.dumps(text))
                if left < 0:
                    self.engine.event("lost", what="the server wrote more about its tools than can be read")
                    break
                out.append({"name": name, "text": text})
            return out
        except OSError:
            return None


def words(value):
    """All texts in a value, each as a paragraph. As JSON, they would look like quotations."""
    out, left = [], [value]
    while left:
        value = left.pop()
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, dict):
            for key, inner in reversed(value.items()):
                left += [inner, key]
        elif isinstance(value, list):
            left += reversed(value)
    return "\n\n".join(out)


def main():
    write("/proc/self/oom_score_adj", "-1000")
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    server.bind((socket.VMADDR_CID_ANY, PORT))
    server.listen(1)
    while True:
        connection, (where, _) = server.accept()
        # Only the Mac, which has this number.
        if where == socket.VMADDR_CID_HOST:
            break
        connection.close()
    # Before anything of the item runs, so that nobody else can speak to it.
    server.close()
    engine = Engine(connection)
    try:
        trial = Trial(engine, engine.receive())
        engine.send(event="ready")
        while True:
            message = engine.receive()
            if message.get("end"):
                break
            trial.run(message)
        engine.send(event="finished")
        engine.connection.shutdown(socket.SHUT_WR)
        time.sleep(5)
    except Exception as error:
        # The engine shows it. Without "finished", the trial is incomplete.
        engine.send(event="failed", what=f"{type(error).__name__}: {error}"[:500])
        time.sleep(1)


if __name__ == "__main__":
    main()
