"""Reproducible, offline release CLI measurements on macOS and Linux."""

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = 20
SEED = 801


def generate(home, count):
    """Return expected (decision, coverage gaps, files) per name and a location-independent digest."""
    expected = Counter()
    digest = hashlib.sha256()

    def put(relative, body):
        path = home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        data = body.encode()
        path.write_bytes(data)
        # Only the disposable installation registry embeds the absolute home.
        digest.update(f"{relative}\0".encode() + data.replace(os.fsencode(home), b"$HOME") + b"\0")

    if count is None:
        put("repository/SKILL.md", "---\nname: repository\ndescription: Sort examples.\n---\nSort lines.\n")
        for i in range(512):
            put(f"repository/lib/example{i}.py", f"example = {SEED + i}\n" + "# A sorting example.\n" * 64)
        expected["repository", "pass", 0, 513] = 1
    else:
        if count <= 0 or count % 10:
            raise ValueError("inventory size must be a positive multiple of ten")
        plugins = {}
        for i in range(0, count, 10):
            for j in range(8):
                name = f"sort-{SEED + i + j}"
                folder = f".claude/skills/{name}"
                put(f"{folder}/SKILL.md", f"---\nname: {name}\ndescription: Sort examples.\n---\n" +
                    "Sort the example lines.\n" * 16)
                put(f"{folder}/sort.py", "def ordered(lines):\n    return sorted(lines)\n")
                if j == 0:
                    link = f".codex/skills/{name}"
                    (home / link).parent.mkdir(parents=True, exist_ok=True)
                    (home / link).symlink_to("../../" + folder)
                    digest.update(f"{link}\0link:../../{folder}\0".encode())
                if j == 1:
                    put(f"{folder}/example.pl", "print 1;\n")
                if j == 2:
                    put(f"{folder}/package.json", '{"name":"example","dependencies":{"kleur":"4.1.5"}}')
                if j in (1, 2):
                    expected[name, "incomplete", 1, 3] = 1
                else:
                    expected[name, "pass", 0, 2] = 2 if j == 0 else 1
            plugin = f"plugin-{SEED + i}"
            folder = f".claude/plugins/cache/demo/{plugin}/1"
            put(f"{folder}/.claude-plugin/plugin.json", json.dumps({"name": plugin}))
            put(f"{folder}/sort.py", "print(sorted([2, 1]))\n")
            put(f"{folder}/sort.js", "console.log([2, 1].sort());\n")
            plugins[plugin + "@demo"] = [{"installPath": str(home / folder)}]
            expected[plugin, "pass", 0, 3] = 1
        put(".claude/plugins/installed_plugins.json", json.dumps({"plugins": plugins}))
    return expected, digest.hexdigest()


def validate(status, output, expected):
    if expected is None:
        if status != 0 or b"Usage: skillscanner" not in output or b"scan" not in output:
            raise ValueError("CLI startup failed")
        return
    report = json.loads(output)
    outcomes = Counter()
    identities = set()
    for entry in report["items"]:
        item = entry["item"]
        identities.add(item["id"])
        coverage = entry["coverage"]
        if coverage["missing_checks"] or entry["lookups"]:
            raise ValueError("unexpected checks")
        outcomes[item["name"], entry["decision"], len(coverage["gaps"]), coverage["files"]] += 1
    summary = Counter(row[1] for row in expected.elements())
    if (not expected or outcomes != expected or len(identities) != expected.total()
            or report["summary"] != dict(summary) or report["cancelled"] or report["problems"]
            or report["elsewhere"] or report["left_out"] or status != (3 if summary["incomplete"] else 0)):
        raise ValueError(f"unexpected scan: exit={status}, items={len(identities)}, summary={report['summary']}")


def sample(binary, home, args, expected):
    # wait4 returns the peak of this child, not the high-water mark of all earlier runs.
    with tempfile.TemporaryFile() as output:
        start = time.perf_counter_ns()
        with subprocess.Popen([binary, *args], cwd=home, env={"HOME": str(home)}, stdout=output,
                              stdin=subprocess.DEVNULL) as child:
            _, status, usage = os.wait4(child.pid, 0)
            elapsed = time.perf_counter_ns() - start
            child.returncode = os.waitstatus_to_exitcode(status)
        output.seek(0)
        validate(child.returncode, output.read(), expected)
    rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    return {"ns": elapsed, "peak_bytes": rss, "exit": child.returncode}


def summarize(samples, requested):
    if requested < SAMPLES or len(samples) != requested:
        raise ValueError("empty or truncated sample set")
    times = sorted(row["ns"] for row in samples)
    peaks = [row["peak_bytes"] for row in samples]
    if min(times) <= 0 or min(peaks) <= 0:
        raise ValueError("missing time or memory measurement")
    return {"successful": len(samples), "failures": 0, "median_ms": statistics.median(times) / 1e6,
            "p95_ms": times[math.ceil(0.95 * requested) - 1] / 1e6, "peak_bytes": max(peaks)}


def measure(binary, count, runs):
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        if count == 0:
            args, expected, digest = ["--help"], None, None
        else:
            expected, digest = generate(home, count)
            if expected.total() != (count or 1):
                raise ValueError("wrong generated inventory size")
            args = ["scan", "--offline", "--format", "json", "--installed" if count else "repository"]
        first = sample(binary, home, args, expected)
        samples = [sample(binary, home, args, expected) for _ in range(runs)]
        return {"args": args, "items": expected.total() if expected else 0, "fixture_sha256": digest,
                "files": sum(row[3] for row in expected.elements()) if expected else 0,
                "gaps": sum(row[2] for row in expected.elements()) if expected else 0,
                "first": first, "samples": samples, **summarize(samples, runs)}


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def metadata(storage, power):
    if sys.platform == "darwin":
        info = dict(line.strip().split(": ", 1) for line in command("system_profiler", "SPHardwareDataType")
                    .splitlines() if ": " in line)
        cpu, memory = info.get("Chip", info.get("Processor Name")), info["Memory"]
    else:
        cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")), platform.machine())
        memory = Path("/proc/meminfo").read_text().splitlines()[0].split(":")[1].strip()
    return {"revision": command("git", "rev-parse", "HEAD"), "dirty": bool(command("git", "status", "--porcelain")),
            "os": platform.platform(), "cpu": cpu, "cores": os.cpu_count(), "memory": memory,
            "storage": storage, "power": power, "rustc": command("rustc", "-V"), "cargo": command("cargo", "-V"),
            "python": platform.python_version(), "profile": "release", "seed": SEED,
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage", required=True, help="storage class of the temporary directory")
    parser.add_argument("--power", required=True, help="host power state")
    parser.add_argument("--samples", type=int, default=SAMPLES)
    options = parser.parse_args()
    if options.samples < SAMPLES:
        parser.error(f"at least {SAMPLES} samples required")
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "skillscanner-cli"], cwd=ROOT, check=True)
    target = json.loads(command("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
    binary = Path(target["target_directory"]) / "release" / "skillscanner"
    host = metadata(options.storage, options.power)
    host["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    results = {}
    for name, count in (("startup", 0), ("installed100", 100), ("installed500", 500),
                        ("installed1000", 1000), ("repository", None)):
        results[name] = measure(binary, count, options.samples)
        print(name, "validated", file=sys.stderr)
    print(json.dumps({"host": host, "results": results}, indent=2))


if __name__ == "__main__":
    main()
