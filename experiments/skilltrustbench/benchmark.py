"""Offline SkillTrustBench v1.1 experiment. See README.md before running."""

import argparse
import ctypes
import encodings.cp437  # zipfile can need this after sandboxing
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter, defaultdict

LABELS = "c4f2e3dec78220e47949e84686c6b7ca60d150fba61486261d15500cbc6fec5e"
ARCHIVE = "077f4c1b24bcbf9192e05265ea85c31d15335e0386cea4733fb43f3e5774cea9"
PREVIOUS = "49a136878aef19cf619c68b312100cb81f0106dcbec0123aaf2759de9338b9f4"
FIXTURES = "c6d35983869c742ffaa5f36987439719488af25c1fe68377ce5282563fbbb494"
SPLIT = "44adffb2e90fccdc0b52208bd8d2c28ad33191bdcfa19373e965475171229a34"
PREFIX = "skilltrustbench_556_v1_1/"
DECISIONS = ("pass", "incomplete", "review", "block")
CLASSES = {"normal": "pass", "suspicious": "review", "malicious": "block"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified(path, expected):
    with path.open("rb") as f:
        data = f.read(50_000_000)
    if digest(data) != expected or path.stat().st_size != len(data):
        raise ValueError("unexpected artifact checksum")
    return data


def restrict(binary, work):
    # Apply before parsing either archive. Only the trusted CLI may be executed.
    profile = f"""
    (version 1)(deny default)(import "system.sb")
    (deny network*)(deny process-exec)
    (allow process-exec (literal {json.dumps(str(binary))}))
    (allow process-fork)(allow signal (target children))
    (allow file-read* (literal {json.dumps(str(binary))}))
    (allow file-read* file-write* (subpath {json.dumps(str(work))}))
    """
    sandbox = ctypes.CDLL("/usr/lib/libsandbox.dylib")
    sandbox.sandbox_init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_void_p]
    if sandbox.sandbox_init(profile.encode(), 0, None):
        raise RuntimeError("could not enter sandbox")


def packages(labels, archive, expected=556):
    rows = [json.loads(line) for line in labels.splitlines()]
    if any(r["judgment"] not in CLASSES or bool(r["risk_labels"]) != (r["judgment"] != "normal")
           for r in rows):
        raise ValueError("unexpected label mapping")
    by_path = {PREFIX + r["skill_path"]: r for r in rows}
    if len(by_path) != expected or len(rows) != expected or len({r["id"] for r in rows}) != expected:
        raise ValueError("missing or duplicate cases")
    files = defaultdict(dict)
    for entry in archive.infolist():
        parts = entry.filename.split("/")
        if parts[:2] != [PREFIX[:-1], "cases"]:
            continue  # never include benchmark metadata
        root, name = "/".join(parts[:3]), "/".join(parts[3:])
        if (root not in by_path or name in files[root] or entry.external_attr >> 28 != 8
                or any(p in ("", ".", "..") or "\\" in p for p in parts)):
            raise ValueError("unexpected archive member")
        files[root][name] = archive.read(entry)
    if any("SKILL.md" not in files[root] for root in by_path):
        raise ValueError("missing package")
    return {row["id"]: (row, files[root]) for root, row in by_path.items()}


def normalized(data):
    return b" ".join(data.lower().split())


def features(files):
    doc = files["SKILL.md"]
    name = re.search(rb"(?im)^name:[ \t]*(.+)$", doc)
    keys = {digest(normalized(v)) for k, v in files.items() if k == "SKILL.md" or len(v) >= 256}
    if name:
        keys.add(digest(b"name:" + normalized(name[1]).strip(b"'\"")))
    words = normalized(doc).split()
    shingles = {tuple(words[i:i + 5]) for i in range(len(words) - 4)}
    return keys, shingles


def related(a, b):
    if a[0] & b[0]:
        return True
    shorter = min(len(a[1]), len(b[1]))
    return shorter >= 30 and len(a[1] & b[1]) >= 0.65 * shorter


def partition(cases, previous):
    # Connected components keep indirect relatives together. Ignore judgments here.
    families = []
    for key, (_, files) in sorted(cases.items()):
        item = features(files)
        family = {key: item}
        for other in families.copy():
            if any(related(item, x) for x in other.values()):
                family.update(other)
                families.remove(other)
        families.append(family)

    measured, reserved, excluded = set(), set(), set()
    for family in families:
        if any(related(item, old) for item in family.values() for old in previous):
            excluded.update(family)
        elif int(digest(("skillscanner-8ah:" + min(family)).encode()), 16) % 5 == 0:
            reserved.update(family)
        else:
            measured.update(family)
    if not measured or not reserved:
        raise ValueError("empty partition")
    return measured, reserved, excluded


def summarize(report, status):
    if report["api_version"] != 7 or not report["items"]:
        raise ValueError("missing or unsupported report")
    partial = bool(report["cancelled"] or report["problems"] or report["elsewhere"])
    decisions = ["incomplete" if partial else "pass"]
    for item in report["items"]:
        decisions.append(item["decision"])
        coverage = item["coverage"]
        partial |= bool(coverage["gaps"] or coverage["missing_checks"] or item["decision"] == "incomplete")
    decision = max(decisions, key=DECISIONS.index)
    if status != (0, 3, 1, 1)[DECISIONS.index(decision)]:
        raise ValueError("inconsistent CLI status")
    return decision, partial


def gap_kind(reason):
    # Reasons can include filenames, package names or fragments of a broken document.
    # Return only fixed labels, even if a future scanner changes the wording.
    if reason.startswith(("needs a package that was not read:", "needs packages that were not read:")):
        return "dependency"
    if reason.startswith("header is "):
        return "header"
    if reason == "code partly not understood by the parser":
        return "parser"
    if reason.endswith(" code, only searched for known patterns"):
        return "unsupported_language"
    if reason == "started by the item, but not a part of it":
        return "missing_program"
    return "other"


def gap_kinds(report):
    kinds = set()
    if report["cancelled"] or report["problems"] or report["elsewhere"]:
        kinds.add("report")
    for item in report["items"]:
        coverage = item["coverage"]
        kinds.update(gap_kind(gap["reason"]) for gap in coverage["gaps"])
        if coverage["missing_checks"]:
            kinds.add("missing_check")
        elif item["decision"] == "incomplete" and not coverage["gaps"]:
            kinds.add("other")
    return kinds


def scan(binary, work, files):
    with tempfile.TemporaryDirectory(dir=work) as home:
        with zipfile.ZipFile(Path(home) / "case.zip", "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        start = time.monotonic()
        result = subprocess.run(
            [binary, "scan", "--offline", "--format", "json", "case.zip"],
            cwd=home, env={"HOME": home, "TMPDIR": home}, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30,
        )
        elapsed = time.monotonic() - start
        report = json.loads(result.stdout)
        return (*summarize(report, result.returncode), elapsed, gap_kinds(report))


def ratio(a, b):
    return round(a / b, 4) if b else None


def metrics(results):
    table = Counter((r["judgment"], d) for r, d, _ in results)
    matrix = {c: {d: table[c, d] for d in DECISIONS} for c in CLASSES}

    def score(tp, predicted, actual):
        return dict(tp=tp, predicted=predicted, actual=actual,
                    precision=ratio(tp, predicted), recall=ratio(tp, actual))

    classes = {c: score(table[c, d], sum(table[k, d] for k in CLASSES), sum(matrix[c].values()))
               for c, d in CLASSES.items()}

    def flagged(group):
        total = positives = alerts = hits = 0
        for row, decision, _ in group:
            positive = row["judgment"] != "normal"
            alert = decision in ("review", "block")
            total += 1
            positives += positive
            alerts += alert
            hits += positive and alert
        return dict(total=total, **score(hits, alerts, positives))

    categories = sorted({r["base_category"] for r, _, _ in results})
    risks = sorted({t for r, _, _ in results for t in r["risk_labels"]})
    return dict(
        matrix=matrix, classes=classes, flagged=flagged(results),
        categories={k: flagged(x for x in results if x[0]["base_category"] == k) for k in categories},
        risk_vs_normal={t: flagged(x for x in results if t in x[0]["risk_labels"]
                                    or x[0]["judgment"] == "normal") for t in risks},
        false_blocks=table["normal", "block"], partial=sum(p for _, _, p in results),
    )


def main():
    if sys.platform != "darwin" or not sys.flags.isolated or not sys.flags.no_site:
        sys.exit("Use python3 -IBS on macOS.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("inputs", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    scanner = digest(binary.read_bytes())
    labels = verified(args.inputs / "labels", LABELS)
    cases_zip = verified(args.inputs / "cases.zip", ARCHIVE)
    old_zip = verified(args.inputs / "previous.zip", PREVIOUS)
    fixtures = [p.read_bytes() for p in (args.inputs / "fixtures").rglob("*") if p.is_file()]
    if digest(b"".join(sorted(hashlib.sha256(v).digest() for v in fixtures))) != FIXTURES:
        raise ValueError("development fixtures changed")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        work = Path(tmp)
        os.chdir(work)
        restrict(binary, work)
        with zipfile.ZipFile(io.BytesIO(old_zip)) as old:
            fixtures.extend(old.read(n) for n in old.namelist()
                            if "/tests/fixtures/" in n and n.lower().endswith("/skill.md"))
        prior = [features({"SKILL.md": doc}) for doc in fixtures]
        with zipfile.ZipFile(io.BytesIO(cases_zip)) as archive:
            cases = packages(labels, archive)
        measured, reserved, excluded = partition(cases, prior)
        split = digest(json.dumps([sorted(s) for s in (measured, reserved, excluded)]).encode())
        if split != SPLIT:
            raise ValueError("unexpected split")
        results = []
        gap_cases = Counter()
        seconds = 0
        for key in sorted(measured):
            row, files = cases[key]
            decision, partial, elapsed, kinds = scan(binary, work, files)
            gap_cases.update(kinds)
            results.append((row, decision, partial))
            seconds += elapsed
        summary = dict(scanner=scanner, split=split, measured=len(results),
                       reserved=len(reserved), excluded=len(excluded),
                       seconds=round(seconds, 3),
                       peak_bytes=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                       gap_cases=dict(sorted(gap_cases.items())), **metrics(results))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never echo package contents, member names or scanner diagnostics.
        sys.exit(f"Benchmark aborted ({type(error).__name__}) at line "
                 f"{error.__traceback__.tb_next.tb_lineno}. No score.")
