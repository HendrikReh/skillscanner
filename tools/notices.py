"""Collect the copyright notices and license texts of everything inside the Apple silicon programs.

Requires an Apple silicon Mac, Python 3.11+ and Rust stable via rustup, for `write` with the component
rust-src. See docs/dependencies.md.
"""

import argparse
from fnmatch import fnmatchcase
import html
import json
from pathlib import Path
import re
import subprocess
import sys
import textwrap

ROOT = Path(__file__).resolve().parents[1]
FILE = "THIRD_PARTY_NOTICES.txt"
# Texts that a package leaves out. Each file names its crates and where the text is from.
ADDED = ROOT / "tools/licenses"
MANIFESTS = ("Cargo.toml", "app/Cargo.toml")
TARGET = "aarch64-apple-darwin"
CARGO = ("rustup", "run", "stable", "cargo")
WIDTH = 100

NAMES = re.compile(r"licen[cs]e|copying|copyright|notice|third.?party", re.I)
FOLDER = re.compile(r"\.?licen[cs]es?", re.I)
CODE = {".c", ".h", ".py", ".rs", ".sh", ".svg"}
UNUSED = {"benches", "examples", "tests"}
# XZ Utils has these for its scripts and command-line programs. Only liblzma is compiled, under 0BSD.
NOT_COMPILED = re.compile(r"liblzma-sys-[^/]+/xz/COPYING\.L?GPL")

# Words that only the text of this license has. A new license in deny.toml needs a line here.
AS_IS = "this software is provided 'as-is', without any express or implied warranty"
BSD = "redistribution and use in source and binary forms"
ISC = "with or without fee is hereby granted"
MIT = "permission is hereby granted, free of charge, to any person obtaining a copy"
MARKS = {
    "0BSD": ISC,
    "Apache-2.0": "apache license version 2.0, january 2004",
    "Apache-2.0 WITH LLVM-exception": "llvm exceptions to the apache 2.0 license",
    "BSD-2-Clause": BSD,
    "BSD-3-Clause": BSD,
    "BSL-1.0": "boost software license - version 1.0",
    "CC0-1.0": "cc0 1.0 universal",
    "CDLA-Permissive-2.0": "community data license agreement - permissive - version 2.0",
    "ISC": ISC,
    "MIT": MIT,
    "MIT-0": MIT,
    "MPL-2.0": "mozilla public license version 2.0",
    "Unicode-3.0": "unicode license v3",
    "Unlicense": "this is free and unencumbered software released into the public domain",
    "Zlib": AS_IS,
}

# Rust's own library is in every program. Its crates are not in our lockfiles.
RUST = "Rust standard library"
RUST_LICENSES = ("MIT", "Apache-2.0", "LLVM-exception", "Unicode-3.0")

INTRO = f"""\
Third-party notices for Skillscanner

Skillscanner contains the software and icons of others that this file lists. They keep their own
licenses, and the license of Skillscanner does not apply to them. The file covers the Mac app with
its helper, the command-line program and the background service, all for Apple silicon. Some of the
crates only take part in the build.

The source code of each crate is at https://crates.io/crates/NAME/VERSION. Skillscanner uses all of
them unchanged. Where a crate offers a choice of licenses, all texts from its package are here.

tools/notices.py makes this file. Do not edit it.
"""


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, stdin=subprocess.DEVNULL, text=True)


def crates():
    """Name, version and source folder of each crate, from both lockfiles."""
    found = {}
    for manifest in MANIFESTS:
        options = ("--locked", "--manifest-path", manifest)
        tree = run(*CARGO, "tree", *options, "--workspace", "--target", TARGET, "--edges", "normal,build",
                   "--prefix", "none", "--format", "{p}")
        used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
        metadata = json.loads(run(*CARGO, "metadata", *options, "--format-version", "1",
                                  "--filter-platform", TARGET))
        for package in metadata["packages"]:
            # Our own crates have no source.
            if package["source"] and (package["name"], "v" + package["version"]) in used:
                found[package["name"], package["version"]] = package
    return [found[key] for key in sorted(found)]


def read(path):
    text = path.read_text(encoding="utf-8-sig")
    return "\n".join(line.rstrip() for line in text.replace("\f", "").splitlines()).strip("\n")


def own_texts(folder):
    """The texts in a package, but not those of its tests."""
    for path in sorted(folder.rglob("*")):
        parts = path.relative_to(folder).parts
        named = NAMES.search(path.name) or any(FOLDER.fullmatch(part) for part in parts[:-1])
        if (named and path.is_file() and path.suffix not in CODE and not UNUSED.intersection(parts)
                and not NOT_COMPILED.search(path.as_posix())):
            yield "/".join(parts), read(path)


def added_texts(names):
    """The texts in ADDED by crate."""
    texts = {}
    for path in sorted(ADDED.glob("*.txt")):
        head, text = read(path).split("\n\n", 1)
        patterns = re.fullmatch(r"Crates: (.+)\nFrom: .+", head)[1].split()
        for pattern in patterns:
            matches = [name for name in names if fnmatchcase(name, pattern)]
            if not matches:
                raise ValueError(f"{path.name} names {pattern}, which is no longer in the programs")
            for name in matches:
                texts.setdefault(name, []).append((f"tools/licenses/{path.name}", text))
    return texts


def words(text):
    return " ".join(text.split())


def is_covered(expression, texts):
    """Whether the texts include one for each license that the expression asks for."""
    everything = words("\n".join(texts)).lower()

    def known(match):
        name = match[0]
        if name in ("AND", "OR"):
            return name.lower()
        if name not in MARKS:
            raise ValueError(f"MARKS does not have the license {name}")
        return str(MARKS[name] in everything)

    # Some old packages write "/" for "OR".
    logic = re.sub(r"[\w.+-]+(?: WITH [\w.-]+)?", known, expression.replace("/", " OR "))
    if not re.fullmatch(r"(?:True|False|and|or|[() ])+", logic):
        raise ValueError(f"cannot read the license {expression!r}")
    # Nothing else than these words is left.
    return eval(logic)


def rule(title):
    return f"\n{'=' * WIDTH}\n{title}\n{'=' * WIDTH}\n"


def wrap(parts):
    return textwrap.fill(", ".join(parts), WIDTH, break_long_words=False, break_on_hyphens=False)


def sections(texts):
    """Each text once, below everything that it is for. `texts`: pairs of an owner and a text."""
    by_text = {}
    for owner, text in texts:
        by_text.setdefault(words(text), (text, []))[1].append(owner)
    return "".join(f"\n{'-' * WIDTH}\n{wrap(owners)}\n{'-' * WIDTH}\n\n{text}\n" for text, owners in by_text.values())


def notices(packages):
    """The part of the file that the lockfiles decide."""
    added = added_texts({package["name"] for package in packages})
    names, sources, texts, missing = [], [], [], []
    for package in packages:
        name = f"{package['name']} {package['version']}"
        own = [*own_texts(Path(package["manifest_path"]).parent), *added.get(package["name"], [])]
        if not package["license"] or not is_covered(package["license"], [text for _, text in own]):
            missing.append(f"{name} ({package['license']})")
        names.append(f"{name}: {package['license']}\n")
        if "MPL-2.0" in (package["license"] or ""):
            sources.append(f"{name}: https://crates.io/crates/{name.replace(' ', '/')}\n")
        texts += [(f"{name} ({file})", text) for file, text in own]
    if missing:
        raise ValueError("add the missing license texts to tools/licenses: " + ", ".join(missing))
    mozilla = ("The Mozilla Public License 2.0 gives you a right to the source code of these crates. "
               "Download it there:")
    return (INTRO + rule("Crates and their licenses") + "\n" + "".join(names)
            + rule("Source code under the Mozilla Public License 2.0")
            + f"\n{textwrap.fill(mozilla, WIDTH)}\n\n" + "".join(sources)
            + rule("License texts") + sections(texts))


def plain(markup):
    lines = (line.strip() for line in html.unescape(re.sub(r"<[^>]+>", "", markup)).splitlines())
    return "\n".join(line for line in lines if line)


def rust_notices(toolchain, version):
    """The part for Rust's own library, from the toolchain."""
    libraries, documents = toolchain / "lib/rustlib", toolchain / "share/doc/rust"
    source = libraries / "src/rust/library"
    if not source.is_dir():
        raise ValueError("run rustup component add rust-src --toolchain stable")
    # The notices that come with the toolchain leave out some of these crates. The compiled files do not.
    linked = {path.name[3:].rsplit("-", 1)[0] for path in (libraries / TARGET / "lib").glob("lib*.rlib")}
    page = read(documents / "COPYRIGHT-library.html")
    own = re.search(r'<h2 id="in-tree-files">.*?</h2>(.*?)<h2 ', page, re.S)[1]
    texts = [(name, read(documents / f"licenses/{name}.txt")) for name in RUST_LICENSES]
    for file, text in own_texts(source):
        folder, crate = file.split("/")[:2]
        if folder != "vendor" or re.split(r"-\d", crate)[0].replace("-", "_") in linked:
            texts.append((file, text))
    if not {"core", "std"} <= linked or "The Rust Project Developers" not in own:
        raise ValueError("the Rust toolchain has a new layout")
    return rule(RUST) + f"\nFrom {version}\n{plain(own)}\n" + sections(texts)


def check(packages, current):
    """The toolchain decides the part for Rust's library, and no lockfile has its version."""
    ours, found, rust = current.partition(rule(RUST))
    if ours != notices(packages) or not found or MIT not in words(rust).lower():
        raise ValueError(f"{FILE} does not match the lockfiles. Run python3 tools/notices.py write")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["write", "check"])
    path = ROOT / FILE
    if parser.parse_args().command == "check":
        check(crates(), path.read_text(encoding="utf-8"))
        print(f"{FILE} matches the lockfiles")
    else:
        rustc = ("rustup", "run", "stable", "rustc")
        toolchain, version = Path(run(*rustc, "--print", "sysroot").strip()), run(*rustc, "--version").strip()
        path.write_text(notices(crates()) + rust_notices(toolchain, version), encoding="utf-8")
        print(f"Wrote {FILE}. Review the changes.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Third-party notices failed: {error}")
