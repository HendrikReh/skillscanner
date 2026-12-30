"""Build source archives from tagged Git objects and verify GitHub release assets."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib
import zipfile

REPO = "HendrikReh/skillscanner"
WORKFLOW = f"{REPO}/.github/workflows/release.yml"
SUMS = "SHA256SUMS"
# Only public source inputs. In particular, never copy a working tree or tracker.
SOURCES = (
    "Cargo.toml", "Cargo.lock", "rustfmt.toml", "deny.toml", "LICENSE", "README.md",
    "THIRD_PARTY_NOTICES.txt", "CHANGELOG.md", "SECURITY.md", "PLAN.md", "app", "crates", "branding", "docs",
    "ARCHITECTURE.md", "CONTRIBUTING.md", "ROADMAP.md", "THREAT_MODEL.md",
    "experiments", "site", "tools",
)
REQUIRED = {
    "Cargo.toml", "Cargo.lock", "LICENSE", "README.md", "THIRD_PARTY_NOTICES.txt", "app/Cargo.toml",
    "app/Cargo.lock", "app/src/main.rs", "crates/skillscanner-cli/src/main.rs",
    "branding/skillscanner-app-icon.svg",
}


def run(*args):
    return subprocess.check_output(args, stdin=subprocess.DEVNULL)


def archive_name(tag, commit):
    number = r"(?:0|[1-9][0-9]*)"
    if not re.fullmatch(rf"v{number}\.{number}\.{number}", tag):
        raise ValueError("expected a stable vMAJOR.MINOR.PATCH tag")
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("expected a full Git commit ID")
    return f"skillscanner-{tag}-source.zip"


def checksum(archive):
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return f"{digest}  {archive.name}\n".encode("ascii")


def sources(commit):
    tree = run("git", "ls-tree", "-rz", commit, "--", *SOURCES)
    files = {}
    seen = set()
    for entry in tree.rstrip(b"\0").split(b"\0"):
        meta, name = entry.decode("utf-8").split("\t", 1)
        mode, kind, oid = meta.split()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError(f"non-regular source entry: {name!r}")
        parts = name.split("/")
        if (any(p in ("", ".", "..", ".git", "target", "__pycache__") for p in parts)
                or re.search(r"[\\:\x00-\x1f\x7f]", name) or name.casefold() in seen):
            raise ValueError(f"unsafe or duplicate source path: {name!r}")
        seen.add(name.casefold())
        files[name] = (oid, int(mode, 8))
    if REQUIRED - files.keys():
        raise ValueError(f"missing release inputs: {sorted(REQUIRED - files.keys())}")
    return files


def package(tag, commit, directory):
    name = archive_name(tag, commit)
    for ref in ("HEAD", f"refs/tags/{tag}"):
        if run("git", "rev-parse", "--verify", ref + "^{commit}").decode().strip() != commit:
            raise ValueError(f"{ref} does not match the expected commit")
    files = sources(commit)
    for path, section in (("Cargo.toml", "workspace"), ("app/Cargo.toml", None)):
        manifest = tomllib.loads(run("git", "cat-file", "blob", files[path][0]).decode())
        package_info = manifest[section]["package"] if section else manifest["package"]
        if package_info["version"] != tag[1:]:
            raise ValueError(f"{path} version does not match {tag}")

    directory.mkdir()
    archive = directory / name
    # Fixed ZIP metadata, ordering and stored bytes make builds independent of
    # checkout timestamps, time zones, file permissions and compression libraries.
    with zipfile.ZipFile(archive, "x") as output:
        output.comment = commit.encode("ascii")
        for path, (oid, mode) in sorted(files.items()):
            entry = zipfile.ZipInfo(f"skillscanner-{tag}/{path}")
            entry.create_system = 3
            entry.external_attr = mode << 16
            output.writestr(entry, run("git", "cat-file", "blob", oid))
    (directory / SUMS).write_bytes(checksum(archive))


def asset_names(tag, commit, team):
    names = [archive_name(tag, commit), SUMS]
    if team is not None:
        if not re.fullmatch("[A-Z0-9]{10}", team):
            raise ValueError("invalid expected Apple Team ID")
        names.append(f"Skillscanner-{tag}-macos-arm64.zip")
    return names


def verify(tag, commit, directory, team=None):
    names = asset_names(tag, commit, team)
    name = names[0]
    if directory.is_symlink() or sorted(p.name for p in directory.iterdir()) != sorted(names):
        raise ValueError("expected exactly the requested release assets")
    archive, sums = directory / name, directory / SUMS
    for asset in names:
        path = directory / asset
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            raise ValueError("release files must be regular and nonempty")
    expected = checksum(archive)
    if sums.stat().st_size != len(expected) or sums.read_bytes() != expected:
        raise ValueError("unexpected SHA256SUMS contents or archive digest")
    # The checksum alone cannot authenticate a replacement of both files.
    for asset in names:
        predicate = []
        if asset not in (SUMS, name):
            predicate = ["--predicate-type", f"https://github.com/{REPO}/attestations/macos-verification/v1"]
        run("gh", "attestation", "verify", str((directory / asset).resolve()), "--repo", REPO,
            "--signer-workflow", WORKFLOW, "--source-ref", f"refs/tags/{tag}",
            "--source-digest", commit, "--deny-self-hosted-runners", *predicate)
    if team is not None:
        run(sys.executable, "-I", Path(__file__).with_name("macos.py"), "verify", directory / names[2],
            "--tag", tag, "--commit", commit, "--team", team)
    print(f"Verified {', '.join(names)} for {commit}")


def fetch(tag, commit, directory, team=None):
    names = asset_names(tag, commit, team)
    release = json.loads(run("gh", "release", "view", tag, "--repo", REPO,
                             "--json", "assets,tagName,isDraft"))
    if release["isDraft"] or release["tagName"] != tag:
        raise ValueError("expected the published release for this tag")
    if sorted(a["name"] for a in release["assets"]) != sorted(names):
        raise ValueError("missing, duplicate or unrecognized release assets")
    directory.mkdir()
    run("gh", "release", "download", tag, "--repo", REPO, "--dir", str(directory.resolve()),
        *(arg for asset in names for arg in ("--pattern", asset)))
    verify(tag, commit, directory, team)


if __name__ == "__main__":
    commands = {"package": package, "verify": verify, "fetch": fetch}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=commands)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--apple-team", help="require the signed app and verify this Developer ID team")
    args = parser.parse_args()
    if args.command == "package" and args.apple_team is not None:
        parser.error("build the signed app separately with tools/macos.py")
    try:
        options = {} if args.apple_team is None else {"team": args.apple_team}
        commands[args.command](args.tag, args.commit, args.directory, **options)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release check failed: {error}")
