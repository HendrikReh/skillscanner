"""Build, sign and notarize the Apple silicon app. Requires macOS and Python 3.11+."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = "Skillscanner.app"
EXE = "skillscanner-app"
HELPER = "skillscanner-vm"
BUNDLE = "io.github.hendrikreh.skillscanner"
ICON = "Skillscanner.icns"
NOTICES = "THIRD_PARTY_NOTICES.txt"
# The app of version 0.2.0, published before it had the notices.
WITHOUT_NOTICES = "16b3472855023ba817ad194e312fe69352295d88"
VM = {"com.apple.security.virtualization": True}
CODESIGN = "/usr/bin/codesign"
XCRUN = "/usr/bin/xcrun"


def check(*args):
    subprocess.run(args, check=True)


def output(*args):
    return subprocess.check_output(args)


def metadata(version, revision):
    return {
        "CFBundleIdentifier": BUNDLE,
        "CFBundleName": "Skillscanner",
        "CFBundleDisplayName": "Skillscanner",
        "CFBundleExecutable": EXE,
        "CFBundlePackageType": "APPL",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleIconFile": ICON,
        "CFBundleVersion": version,
        "CFBundleShortVersionString": version,
        "LSMinimumSystemVersion": "13.0",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
        "SkillscannerSourceCommit": revision,
    }


def resources(revision):
    return {ICON} if revision == WITHOUT_NOTICES else {ICON, NOTICES}


def requirement(team, identifier):
    if not re.fullmatch("[A-Z0-9]{10}", team):
        raise ValueError("expected an Apple Developer Team ID")
    # Require the Developer ID intermediate and Developer ID Application leaf.
    return (f'anchor apple generic and identifier "{identifier}" and '
            'certificate 1[field.1.2.840.113635.100.6.2.6] exists and '
            'certificate leaf[field.1.2.840.113635.100.6.1.13] exists and '
            f'certificate leaf[subject.OU] = "{team}"')


def verify_code(path, team, identifier, entitlements):
    check(CODESIGN, "--verify", "--strict", "--verbose=2", "-R=" + requirement(team, identifier), path)
    details = subprocess.check_output([CODESIGN, "-d", "--verbose=4", path], stderr=subprocess.STDOUT)
    if b"(runtime)" not in details or b"\nTimestamp=" not in details:
        raise ValueError(f"{path.name} requires hardened runtime and a secure timestamp")
    raw = output(CODESIGN, "-d", "--xml", "--entitlements", "-", path)
    if (plistlib.loads(raw) if raw else {}) != entitlements:
        raise ValueError(f"unexpected entitlements on {path.name}")


def verify_bundle(app, team, version, revision, *, stapled):
    contents = app / "Contents"
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    if info != metadata(version, revision):
        raise ValueError("unexpected app identity, version or source revision")
    files = {path.name: path for path in (contents / "Resources").iterdir()}
    if files.keys() != resources(revision) or not all(p.is_file() and not p.is_symlink() for p in files.values()):
        raise ValueError("unexpected or missing resources")
    if NOTICES in files and not files[NOTICES].read_bytes().startswith(b"Third-party notices for Skillscanner\n"):
        raise ValueError("unexpected third-party notices")
    binaries = contents / "MacOS"
    for name in (EXE, HELPER):
        if output("/usr/bin/lipo", "-archs", binaries / name).strip() != b"arm64":
            raise ValueError(f"unexpected architecture for {name}")
    verify_code(binaries / HELPER, team, BUNDLE + ".vm", VM)
    verify_code(app, team, BUNDLE, {})
    check(CODESIGN, "--verify", "--deep", "--strict", app)
    if stapled:
        check(XCRUN, "stapler", "validate", app)
        check("/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", app)


def assemble(directory, version, revision):
    """The complete app, not signed yet."""
    check(sys.executable, "-I", ROOT / "tools/notices.py", "check")
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    cargo = ("rustup", "run", "stable", "cargo", "build", "--release", "--locked")
    check(*cargo, "-p", HELPER, "--target-dir", target)
    check(*cargo, "--manifest-path", "app/Cargo.toml", "--target-dir", target / "desktop")
    directory.mkdir()
    app = directory / APP
    contents = app / "Contents"
    binaries = contents / "MacOS"
    binaries.mkdir(parents=True)
    (contents / "Resources").mkdir()
    shutil.copyfile(ROOT / "branding" / ICON, contents / "Resources" / ICON)
    shutil.copyfile(ROOT / NOTICES, contents / "Resources" / NOTICES)
    # The About dialog opens it in an editor. A saved change would break the signature.
    (contents / "Resources" / NOTICES).chmod(0o444)
    (contents / "Info.plist").write_bytes(plistlib.dumps(metadata(version, revision)))
    for src in (target / "release" / HELPER, target / "desktop/release" / EXE):
        shutil.copyfile(src, binaries / src.name)
        (binaries / src.name).chmod(0o755)
    return app


def build(directory, team, identity, version, revision):
    requirement(team, BUNDLE)
    if not re.fullmatch("[0-9a-fA-F]{40}", identity):
        raise ValueError("specify the Developer ID Application certificate fingerprint")
    app = assemble(directory, version, revision)
    binaries = app / "Contents/MacOS"
    sign = (CODESIGN, "--force", "--options", "runtime", "--timestamp", "--sign", identity)
    check(*sign, "--identifier", BUNDLE + ".vm", "--entitlements",
          ROOT / "crates/skillscanner-vm/vm.entitlements", binaries / HELPER)
    check(*sign, app)
    verify_bundle(app, team, version, revision, stapled=False)
    print(f"Signed {app}. Notarization is still required.")


def make_zip(app, path):
    check("/usr/bin/ditto", "-c", "-k", "--norsrc", "--keepParent", app, path)


def inspect_zip(archive, revision, destination=None):
    # Use one ZIP parser for validation and extraction. Write only known files
    # to a private, empty directory, without restoring special metadata.
    root = f"{APP}/Contents"
    required = {f"{root}/{part}" for part in (
        "Info.plist", "MacOS/" + EXE, "MacOS/" + HELPER, "_CodeSignature/CodeResources",
        *("Resources/" + name for name in resources(revision)),
    )}
    allowed = required | {f"{root}/CodeResources"}
    folders = {f"{APP}/", f"{root}/", f"{root}/MacOS/", f"{root}/Resources/", f"{root}/_CodeSignature/"}
    seen = set()
    with zipfile.ZipFile(archive) as source:
        if sum(item.file_size for item in source.infolist()) > 512 * 1024 * 1024:
            raise ValueError("app archive too large")
        for item in source.infolist():
            name = item.orig_filename
            mode = item.external_attr >> 16
            valid = (name in allowed and stat.S_ISREG(mode)) or (name in folders and stat.S_ISDIR(mode))
            if not valid or name in seen:
                raise ValueError("unexpected or duplicate app archive member")
            seen.add(name)
            if name in folders:
                continue
            executable = name.startswith(f"{root}/MacOS/")
            if mode & 0o7000 or bool(mode & 0o100) != executable:
                raise ValueError("unexpected app archive permissions")
            if destination is not None:
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.open(item) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                target.chmod(0o755 if executable else 0o644)
    if not required <= seen:
        raise ValueError("incomplete app archive")


def verify_archive(archive, team, version, revision):
    with tempfile.TemporaryDirectory() as tmp:
        inspect_zip(archive, revision, Path(tmp))
        verify_bundle(Path(tmp) / APP, team, version, revision, stapled=True)


def wait_for_apple(directory, archive, profile):
    # A timeout leaves the submission active. Keep its ID so a retry never has
    # to resubmit the same signed executable or reuse approval for another build.
    receipt = directory / "submission.json"
    with (directory / APP / "Contents/MacOS" / EXE).open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    auth = ("--keychain-profile", profile, "--output-format", "json")
    if receipt.exists():
        record = json.loads(receipt.read_text())
        if record["executable_sha256"] != digest:
            raise ValueError("the submission belongs to a different build")
    else:
        response = json.loads(output(XCRUN, "notarytool", "submit", archive, "--no-wait", *auth))
        record = {"id": str(uuid.UUID(response["id"])), "executable_sha256": digest}
        with receipt.open("x") as stream:
            json.dump(record, stream)
    submission = str(uuid.UUID(record["id"]))
    print(f"Waiting for Apple submission {submission}", flush=True)
    result = json.loads(output(XCRUN, "notarytool", "wait", submission, "--timeout", "20m", *auth))
    if result.get("status") != "Accepted":
        raise ValueError("Apple did not accept the app. Check submission.json and the notarytool log.")


def notarize(directory, team, profile, version, revision):
    app = directory / APP
    verify_bundle(app, team, version, revision, stapled=False)
    name = f"Skillscanner-v{version}-macos-arm64.zip"
    final = directory / name
    if final.exists():
        raise ValueError("refusing to overwrite an existing distribution ZIP")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        archive = Path(tmp) / name
        make_zip(app, archive)
        inspect_zip(archive, revision)
        wait_for_apple(directory, archive, profile)
        check(XCRUN, "stapler", "staple", app)
        archive.unlink()
        make_zip(app, archive)
        verify_archive(archive, team, version, revision)
        # Do not replace an earlier distribution if another run finished first.
        os.link(archive, final)
    print(f"Verified {final}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "notarize", "verify"])
    parser.add_argument("path", type=Path, help="work directory, or the final ZIP for verify")
    parser.add_argument("--team", required=True)
    parser.add_argument("--identity", help="Developer ID Application certificate fingerprint for build")
    parser.add_argument("--profile", help="notarytool Keychain profile for notarize")
    parser.add_argument("--commit", help="full tagged commit for distribution, omit for a local preview")
    parser.add_argument("--tag", help="matching release tag for distribution")
    args = parser.parse_args()
    path = args.path.resolve()
    os.chdir(ROOT)
    version = tomllib.loads(Path("app/Cargo.toml").read_text())["package"]["version"]
    revision = args.commit or "local"
    if args.tag is not None or args.commit is not None:
        number = r"(?:0|[1-9][0-9]*)"
        if not (re.fullmatch(rf"v{number}\.{number}\.{number}", args.tag or "")
                and re.fullmatch("[a-f0-9]{40}", revision)):
            parser.error("supply the matching stable tag and full commit together")
        if args.command == "build":
            workspace = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]
            if version != args.tag[1:] or workspace["package"]["version"] != version:
                parser.error("both Cargo versions must match the tag")
            for ref in ("HEAD", f"refs/tags/{args.tag}"):
                if output("git", "rev-parse", "--verify", ref + "^{commit}").decode().strip() != revision:
                    parser.error("tag or checkout does not match the specified commit")
            if output("git", "status", "--porcelain", "--untracked-files=normal"):
                parser.error("use a clean checkout for a tagged build")
        version = args.tag[1:]
    if args.command == "build" and args.identity:
        build(path, args.team, args.identity, version, revision)
    elif args.command == "notarize" and args.profile:
        notarize(path, args.team, args.profile, version, revision)
    elif args.command == "verify":
        verify_archive(path, args.team, version, revision)
    else:
        parser.error("build needs --identity and notarize needs --profile")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"App packaging failed: {error}")
