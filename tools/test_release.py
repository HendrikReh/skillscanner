"""Release checks use a disposable Git fixture and never contact GitHub."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import release


TAG = "v1.2.3"
COMMIT = "a" * 40
NAME = "skillscanner-v1.2.3-source.zip"


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.enterContext(contextlib.chdir(temp.name))
        # Never inherit a developer's Git directory, index or hook configuration.
        self.enterContext(patch.dict(os.environ, {"PATH": os.environ["PATH"], "HOME": temp.name,
                                                  "GIT_CONFIG_NOSYSTEM": "1"}, clear=True))
        self.directory = Path("dist")
        self.git("init", "--quiet")
        for name in release.REQUIRED:
            path = Path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
        Path("Cargo.toml").write_text('[workspace.package]\nversion="1.2.3"\n')
        Path("app/Cargo.toml").write_text('[package]\nversion="1.2.3"\n')

    @staticmethod
    def git(*args):
        return subprocess.check_output([
            "git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false",
            "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args,
        ]).decode().strip()

    def snapshot(self):
        self.git("add", "-f", ".")
        self.git("commit", "-qm", "test fixture")
        self.git("tag", TAG)
        return self.git("rev-parse", "HEAD")

    def test_only_tagged_public_files_and_modes_are_packaged(self):
        for file in ("local/private", ".beads/data", ".github/workflows/test.yml"):
            Path(file).parent.mkdir(parents=True, exist_ok=True)
            Path(file).touch()
        Path("app/script").write_text("example")
        Path("app/script").chmod(0o755)
        commit = self.snapshot()
        Path("README.md").write_text("local edits")
        Path("app/untracked").touch()
        release.package(TAG, commit, self.directory)
        release.package(TAG, commit, Path("repeat"))
        archive = self.directory / NAME
        self.assertEqual(archive.read_bytes(), (Path("repeat") / NAME).read_bytes())
        with zipfile.ZipFile(archive) as source:
            self.assertEqual(source.comment, commit.encode())
            root = f"skillscanner-{TAG}/"
            self.assertEqual(set(source.namelist()), {root + p for p in release.REQUIRED | {"app/script"}})
            self.assertEqual(source.read(root + "README.md"), b"fixture")
            self.assertEqual(source.getinfo(root + "app/script").external_attr >> 16, 0o100755)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual((self.directory / release.SUMS).read_text(), f"{digest}  {NAME}\n")

    def test_source_includes_the_public_engineering_guides(self):
        guides = ("ARCHITECTURE.md", "CONTRIBUTING.md", "ROADMAP.md", "THREAT_MODEL.md",
                  "docs/decisions/README.md")
        for name in guides:
            path = Path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("public guide")
        Path("AGENTS.md").write_text("local instructions")
        self.assertEqual(set(release.sources(self.snapshot())), release.REQUIRED | set(guides))

    def test_wrong_commit_and_moved_tag(self):
        commit = self.snapshot()
        with self.assertRaises(ValueError):
            release.package(TAG, COMMIT, self.directory)
        Path("new").touch()
        self.git("add", "new")
        self.git("commit", "-qm", "different revision")
        with self.assertRaises(ValueError):
            release.package(TAG, self.git("rev-parse", "HEAD"), self.directory)
        with self.assertRaises(ValueError):
            release.package(TAG, commit, self.directory)

    def test_versions_must_match(self):
        Path("app/Cargo.toml").write_text('[package]\nversion="2.0.0"\n')
        with self.assertRaisesRegex(ValueError, "app/Cargo.toml version"):
            release.package(TAG, self.snapshot(), self.directory)

    def test_missing_lockfile(self):
        Path("Cargo.lock").unlink()
        with self.assertRaisesRegex(ValueError, "missing release inputs"):
            release.package(TAG, self.snapshot(), self.directory)

    def test_symlink_in_source(self):
        Path("app/link").symlink_to("../README.md")
        with self.assertRaisesRegex(ValueError, "non-regular"):
            release.package(TAG, self.snapshot(), self.directory)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.archive = self.directory / NAME
        self.sums = self.directory / release.SUMS
        self.archive.write_bytes(b"fixture")
        self.sums.write_bytes(release.checksum(self.archive))
        mock = patch.object(release, "run")
        self.run_command = mock.start()
        self.addCleanup(mock.stop)

    def verify(self):
        release.verify(TAG, COMMIT, self.directory)

    def test_tag_and_commit_are_not_paths_or_revisions(self):
        for tag in ("v1.2", "v01.2.3", "v1.2.3-rc1", "v1.2.3\n", "v1.2.3/../x", "--help"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.fetch(tag, COMMIT, self.directory)
        with self.assertRaises(ValueError):
            release.verify(TAG, "HEAD", self.directory)
        self.run_command.assert_not_called()

    def test_strict_manifest(self):
        valid = self.sums.read_bytes()
        for bad in (b"", valid + valid, valid.replace(NAME.encode(), b"../other"), b"0" * 64 + valid[64:]):
            self.sums.write_bytes(bad)
            with self.assertRaises(ValueError):
                self.verify()
        self.run_command.assert_not_called()

    def test_changed_archive_and_extra_or_missing_files(self):
        self.archive.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.verify()
        self.archive.write_bytes(b"fixture")
        extra = self.directory / "another"
        extra.touch()
        with self.assertRaises(ValueError):
            self.verify()
        extra.unlink()
        self.archive.unlink()
        with self.assertRaises(ValueError):
            self.verify()
        self.archive.symlink_to(self.sums)
        with self.assertRaisesRegex(ValueError, "regular"):
            self.verify()
        self.run_command.assert_not_called()

    def test_both_files_require_trusted_tagged_provenance(self):
        with patch("builtins.print") as message:
            self.verify()
        message.assert_called_once()
        self.assertEqual(self.run_command.call_count, 2)
        for invocation, path in zip(self.run_command.call_args_list, (self.archive, self.sums)):
            self.assertEqual(invocation.args, (
                "gh", "attestation", "verify", str(path.resolve()), "--repo", "HendrikReh/skillscanner",
                "--signer-workflow", "HendrikReh/skillscanner/.github/workflows/release.yml",
                "--source-ref", "refs/tags/v1.2.3", "--source-digest", COMMIT, "--deny-self-hosted-runners",
            ))

    def test_replacing_both_files_does_not_bypass_attestation(self):
        self.archive.write_bytes(b"replacement")
        self.sums.write_bytes(release.checksum(self.archive))
        self.run_command.side_effect = subprocess.CalledProcessError(1, "gh")
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify()

    def test_second_attestation_failure_is_fatal(self):
        self.run_command.side_effect = [b"", subprocess.CalledProcessError(1, "gh")]
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify()

    def test_rejects_unexpected_release_contents(self):
        for names in ([NAME], [NAME, release.SUMS, NAME], [NAME, release.SUMS, "unsigned.dmg"]):
            self.run_command.return_value = json.dumps({
                "tagName": TAG, "isDraft": False, "assets": [{"name": n} for n in names],
            })
            with self.assertRaises(ValueError):
                release.fetch(TAG, COMMIT, self.directory / "new")
        self.assertEqual(self.run_command.call_count, 3)

    def test_no_download_for_draft_or_wrong_release(self):
        for tag, draft in ((TAG, True), ("v1.2.4", False)):
            self.run_command.return_value = json.dumps({
                "tagName": tag, "isDraft": draft, "assets": [{"name": NAME}, {"name": release.SUMS}],
            })
            with self.assertRaisesRegex(ValueError, "published release"):
                release.fetch(TAG, COMMIT, self.directory / "new")
        self.assertEqual(self.run_command.call_count, 2)

    def test_fetch_checks_downloaded_bytes(self):
        dest = self.directory / "new"

        def gh(*args):
            if args[1:3] == ("release", "view"):
                return json.dumps({"tagName": TAG, "isDraft": False,
                                   "assets": [{"name": NAME}, {"name": release.SUMS}]})
            if args[1:3] == ("release", "download"):
                (dest / NAME).write_bytes(b"corrupt")
                (dest / release.SUMS).write_bytes(self.sums.read_bytes())
                return b""
            self.fail("unexpected command")

        self.run_command.side_effect = gh
        with self.assertRaisesRegex(ValueError, "digest"):
            release.fetch(TAG, COMMIT, dest)
