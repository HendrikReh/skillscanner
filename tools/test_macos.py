"""Use inert archives and mocked Apple tools. No certificate or network required."""

import json
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import macos
import release


TEAM = "AB12345678"
COMMIT = "b" * 40
SUBMISSION = "d18dfa13-fddd-4ac7-a29c-b27c6ba7ba36"
TAG = "v1.2.3"
APP_ZIP = "Skillscanner-v1.2.3-macos-arm64.zip"
NOTICES = "Skillscanner.app/Contents/Resources/THIRD_PARTY_NOTICES.txt"


class AppTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("builtins.print"))
        self.zip = self.root / APP_ZIP
        self.binary = self.root / macos.APP / "Contents/MacOS" / macos.EXE
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"signed fixture")

    def fixture_zip(self, extra=None, mode=stat.S_IFREG, helper=True, notices=True):
        files = ["Info.plist", "MacOS/skillscanner-app", "Resources/Skillscanner.icns",
                 "_CodeSignature/CodeResources", "CodeResources"]
        if helper:
            files.append("MacOS/skillscanner-vm")
        if notices:
            files.append("Resources/THIRD_PARTY_NOTICES.txt")
        with zipfile.ZipFile(self.zip, "w") as archive:
            for name in files:
                item = zipfile.ZipInfo("Skillscanner.app/Contents/" + name)
                item.external_attr = (stat.S_IFREG | (0o755 if name.startswith("MacOS/") else 0o644)) << 16
                archive.writestr(item, b"example")
            if extra:
                item = zipfile.ZipInfo(extra)
                item.external_attr = (mode | 0o755) << 16
                archive.writestr(item, b"extra")

    def test_exact_layout(self):
        self.fixture_zip()
        macos.inspect_zip(self.zip, COMMIT)
        for extra in ("../escape", "Other.app/Contents/Info.plist", "Skillscanner.app/Contents/MacOS/extra",
                      "Skillscanner.app/Contents/Resources/extra"):
            self.fixture_zip(extra)
            with self.assertRaises(ValueError):
                macos.inspect_zip(self.zip, COMMIT)
        self.fixture_zip(helper=False)
        with self.assertRaises(ValueError):
            macos.inspect_zip(self.zip, COMMIT)
        self.fixture_zip("Skillscanner.app/Contents/MacOS/skillscanner-vm", stat.S_IFLNK, helper=False)
        with self.assertRaises(ValueError):
            macos.inspect_zip(self.zip, COMMIT)

    def test_only_the_published_app_is_without_notices(self):
        self.fixture_zip()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            macos.inspect_zip(self.zip, macos.WITHOUT_NOTICES)
        self.fixture_zip(notices=False)
        macos.inspect_zip(self.zip, macos.WITHOUT_NOTICES)
        for revision in (COMMIT, "local"):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                macos.inspect_zip(self.zip, revision)
        # A link or a program is not a text.
        for mode in (stat.S_IFLNK, stat.S_IFREG):
            self.fixture_zip(NOTICES, mode, notices=False)
            with self.assertRaises(ValueError):
                macos.inspect_zip(self.zip, COMMIT)

    @patch("macos.verify_bundle")
    def test_verify_uses_tag_version_and_extracts_before_assessment(self, verify):
        self.fixture_zip()
        def inspect(app, team, version, revision, *, stapled):
            self.assertEqual((team, version, revision, stapled), (TEAM, "1.2.3", COMMIT, True))
            exe = app / "Contents/MacOS" / macos.EXE
            self.assertEqual(exe.read_bytes(), b"example")
            self.assertTrue(exe.stat().st_mode & stat.S_IXUSR)
        verify.side_effect = inspect
        with patch("sys.argv", ["macos.py", "verify", str(self.zip), "--tag", TAG, "--commit", COMMIT,
                                "--team", TEAM]), patch("macos.os.chdir"):
            macos.main()
        verify.assert_called_once()

    def fixture_app(self, revision):
        contents = self.binary.parents[1]
        (contents / "Info.plist").write_bytes(macos.plistlib.dumps(macos.metadata("1.2.3", revision)))
        (contents / "Resources").mkdir()
        (contents / "Resources" / macos.ICON).touch()
        (contents / "Resources" / macos.NOTICES).write_text("Third-party notices for Skillscanner\n")
        return contents.parent

    @patch("macos.check")
    @patch("macos.output", return_value=b"arm64")
    @patch("macos.verify_code")
    def test_resources_are_exact(self, verify, output, check):
        app = self.fixture_app(COMMIT)
        folder = app / "Contents/Resources"
        notices = folder / macos.NOTICES

        def refuse(reason, revision=COMMIT):
            with self.assertRaisesRegex(ValueError, reason):
                macos.verify_bundle(app, TEAM, "1.2.3", revision, stapled=False)

        macos.verify_bundle(app, TEAM, "1.2.3", COMMIT, stapled=False)
        (folder / "extra").touch()
        refuse("resources")
        (folder / "extra").unlink()
        notices.write_text("Something else")
        refuse("notices")
        notices.unlink()
        refuse("resources")
        notices.symlink_to(folder / macos.ICON)
        refuse("resources")
        notices.unlink()
        info = macos.plistlib.dumps(macos.metadata("1.2.3", macos.WITHOUT_NOTICES))
        (app / "Contents/Info.plist").write_bytes(info)
        macos.verify_bundle(app, TEAM, "1.2.3", macos.WITHOUT_NOTICES, stapled=False)
        notices.touch()
        refuse("resources", macos.WITHOUT_NOTICES)

    @patch("macos.check")
    def test_the_app_gets_the_notices_after_their_check(self, check):
        target = self.root / "target"
        for file in ("release/skillscanner-vm", "desktop/release/skillscanner-app"):
            (target / file).parent.mkdir(parents=True)
            (target / file).write_bytes(b"program")
        with patch.dict("os.environ", {"CARGO_TARGET_DIR": str(target)}):
            app = macos.assemble(self.root / "work", "1.2.3", COMMIT)
        self.assertEqual(check.call_args_list[0].args[-2:], (macos.ROOT / "tools/notices.py", "check"))
        notices = app / "Contents/Resources" / macos.NOTICES
        self.assertEqual(notices.read_bytes(), (macos.ROOT / macos.NOTICES).read_bytes())
        self.assertEqual(stat.S_IMODE(notices.stat().st_mode), 0o444)
        # Wrong notices never get as far as a build.
        check.reset_mock()
        check.side_effect = subprocess.CalledProcessError(1, "notices")
        with self.assertRaises(subprocess.CalledProcessError):
            macos.assemble(self.root / "other", "1.2.3", COMMIT)
        check.assert_called_once()
        self.assertFalse((self.root / "other").exists())

    @patch("macos.check")
    @patch("macos.output", return_value=b"arm64")
    @patch("macos.verify_code")
    def test_stapled_ticket_and_gatekeeper_are_both_required(self, verify, output, check):
        app = self.fixture_app(COMMIT)
        macos.verify_bundle(app, TEAM, "1.2.3", COMMIT, stapled=True)
        self.assertEqual(check.call_args_list[-2].args, (macos.XCRUN, "stapler", "validate", app))
        self.assertEqual(check.call_args.args, ("/usr/sbin/spctl", "--assess", "--type", "execute",
                                                "--verbose=4", app))

    def test_team_is_required_and_cannot_change_expression(self):
        with self.assertRaises(ValueError):
            macos.requirement('X" or true', macos.BUNDLE)
        rule = macos.requirement(TEAM, macos.BUNDLE)
        self.assertIn("anchor apple generic", rule)
        self.assertIn("1.2.840.113635.100.6.1.13", rule)
        self.assertIn(TEAM, rule)

    def test_revision_and_version_are_bound_to_the_bundle(self):
        info = self.binary.parents[1] / "Info.plist"
        info.write_bytes(macos.plistlib.dumps(macos.metadata("1.2.3", COMMIT)))
        for version, revision in (("1.2.4", COMMIT), ("1.2.3", "local")):
            with self.assertRaisesRegex(ValueError, "revision"):
                macos.verify_bundle(self.root / macos.APP, TEAM, version, revision, stapled=True)

    @patch("macos.check")
    @patch("macos.subprocess.check_output")
    def test_runtime_timestamp_and_entitlements_are_required(self, output, check):
        for details in (b"flags=0(runtime)", b"\nTimestamp=now"):
            output.return_value = details
            with self.assertRaisesRegex(ValueError, "runtime"):
                macos.verify_code(self.binary, TEAM, macos.BUNDLE, {})
        output.side_effect = [b"flags=0(runtime)\nTimestamp=now", macos.plistlib.dumps(macos.VM)]
        with self.assertRaisesRegex(ValueError, "entitlements"):
            macos.verify_code(self.binary, TEAM, macos.BUNDLE, {})

    @patch("macos.output")
    def test_resume_only_for_the_same_build(self, output):
        output.side_effect = [json.dumps({"id": SUBMISSION}), subprocess.CalledProcessError(1, "wait"),
                              '{"status":"Accepted"}']
        with self.assertRaises(subprocess.CalledProcessError):
            macos.wait_for_apple(self.root, self.zip, "profile")
        macos.wait_for_apple(self.root, self.zip, "profile")
        self.assertEqual([c.args[2] for c in output.call_args_list], ["submit", "wait", "wait"])
        self.assertNotIn("profile", (self.root / "submission.json").read_text())
        self.binary.write_bytes(b"another build")
        with self.assertRaisesRegex(ValueError, "different build"):
            macos.wait_for_apple(self.root, self.zip, "profile")

    @patch("macos.verify_bundle")
    @patch("macos.make_zip")
    @patch("macos.inspect_zip")
    @patch("macos.check")
    @patch("macos.output")
    def test_rejection_never_leaves_a_distribution(self, output, check, inspect, pack, verify):
        output.side_effect = [json.dumps({"id": SUBMISSION}), '{"status":"Invalid"}']
        with self.assertRaisesRegex(ValueError, "did not accept"):
            macos.notarize(self.root, TEAM, "profile", "1.2.3", COMMIT)
        check.assert_not_called()
        self.assertFalse(self.zip.exists())

    @patch("macos.verify_bundle")
    @patch("macos.inspect_zip")
    @patch("macos.check")
    @patch("macos.wait_for_apple")
    @patch("macos.verify_archive")
    def test_only_checked_stapled_archive_is_offered(self, verify, wait, check, inspect, bundle):
        def write(app, path):
            path.write_bytes(b"stapled" if check.called else b"initial")
        with patch("macos.make_zip", side_effect=write):
            verify.side_effect = ValueError("gatekeeper")
            with self.assertRaisesRegex(ValueError, "gatekeeper"):
                macos.notarize(self.root, TEAM, "profile", "1.2.3", COMMIT)
            self.assertFalse(self.zip.exists())
            check.reset_mock()
            verify.side_effect = None
            macos.notarize(self.root, TEAM, "profile", "1.2.3", COMMIT)
            check.assert_called_once_with(macos.XCRUN, "stapler", "staple", self.root / macos.APP)
            self.assertEqual(self.zip.read_bytes(), b"stapled")


class ReleaseTests(unittest.TestCase):
    @patch("release.run")
    def test_app_requires_apple_and_github_verification(self, run):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = directory / release.archive_name(TAG, COMMIT)
        source.write_bytes(b"source")
        (directory / release.SUMS).write_bytes(release.checksum(source))
        with self.assertRaises(ValueError):
            release.verify(TAG, COMMIT, directory, TEAM)
        (directory / APP_ZIP).write_bytes(b"app")
        with self.assertRaises(ValueError):
            release.verify(TAG, COMMIT, directory)
        with patch("builtins.print"):
            release.verify(TAG, COMMIT, directory, TEAM)
        self.assertEqual(run.call_count, 4)
        attestation = run.call_args_list[2].args
        self.assertIn("--predicate-type", attestation)
        self.assertTrue(attestation[-1].endswith("/macos-verification/v1"))
        self.assertIn(COMMIT, attestation)
        self.assertEqual(run.call_args.args[-6:], ("--tag", TAG, "--commit", COMMIT, "--team", TEAM))
