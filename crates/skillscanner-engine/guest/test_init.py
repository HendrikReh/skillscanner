"""Exercise the guest boot sequence with a private PATH of stub commands."""

from pathlib import Path
import subprocess
import tempfile
import unittest


class Boot(unittest.TestCase):
    def test_requirements_before_recorder(self):
        script = Path(__file__).with_name("init").read_text().split("# Nothing goes on")[0]
        self.assertIn("export PATH=/usr/sbin:/usr/bin", script)
        script = script.replace("export PATH=/usr/sbin:/usr/bin", "export PATH=$STUBS")
        with tempfile.TemporaryDirectory() as folder:
            for name in "mkdir mount chmod ln insmod hostname sysctl ip nft python3".split():
                stub = Path(folder, name)
                stub.write_text('#!/bin/sh\necho "${0##*/} $*"\n[ "${0##*/}" != "$FAIL" ]\n')
                stub.chmod(0o700)
            for failure in ["mount", "chmod", "insmod", "sysctl", "ip", "nft", ""]:
                with self.subTest(failure=failure):
                    run = subprocess.run(["/bin/sh", "-c", script], cwd=folder, text=True,
                                         env={"STUBS": folder, "FAIL": failure}, capture_output=True)
                    self.assertEqual(run.returncode == 0, not failure, run.stderr)
                    self.assertEqual("python3 -I" in run.stdout, not failure, run.stdout)
