"""Exercise installer enrollment without mounting or modifying a real system root."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/enroll-installation.sh"


class InstallationEnrollmentScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.target = self.base / "target"
        self.target.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        # Exercise the original script with only its root and mount checks
        # substituted; CI need not acquire root or mount a filesystem.
        source = SCRIPT.read_text()
        self.assertIn("((EUID != 0))", source)
        source = source.replace("((EUID != 0))", "false", 1)
        self.script = self.base / "enroll.sh"
        self.script.write_text(source)
        self.stub("mountpoint", "exit 0")
        self.stub("stat", 'if [[ "${@: -1}" == / ]]; then echo 1; else echo 2; fi')
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}")

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(f"#!/usr/bin/env bash\n{body}\n")
        path.chmod(0o755)

    def run_script(self):
        return subprocess.run(
            ["bash", str(self.script), str(self.target)],
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_enrolls_matching_markers_and_refuses_repeat(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        markers = [
            self.target / "etc/nas-setup/installation-enrollment",
            self.target / "var/lib/nas-setup/installation-enrollment",
        ]
        self.assertRegex(markers[0].read_text(), r"^[0-9a-f-]{36}\n$")
        self.assertEqual(markers[0].read_text(), markers[1].read_text())
        repeat = self.run_script()
        self.assertNotEqual(repeat.returncode, 0)
        self.assertIn("already exists", repeat.stderr)
        self.assertEqual(markers[0].read_text(), markers[1].read_text())

    def test_rejects_existing_state_and_symlinked_directory(self):
        outside = self.base / "outside"
        outside.mkdir()
        (self.target / "etc").symlink_to(outside, target_is_directory=True)
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsafe installation directory", result.stderr)
        self.assertEqual(list(outside.iterdir()), [])
        (self.target / "etc").unlink()
        state = self.target / "var/lib/nas-setup/state.json"
        state.parent.mkdir(parents=True)
        state.write_text("existing")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertEqual(state.read_text(), "existing")
        self.assertFalse((self.target / "etc/nas-setup/installation-enrollment").exists())

    def test_rejects_unmounted_target_and_bad_invocation(self):
        self.stub("mountpoint", "exit 1")
        result = self.run_script()
        self.assertEqual(result.returncode, 2)
        self.assertIn("separately mounted", result.stderr)
        self.assertEqual(list(self.target.iterdir()), [])
        result = subprocess.run(["bash", str(SCRIPT)], text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage as root", result.stderr)


if __name__ == "__main__":
    unittest.main()
