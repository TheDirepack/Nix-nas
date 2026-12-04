from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]


class CliSurfaceTests(unittest.TestCase):
    def test_nas_setup_go_binary_has_working_help_and_rejects_unknown_commands(self) -> None:
        setup = str(binary("nas-setup"))
        helped = subprocess.run([setup, "--help"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(helped.returncode, 0, helped.stderr)
        self.assertIn("usage: nas-setup", helped.stdout)
        for arguments in (["definitely-not-a-command"], [], ["first-run", "--no-such-flag"], ["account", "apply"]):
            with self.subTest(arguments=arguments):
                result = subprocess.run([setup, *arguments], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("usage: nas-setup", result.stderr)

    def test_nas_setup_go_binary_rejects_hostile_arguments_without_execution(self) -> None:
        marker = pathlib.Path("/tmp/nas-cli-pwned")
        marker.unlink(missing_ok=True)
        payload = "--fuzz-;$(touch /tmp/nas-cli-pwned);../../../etc/shadow;<script>alert(1)</script>;' OR 1=1 --"
        result = subprocess.run(
            [str(binary("nas-setup")), payload], capture_output=True, text=True, timeout=10, check=False
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists())

    def test_package_release_rejects_missing_output_directory(self) -> None:
        result = subprocess.run(
            [str(ROOT / "scripts" / "package-release.sh")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Usage:", result.stderr)

    def test_qemu_wrapper_rejects_unknown_mode_without_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [str(ROOT / "scripts" / "qemu-test.sh"), "not-a-mode"],
                cwd=ROOT,
                env={**os.environ, "NAS_QEMU_CACHE_DIR": tmp},
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unknown mode", result.stderr)
            self.assertEqual(list(pathlib.Path(tmp).iterdir()), [])

    def test_update_wrapper_help_is_non_mutating(self) -> None:
        result = subprocess.run(
            [str(ROOT / "scripts" / "update-nas.sh"), "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Usage: nas-update", result.stdout)


class GoDiagnosticsCliSurfaceTests(unittest.TestCase):
    COMMANDS = ("nas-doctor", "nas-state", "nas-identity-sync")

    def run_go(self, name: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(binary(name)), *args], cwd=ROOT, capture_output=True, text=True, timeout=10, check=False
        )

    def test_help_works(self) -> None:
        for command in self.COMMANDS:
            with self.subTest(command=command):
                result = self.run_go(command, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("usage:", result.stdout.lower())

    def test_unknown_commands_and_hostile_arguments_are_rejected_without_execution(self) -> None:
        payload = "--fuzz-;$(touch /tmp/nas-cli-pwned);../../../etc/shadow;<script>alert(1)</script>;' OR 1=1 --"
        marker = pathlib.Path("/tmp/nas-cli-pwned")
        marker.unlink(missing_ok=True)
        for command in self.COMMANDS:
            for argument in ("definitely-not-a-command", payload):
                with self.subTest(command=command, argument=argument):
                    result = self.run_go(command, argument)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("usage:", result.stderr.lower())
                    self.assertNotIn("panic", result.stderr)
                    self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
