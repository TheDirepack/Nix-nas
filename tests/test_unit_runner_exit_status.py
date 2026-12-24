from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASE = "import subprocess, sys, time, unittest\nclass Fixture(unittest.TestCase):\n    def test_it(self):\n        "


class UnitRunnerExitStatusTests(unittest.TestCase):
    def check(self, files: dict[str, str], status: int, *messages: str) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            for name in ("scripts", "tests"):
                (root / name).mkdir()
            runner = shutil.copy2(ROOT / "scripts/run-unit-tests.py", root / "scripts")
            for name, content in files.items():
                (root / f"tests/test_{name}.py").write_text(content)
            result = subprocess.run(
                [sys.executable, runner, "--quiet", "--timeout", "2"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, status, output)
        for message in messages:
            self.assertIn(message, output)

    def test_every_way_to_fail_is_reported(self) -> None:
        failing = CASE + "self.fail('deadline exceeded')\n"
        hanging = CASE + "print('before', flush=True); time.sleep(30)\n"
        self.check({"ok": CASE + "pass\n"}, 0, "unit suite passed: 1 files")
        self.check({"bad": failing}, 1, "Unit test failure: test_bad.py", "deadline exceeded")
        self.check({"empty": "print('x')\n"}, 1, "No test ran: test_empty.py")
        self.check({"skipped": CASE + "self.skipTest('x')\n"}, 1, "all discovered tests were skipped")
        class_skip = "import unittest\n@classmethod\ndef skip(cls):\n    raise unittest.SkipTest('x')\n"
        class_skip += CASE + "pass\nFixture.setUpClass = skip\n"
        self.check({"class_skipped": class_skip}, 1, "No test ran: test_class_skipped.py")
        self.check({"exits": "import sys\nsys.exit(1)\n"}, 1, "Unit test failure: test_exits.py")
        self.check({"broken": "import missing_module\n"}, 1, "missing_module")
        self.check({"leak": CASE + "subprocess.Popen(['sleep', '30'])\n"}, 1, "Leaked process: test_leak.py")
        self.check({"slow": hanging, "bad": failing}, 124, "Unit test timeout: test_slow.py", "before", "failure")


if __name__ == "__main__":
    unittest.main()
