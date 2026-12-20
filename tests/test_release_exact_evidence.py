from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


class ExactReleaseEvidenceTests(unittest.TestCase):
    def test_complete_packaging_fails_closed_before_creating_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "release"
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/package-release.sh"), str(output)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exact-archive qualification evidence", result.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
