from __future__ import annotations

import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Under pipefail, `producer | grep -q` races: grep exits on the first match, the
# producer gets SIGPIPE, and the pipeline reports failure (or, under `!`,
# success) at random. shellcheck >= 0.11 reports this as SC2337; the pinned
# shellcheck predates it, so the pattern is refused here.
EARLY_EXIT = re.compile(r"\|\s*grep\s+(?:-[A-Za-z]*[qm][A-Za-z]*|--quiet|--max-count)\b")


class ShellPipefailTests(unittest.TestCase):
    def test_no_pipeline_ends_in_an_early_exit_grep(self) -> None:
        tracked = subprocess.run(
            ["git", "ls-files", "*.sh", "*.nix"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split()
        offenders = [
            f"{path}:{number}: {line.strip()}"
            for path in tracked
            for number, line in enumerate((ROOT / path).read_text(encoding="utf-8").splitlines(), 1)
            if EARLY_EXIT.search(line)
        ]
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
