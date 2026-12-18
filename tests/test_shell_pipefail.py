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
# The pipe may be followed by a line break or a backslash continuation.
EARLY_EXIT = re.compile(r"\|(?:\s|\\\n)*grep[ \t]+(?:-[A-Za-z0-9]*[qm][A-Za-z0-9]*|--quiet|--max-count)\b")


class ShellPipefailTests(unittest.TestCase):
    def test_no_pipeline_ends_in_an_early_exit_grep(self) -> None:
        tracked = subprocess.run(
            ["git", "ls-files", "*.sh", "*.nix"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split()
        offenders = []
        for path in tracked:
            text = (ROOT / path).read_text(encoding="utf-8")
            for match in EARLY_EXIT.finditer(text):
                number = text.count("\n", 0, match.start()) + 1
                offenders.append(f"{path}:{number}: {' '.join(match.group(0).split())}")
        self.assertEqual(offenders, [])

    def test_the_pattern_spans_line_breaks(self) -> None:
        for text in ("a | grep -q b", "a |\n  grep -q b", "a \\\n  | grep --quiet b", "a | \\\n  grep -m1 b"):
            self.assertRegex(text, EARLY_EXIT)
        self.assertNotRegex("a | grep -c b", EARLY_EXIT)


if __name__ == "__main__":
    unittest.main()
