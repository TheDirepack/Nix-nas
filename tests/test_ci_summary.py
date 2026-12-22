from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ci_summary",
    ROOT / "scripts" / "ci-summary.py",
)
assert SPEC and SPEC.loader
ci_summary = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ci_summary
SPEC.loader.exec_module(ci_summary)


class CiSummaryTests(unittest.TestCase):
    def results(self, expected: set[str]) -> dict[str, dict[str, str]]:
        return {name: {"result": "success" if name in expected else "skipped"} for name in ci_summary.KNOWN_JOBS}

    def test_fast_dispatch_keeps_parallel_qualification_and_browser(self) -> None:
        expected = ci_summary.expected_jobs(
            "workflow_dispatch",
            "refs/heads/main",
            "",
            "fast",
        )
        self.assertEqual(expected, set(ci_summary.BASE_JOBS))
        _, bad = ci_summary.summarize(
            self.results(expected),
            "workflow_dispatch",
            "refs/heads/main",
            "",
            "fast",
        )
        self.assertEqual(bad, [])

    def test_full_dispatch_requires_every_qualification_tier(self) -> None:
        expected = ci_summary.expected_jobs(
            "workflow_dispatch",
            "refs/heads/topic",
            "",
            "full",
        )
        self.assertEqual(
            expected,
            set(ci_summary.BASE_JOBS) | ci_summary.VM_JOBS | ci_summary.INSTALLED_SECURITY_JOBS,
        )
        for name in ci_summary.INSTALLED_SECURITY_JOBS:
            with self.subTest(job=name):
                needs = self.results(expected)
                needs[name]["result"] = "skipped"
                _, bad = ci_summary.summarize(needs, "workflow_dispatch", "refs/heads/topic", "", "full")
                self.assertIn(f"{name}=skipped (required)", bad)
                del needs[name]
                _, bad = ci_summary.summarize(needs, "workflow_dispatch", "refs/heads/topic", "", "full")
                self.assertIn(f"{name}=missing (required)", bad)
        installer_dispatch = ci_summary.expected_jobs(
            "workflow_dispatch",
            "refs/heads/main",
            "",
            "installer",
        )
        self.assertEqual(
            installer_dispatch,
            set(ci_summary.BASE_JOBS) | ci_summary.VM_JOBS,
        )
        self.assertNotIn("source-fuzz", installer_dispatch)

    def test_any_reported_failure_is_rejected_even_when_job_is_optional(self) -> None:
        expected = ci_summary.expected_jobs(
            "workflow_dispatch",
            "refs/heads/topic",
            "",
            "fast",
        )
        needs = self.results(expected)
        needs["installer"]["result"] = "failure"
        _, bad = ci_summary.summarize(
            needs,
            "workflow_dispatch",
            "refs/heads/topic",
            "",
            "fast",
        )
        self.assertIn("installer=failure", bad)


if __name__ == "__main__":
    unittest.main()
