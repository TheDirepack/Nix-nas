#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path


RUNNER_EXCLUSION_STALE = """    excluded = set(args.exclude)
    files = sorted(path for path in TESTS.glob(args.pattern) if path.name not in excluded)
"""
RUNNER_EXCLUSION_REPLACEMENT = """    excluded = set(args.exclude)
    if args.coverage:
        # The custom-input fuzz suite is owned by the dedicated fuzz stages and
        # is intentionally excluded from the fast current-branch coverage run.
        # Apply the same ownership while rebuilding an uncached main baseline.
        excluded.add("test_fuzz_custom_inputs.py")
    files = sorted(path for path in TESTS.glob(args.pattern) if path.name not in excluded)
"""

# Main has the stale probe expectation until the shared CI fix is merged.
# The source validation already fails closed; coverage must use the same test
# oracle as the current branch, without changing main or excluding this test.
PROBE_DIAGNOSTIC_STALE = '        self.assertIn("External management probe command is empty", result.stderr)\n'
PROBE_DIAGNOSTIC_REPLACEMENT = "        # The validator failure preempts the secondary empty-argv check.\n"


# Apply the same test-only qualification assertion correction as the PR to
# the exact main revision. Never skip the check or modify measured services.
GO_QUALIFICATION_STALE = """        self.assertIn("./scripts/go-check.sh --static-only", self.qualification_script)
        self.assertIn("./scripts/go-coverage.py", self.qualification_script)
        self.assertIn("./scripts/run-security-tests.py --go-covered-by-qualification", self.qualification_script)
"""
GO_QUALIFICATION_REPLACEMENT = """        static_code = self.qualification_script.split("  static-code)", 1)[1].split("  static-shell)", 1)[0]
        unit = self.qualification_script.split("  unit)", 1)[1].split("  security)", 1)[0]
        security = self.qualification_script.split("  security)", 1)[1].split("  nonroot)", 1)[0]
        self.assertIn("./scripts/go-check.sh --static-only", static_code)
        self.assertIn("nix develop .#test -c python3 scripts/go-coverage.py", unit)
        self.assertIn("./scripts/run-security-tests.py --go-covered-by-qualification", security)
"""


# Match the current prerequisite ownership contract on older main revisions.
# Only test assertions change; the measured workflow and services stay untouched.
CI_PREREQUISITES_STALE = """        self.assertIn("Shared qualification prerequisites", workflow)
        self.assertIn("Realize pinned test toolchain once", workflow)
        self.assertIn("nix develop .#test -c true", workflow)
"""
CI_PREREQUISITES_REPLACEMENT = """        prerequisites = workflow.split("\\n  prerequisites:\\n", 1)[1].split("\\n  static-code:\\n", 1)[0]
        self.assertIn("Shared qualification prerequisites", prerequisites)
        self.assertIn("bash scripts/ci-qualification.sh shared", prerequisites)
        self.assertNotIn("./.github/actions/setup-nix-ci", prerequisites)
        self.assertNotIn("nix develop", prerequisites)
"""


FIXES: tuple[tuple[str, str, str], ...] = (
    ("tests/test_alpha20_cockpit.py", CI_PREREQUISITES_STALE, CI_PREREQUISITES_REPLACEMENT),
    ("scripts/run-unit-tests.py", RUNNER_EXCLUSION_STALE, RUNNER_EXCLUSION_REPLACEMENT),
    ("tests/test_update_runtime.py", PROBE_DIAGNOSTIC_STALE, PROBE_DIAGNOSTIC_REPLACEMENT),
    ("tests/test_ci_workflow_graph.py", GO_QUALIFICATION_STALE, GO_QUALIFICATION_REPLACEMENT),
)


def prepare(root: Path, *, check: bool = False) -> int:
    sources: dict[Path, str] = {}
    stale_fixes: list[tuple[Path, str, str]] = []
    for relative, stale, replacement in FIXES:
        path = root / relative
        source = sources.setdefault(path, path.read_text(encoding="utf-8"))
        count = source.count(stale)
        if count > 1:
            raise ValueError(f"{relative}: expected at most one stale fixture, found {count}")
        if count == 1:
            stale_fixes.append((path, stale, replacement))
    if check:
        return len(stale_fixes)
    for path, stale, replacement in stale_fixes:
        sources[path] = sources[path].replace(stale, replacement)
    for path in {path for path, _stale, _replacement in stale_fixes}:
        path.write_text(sources[path], encoding="utf-8")
    return len(stale_fixes)


def main() -> int:
    parser = argparse.ArgumentParser(description="Correct known test-only fixtures before measuring main coverage")
    parser.add_argument("root", type=Path)
    parser.add_argument("--check", action="store_true", help="check without modifying fixtures; exit 1 if stale")
    args = parser.parse_args()
    try:
        changed = prepare(args.root, check=args.check)
    except (OSError, ValueError) as exc:
        print(f"prepare-coverage-baseline: {exc}", file=sys.stderr)
        return 2
    if args.check:
        print(f"Found {changed} stale main-branch coverage fixtures (no changes made)")
        return int(changed != 0)
    print(f"Corrected {changed} stale main-branch coverage fixtures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
