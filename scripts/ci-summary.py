from __future__ import annotations

import json
import os
import sys
from typing import Any


PARALLEL_QUALIFICATION_JOBS = {
    "static-code",
    "static-shell",
    "static-nix",
    "gobra",
    "unit",
    "security",
    "nonroot",
    "cockpit",
}
BASE_JOBS = {
    "prerequisites",
    *PARALLEL_QUALIFICATION_JOBS,
    "qualification",
    "browser",
}
VM_JOBS = {"prepare", "integration", "installer"}
SLOW_JOBS = {"source-fuzz"}
INSTALLED_SECURITY_JOBS = {"scanner-controls", "installed-security"}
KNOWN_JOBS = frozenset(BASE_JOBS | VM_JOBS | SLOW_JOBS | INSTALLED_SECURITY_JOBS | {"coverage-diff"})


def _main_or_release_ref(ref: str) -> bool:
    return ref == "refs/heads/main" or ref.startswith("refs/tags/v")


def expected_jobs(
    event_name: str,
    ref: str,
    base_ref: str,
    test_tier: str,
    pr_draft: bool = False,
) -> set[str]:
    # Every run performs shared source qualification and deterministic browser
    # checks. Draft PRs and fast dispatches stop before expensive VM preparation.
    expected = set(BASE_JOBS)

    # Stacked fixes still compare against main; do not silently skip the
    # coverage gate while the common CI repair is the pull-request base.
    if event_name == "pull_request" and base_ref in {
        "main",
        "fix/shared-pr-qualification-probe-contract",
    }:
        expected.add("coverage-diff")

    # Ready PRs qualify both VM matrices. Main and scheduled qualification
    # retain their existing release coverage; an absent draft flag is not a
    # reason to skip pre-merge qualification.
    vm_required = (
        (event_name == "pull_request" and not pr_draft)
        or event_name in {"push", "schedule"}
        or (event_name == "workflow_dispatch" and test_tier in {"full", "installer"})
    )
    if vm_required:
        expected.update(VM_JOBS)

    manual_full_dispatch = event_name == "workflow_dispatch" and test_tier == "full"
    if manual_full_dispatch:
        expected.update(SLOW_JOBS)
        expected.update(INSTALLED_SECURITY_JOBS)

    release_qualification = event_name == "schedule" or (event_name == "push" and _main_or_release_ref(ref))
    if release_qualification:
        expected.update(INSTALLED_SECURITY_JOBS)

    return expected


def summarize(
    needs: dict[str, Any],
    event_name: str,
    ref: str,
    base_ref: str,
    test_tier: str,
    pr_draft: bool = False,
) -> tuple[str, list[str]]:
    expected = expected_jobs(event_name, ref, base_ref, test_tier, pr_draft)
    if SLOW_JOBS <= expected:
        tier = "full (including source fuzz)"
    elif INSTALLED_SECURITY_JOBS <= expected:
        tier = "release"
    elif VM_JOBS <= expected:
        tier = "merge preparation"
    else:
        tier = "basic"
    lines = ["## CI pipeline summary", "", f"Qualification tier: **{tier}**", "", "| Stage | Result |", "| --- | --- |"]
    bad: list[str] = []

    for name, data in sorted(needs.items()):
        result = data.get("result", "skipped") if isinstance(data, dict) else "skipped"
        lines.append(f"| {name} | {result.upper()} |")
        if name in expected and result != "success":
            bad.append(f"{name}={result} (required)")
        elif result in {"failure", "cancelled"}:
            bad.append(f"{name}={result}")

    missing = sorted(expected - set(needs))
    bad.extend(f"{name}=missing (required)" for name in missing)
    return "\n".join(lines) + "\n", bad


def main() -> int:
    needs = json.loads(os.environ["NEEDS_JSON"])
    if not isinstance(needs, dict):
        raise SystemExit("NEEDS_JSON must be an object")
    summary, bad = summarize(
        needs,
        os.environ.get("EVENT_NAME", ""),
        os.environ.get("REF", ""),
        os.environ.get("BASE_REF", ""),
        os.environ.get("TEST_TIER", "fast"),
        os.environ.get("PR_DRAFT", "").lower() == "true",
    )
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(summary)
    else:
        sys.stdout.write(summary)
    if bad:
        print(
            "pipeline qualification incomplete: " + ", ".join(bad),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
