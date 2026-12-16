from __future__ import annotations

import os
import pathlib
import re
import runpy
import subprocess
import tempfile
import unittest
from typing import Any

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
HANDOFF_ACTION = ROOT / ".github" / "actions" / "prepare-vm-handoff" / "action.yml"
NIX_SETUP_ACTION = ROOT / ".github" / "actions" / "setup-nix-ci" / "action.yml"
CHECK_HELPER = ROOT / ".github" / "ci-checks.sh"
QUALIFICATION_SCRIPT = ROOT / "scripts" / "ci-qualification.sh"
SYSTEM_HANDOFF = ROOT / "scripts" / "system-handoff.sh"


class CiWorkflowGraphTests(unittest.TestCase):
    BUNDLES = ("core", "identity", "observability", "storage", "vm-drivers")
    PARALLEL = {"static-code", "static-shell", "static-nix", "gobra", "unit", "security", "nonroot", "cockpit"}
    JOBS = {
        "prerequisites",
        *PARALLEL,
        "coverage-diff",
        "qualification",
        "prepare",
        "browser",
        "integration",
        "installer",
        "source-fuzz",
        "scanner-controls",
        "installed-security",
        "summary",
        "maintenance",
    }

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = yaml.load(
            WORKFLOW.read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        cls.jobs = cls.workflow["jobs"]
        cls.handoff = yaml.load(
            HANDOFF_ACTION.read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        cls.nix_setup = yaml.load(
            NIX_SETUP_ACTION.read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        cls.check_helper = CHECK_HELPER.read_text(encoding="utf-8")
        cls.qualification_script = QUALIFICATION_SCRIPT.read_text(encoding="utf-8")
        cls.system_handoff = SYSTEM_HANDOFF.read_text(encoding="utf-8")

    @staticmethod
    def needs(job: dict[str, Any]) -> set[str]:
        value = job.get("needs", [])
        if isinstance(value, list):
            return {str(item) for item in value}
        return {str(value)}

    @staticmethod
    def serialized(value: Any) -> str:
        return repr(value)

    @staticmethod
    def run_text(job: dict[str, Any]) -> str:
        return "\n".join(str(step.get("run", "")) for step in job.get("steps", []) if isinstance(step, dict))

    def test_workflow_has_expected_staged_job_set_and_triggers(self) -> None:
        self.assertEqual(set(self.jobs), self.JOBS)
        triggers = self.workflow["on"]
        self.assertEqual(
            set(triggers["pull_request"]["types"]),
            {"opened", "synchronize", "reopened", "ready_for_review", "converted_to_draft"},
        )
        self.assertIn("workflow_dispatch", triggers)
        self.assertIn("schedule", triggers)
        self.assertEqual(triggers["push"]["branches"], ["main"])
        self.assertNotIn("tags", triggers["push"])
        self.assertEqual(
            triggers["workflow_dispatch"]["inputs"]["force-cache-miss"]["type"],
            "boolean",
        )
        self.assertEqual(
            {path.name for path in (ROOT / ".github" / "workflows").glob("*.yml")},
            {"ci.yml", "release.yml"},
        )
        for retired in (
            "prebuild",
            "cache-vm-bundles",
            "test-nonroot",
            "dependency-audit",
            "zap-fuzz",
            "installed-command-fuzz",
        ):
            self.assertNotIn(retired, self.jobs)

    def test_concurrency_only_cancels_superseded_pull_requests(self) -> None:
        concurrency = self.workflow["concurrency"]
        group = str(concurrency["group"])
        cancel = str(concurrency["cancel-in-progress"])
        self.assertIn("github.event_name == 'pull_request'", group)
        self.assertIn("github.event.pull_request.number", group)
        self.assertIn("github.run_id", group)
        self.assertIn("github.event_name == 'pull_request'", cancel)
        self.assertNotEqual(cancel, "true")

    def test_shared_prerequisites_run_before_parallel_fanout(self) -> None:
        prerequisites = self.jobs["prerequisites"]
        text = self.serialized(prerequisites)
        self.assertNotIn("./.github/actions/setup-nix-ci", text)
        self.assertNotIn("nix develop", text)
        self.assertIn("scripts/ci-qualification.sh shared", text)
        self.assertIn("qualification-shared-logs", text)
        for name in self.PARALLEL:
            self.assertEqual(self.needs(self.jobs[name]), {"prerequisites"})

    def test_source_prerequisites_do_not_repeat_successful_preflight_checks(self) -> None:
        shared = self.qualification_script.split("  shared)", 1)[1].split("  static-code)", 1)[0]
        self.assertNotIn("nix develop", shared)
        self.assertIn("./scripts/preflight.sh || {", shared)
        recovery, independent = shared.split("    ci_run shared ci-shell-syntax", 1)
        self.assertIn("./scripts/validate-python-syntax.py", recovery)
        self.assertIn("./scripts/validate-test-inventory.py", recovery)
        self.assertIn("bash -n .github/ci-checks.sh", independent)

    def test_go_checks_are_owned_by_required_qualification_branches(self) -> None:
        static_code = self.qualification_script.split("  static-code)", 1)[1].split("  static-shell)", 1)[0]
        unit = self.qualification_script.split("  unit)", 1)[1].split("  security)", 1)[0]
        security = self.qualification_script.split("  security)", 1)[1].split("  nonroot)", 1)[0]
        self.assertIn("./scripts/go-check.sh --static-only", static_code)
        self.assertIn("nix develop .#test -c python3 scripts/go-coverage.py", unit)
        self.assertIn("./scripts/run-security-tests.py --go-covered-by-qualification", security)
        self.assertTrue({"static-code", "unit", "security"} <= self.needs(self.jobs["qualification"]))
        go_checks = (ROOT / "scripts/go-check.sh").read_text(encoding="utf-8")
        self.assertIn("if ! $static_only; then", go_checks)
        self.assertIn("go test -count=1 ./...", go_checks)
        coverage = (ROOT / "scripts/go-coverage.py").read_text(encoding="utf-8")
        self.assertIn('"test", "-count=1", "-cover", "-coverpkg=./...", "./..."', coverage)

    def test_parallel_branches_have_no_cross_dependencies_and_honor_cancellation(
        self,
    ) -> None:
        for name in self.PARALLEL:
            job = self.jobs[name]
            dependencies = self.needs(job)
            self.assertEqual(dependencies, {"prerequisites"}, name)
            self.assertTrue(dependencies.isdisjoint(self.PARALLEL), name)
            self.assertIn("!cancelled()", str(job.get("if", "")), name)

    def test_branch_specific_prerequisites_stay_local(self) -> None:
        cockpit = self.serialized(self.jobs["cockpit"])
        self.assertIn("actions/setup-node@", cockpit)
        self.assertIn("cache': 'npm", cockpit)
        self.assertIn("npm --prefix cockpit ci", cockpit)
        self.assertNotIn("cockpit/node_modules", cockpit)
        for name in self.PARALLEL - {"cockpit", "gobra"}:
            text = self.serialized(self.jobs[name])
            self.assertNotIn("actions/setup-node@", text, name)
            self.assertIn("./.github/actions/setup-nix-ci", text, name)

    def test_node_dependency_caches_never_restore_node_modules(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("path: cockpit/node_modules", text)
        self.assertNotIn("Restore exact Node dependencies", text)
        self.assertIn("cache: npm", text)
        self.assertGreaterEqual(text.count("npm --prefix cockpit ci --no-audit --no-fund"), 3)

    def test_parallel_logs_are_short_lived_failure_artifacts(self) -> None:
        for name in self.PARALLEL:
            job = self.serialized(self.jobs[name])
            self.assertIn(f"qualification-{name}-logs", job, name)
            self.assertIn("retention-days': '3", job, name)
            self.assertIn("outcome != 'success'", job, name)
        shared = self.serialized(self.jobs["prerequisites"])
        self.assertIn("qualification-shared-logs", shared)
        self.assertIn("retention-days': '3", shared)
        self.assertIn("outcome != 'success'", shared)

    def test_each_parallel_branch_keeps_detailed_failure_logs(self) -> None:
        helper = self.check_helper
        self.assertIn("ci_run()", helper)
        self.assertIn("::group::%s", helper)
        self.assertIn("::error title=%s", helper)
        self.assertIn("PIPESTATUS[@]", helper)
        self.assertIn("date +%s", helper)
        self.assertIn("printf -v command_text '%q '", helper)
        for name in self.PARALLEL:
            text = self.serialized(self.jobs[name])
            self.assertIn("ci-check-report.py", text, name)
            self.assertIn(f"qualification-{name}-logs", text, name)
            self.assertIn("--tail-lines 30", text, name)

    def test_qualification_script_preserves_all_subcheck_groups(self) -> None:
        script = self.qualification_script
        for marker in (
            "Source-only repository preflight",
            "GitHub Actions lint",
            "Fast Python unit tests",
            "Deterministic security regression suite",
            "Run the fast suite without root-owned state",
            "Fresh npm vulnerability audit",
            "Production Cockpit bundle",
        ):
            self.assertIn(marker, script)
        self.assertNotIn("nix shell nixpkgs#", script)
        self.assertIn("nix develop .#test -c bats", script)
        self.assertIn("nix develop .#test -c prettier", script)
        self.assertIn("shellcheck -x", script)
        self.assertIn("set -euo pipefail", script)

    def test_coverage_comparison_starts_after_unit_and_short_circuits_on_missing_input(
        self,
    ) -> None:
        coverage = self.jobs["coverage-diff"]
        self.assertEqual(self.needs(coverage), {"unit"})
        self.assertIn("!cancelled()", str(coverage.get("if", "")))
        text = self.serialized(coverage)
        self.assertIn("coverage-report", text)
        self.assertIn("main-coverage.json", text)
        self.assertIn("ci-check-report.py", self.run_text(coverage))
        self.assertIn("baseline-build", text)
        self.assertGreaterEqual(text.count("current-coverage.outcome == 'success'"), 4)
        self.assertNotIn("main-coverage-cache=", self.run_text(coverage))

    def test_coverage_baseline_cache_is_keyed_by_the_resolved_main_revision(self) -> None:
        checkout = next(
            step for step in self.jobs["coverage-diff"]["steps"] if step.get("with", {}).get("path") == "main"
        )
        self.assertEqual(
            checkout["with"]["ref"],
            "${{ github.base_ref == 'main' && github.event.pull_request.base.sha || 'main' }}",
        )
        step = next(step for step in self.jobs["coverage-diff"]["steps"] if step.get("id") == "main-coverage")
        key = step["with"]["key"]
        # One baseline per main revision: PRs sharing a base commit reuse it, a
        # new main commit cannot inherit an older measurement.
        self.assertTrue(key.endswith("-${{ steps.main-baseline.outputs.sha }}"), key)
        self.assertIn("${{ env.CI_CACHE_SCHEMA }}-coverage-main-", key)
        self.assertNotIn("restore-keys", step["with"])
        self.assertIn("main-coverage-revision.txt", step["with"]["path"])
        drift = next(step for step in self.jobs["coverage-diff"]["steps"] if step.get("id") == "drift")
        self.assertIn("main-coverage-revision.txt", str(drift))
        self.assertIn("steps.main-baseline.outputs.sha", str(drift))

    def test_coverage_baseline_uses_the_same_test_population_as_current(self) -> None:
        unit_script = self.qualification_script.split("  unit)\n", 1)[1].split("    # Invoked indirectly", 1)[0]
        baseline = next(step for step in self.jobs["coverage-diff"]["steps"] if step.get("id") == "baseline-build")

        def exclusions(text):
            return set(re.findall(r"--exclude\s+(test_\w+\.py)", text))

        # Current qualification uses the centralized fast group; the checked-out
        # main baseline still uses its explicit exclusions until this PR merges.
        # Verify both select exactly the same tests rather than comparing flags.
        baseline_exclusions = exclusions(str(baseline["run"]))
        if "--group fast" in unit_script:
            runner = runpy.run_path(str(ROOT / "scripts" / "run-unit-tests.py"))
            current_exclusions = set(runner["FAST_SUITE_EXCLUSIONS"])
        else:
            current_exclusions = exclusions(unit_script)
        self.assertTrue(baseline_exclusions)
        self.assertEqual(baseline_exclusions, current_exclusions)
        for step in self.jobs["coverage-diff"]["steps"]:
            if step.get("id") == "main-coverage":
                key = step["with"]["key"]
                self.assertIn("scripts/ci-qualification.sh", key)
                self.assertIn("scripts/run-unit-tests.py", key)
                self.assertNotIn(".github/workflows/ci.yml", key)
        self.assertEqual(baseline["env"]["NAS_REQUIRE_GO_BINARIES"], "1")

    def test_successful_main_unit_run_publishes_the_exact_reusable_coverage_key(self) -> None:
        steps = self.jobs["unit"]["steps"]
        candidate = next(step for step in steps if step.get("id") == "main-coverage-candidate")
        producer = next(step for step in steps if step.get("name") == "Save successful main coverage baseline")
        consumer = next(step for step in self.jobs["coverage-diff"]["steps"] if step.get("id") == "main-coverage")
        self.assertEqual(
            candidate["if"],
            "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.checks.outcome == 'success'",
        )
        self.assertEqual(producer["if"], "steps.main-coverage-candidate.outcome == 'success'")
        self.assertLess(steps.index(candidate), steps.index(producer))
        self.assertEqual(producer["with"]["path"], consumer["with"]["path"])
        self.assertEqual(
            producer["with"]["key"].replace("${{ github.sha }}", "${{ steps.main-baseline.outputs.sha }}"),
            consumer["with"]["key"],
        )
        self.assertIn("prepare-coverage-baseline.py . --check", candidate["run"])
        self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', candidate["run"])
        self.assertIn("cp coverage.json main-coverage.json", candidate["run"])
        self.assertIn("printf '%s\\n' \"$GITHUB_SHA\" > main-coverage-revision.txt", candidate["run"])
        self.assertEqual(producer["continue-on-error"], "true")

    def test_qualification_gate_joins_all_parallel_checks_once(self) -> None:
        gate = self.jobs["qualification"]
        # Proofs gate the pipeline summary, not VM preparation, so the longest
        # proof shard no longer serializes in front of runtime qualification.
        expected = {"prerequisites", *(self.PARALLEL - {"gobra"}), "coverage-diff"}
        self.assertEqual(self.needs(gate), expected)
        self.assertIn("gobra", self.needs(self.jobs["summary"]))
        summary = (ROOT / "scripts/ci-summary.py").read_text(encoding="utf-8")
        self.assertIn('"gobra"', summary)
        self.assertIn("!cancelled()", str(gate.get("if", "")))
        text = self.run_text(gate)
        for name in expected:
            self.assertIn(f"needs.{name}.result", text)

    def test_cockpit_builds_once_and_prepare_consumes_the_artifact(self) -> None:
        cockpit = self.serialized(self.jobs["cockpit"])
        prepare = self.serialized(self.jobs["prepare"])
        self.assertIn("Production Cockpit bundle", self.qualification_script)
        self.assertIn("npm --prefix setup/first-run-wizard ci", cockpit)
        self.assertIn("cockpit-bundle", cockpit)
        self.assertIn("setup/first-run-wizard/package-lock.json", cockpit)
        self.assertIn("setup/first-run-wizard/dist", cockpit)
        self.assertIn("retention-days': '1", cockpit)
        self.assertIn("Restore reviewed Cockpit bundle", prepare)
        self.assertIn("cockpit-bundle", prepare)
        self.assertIn(
            "git add -f cockpit/package-lock.json cockpit/dist setup/first-run-wizard/package-lock.json setup/first-run-wizard/dist",
            prepare,
        )
        self.assertNotIn("npm --prefix cockpit run build", prepare)
        self.assertNotIn("cockpit/node_modules", prepare)

    def test_prepare_is_the_single_expensive_nix_product_producer(self) -> None:
        prepare = self.jobs["prepare"]
        self.assertEqual(self.needs(prepare), {"qualification"})
        text = self.serialized(prepare)
        self.assertIn("./.github/actions/prepare-vm-handoff", text)
        self.assertIn("force-cache-miss", text)
        self.assertIn("Package and verify as an untrusted consumer", text)
        self.assertIn("source-archive-cache", text)
        self.assertIn("source-archive-${{ github.sha }}", text)
        self.assertNotIn("source-archive-evidence", text)

    def test_nix_setup_action_centralizes_repeated_runner_setup(self) -> None:
        self.assertEqual(self.nix_setup["runs"]["using"], "composite")
        text = self.serialized(self.nix_setup)
        self.assertIn("cachix/install-nix-action@", text)
        self.assertNotIn("magic-nix-cache-action", text)
        self.assertIn("enable-kvm", text)

    def test_nix_package_substitution_does_not_use_per_path_github_caches(self) -> None:
        self.assertNotIn("incremental-cache", self.nix_setup["inputs"])
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("cachix/install-nix-action@", release)
        for text in (self.serialized(self.nix_setup), self.serialized(self.jobs), release):
            self.assertNotIn("magic-nix-cache-action", text)
            self.assertNotIn("incremental-cache", text)

    def test_handoff_action_keeps_granular_caches_and_exports_exact_system_closures(
        self,
    ) -> None:
        text = self.serialized(self.handoff)
        self.assertEqual(self.handoff["runs"]["using"], "composite")
        for bundle in self.BUNDLES:
            self.assertIn(f"vm-bundle-{bundle}-", text)
        self.assertEqual(text.count("actions/cache/restore@"), len(self.BUNDLES))
        self.assertEqual(text.count("actions/cache/save@"), len(self.BUNDLES))
        self.assertEqual(text.count("actions/upload-artifact@"), 1)
        self.assertIn("save-missing", text)
        self.assertIn("verify-handoff", text)
        self.assertIn("vm-bundle-handoff", text)
        self.assertIn("retention-days': '14", text)
        self.assertIn("compression-level': '0", text)
        self.assertIn("scripts/system-handoff.sh save", text)
        self.assertIn("scripts/system-handoff.sh verify", text)
        self.assertIn("nixosConfigurations.nas-ci-ready", self.system_handoff)
        self.assertIn("nixosConfigurations.nas-qemu", self.system_handoff)
        self.assertIn("nix-store", self.system_handoff)
        self.assertIn("--export", self.system_handoff)

    def test_vm_consumers_import_package_and_exact_system_handoffs(self) -> None:
        for name in ("integration", "installer", "installed-security"):
            text = self.serialized(self.jobs[name])
            self.assertIn("vm-bundle-handoff", text)
            self.assertIn("verify-handoff", text)
            self.assertIn("vm-bundles.sh import", text)
            self.assertIn("system-handoff.sh verify", text)
            self.assertIn("system-handoff.sh import", text)
            self.assertNotIn("vm-bundle-core-", text)

    def test_downstream_imports_consume_verified_transport_but_cache_producer_preserves_it(self) -> None:
        for name in ("integration", "installer", "installed-security"):
            step = next(
                step
                for step in self.jobs[name]["steps"]
                if step.get("name") == "Verify and import prepared Nix handoff"
            )
            self.assertIn('vm-bundles.sh import "$RUNNER_TEMP/vm-bundles" --consume', step["run"], name)
            self.assertLess(step["run"].index("system-handoff.sh verify"), step["run"].index("--consume"))
        self.assertNotIn("--consume", self.serialized(self.handoff))

    def test_browser_executes_whole_suite_in_one_runner(self) -> None:
        browser = self.jobs["browser"]
        self.assertNotIn("strategy", browser)
        text = self.serialized(browser)
        self.assertIn("Run complete deterministic browser suite", text)
        self.assertIn("npm --prefix cockpit run test:browser", text)
        self.assertNotIn("NAS_BROWSER_GREP", text)

    def test_browser_artifacts_survive_successful_retries_and_use_external_output_paths(self) -> None:
        browser = self.jobs["browser"]
        run = next(step for step in browser["steps"] if step.get("name") == "Run complete deterministic browser suite")
        self.assertIn("--output", run["run"])
        self.assertIn("RUNNER_TEMP", run["run"])
        self.assertIn("runner.temp", run["env"].get("PLAYWRIGHT_HTML_OUTPUT_DIR", ""))
        artifact = next(
            step for step in browser["steps"] if step.get("with", {}).get("name") == "browser-test-evidence"
        )
        self.assertEqual(artifact["if"], "always()")
        self.assertIn("runner.temp", artifact["with"]["path"])

    def test_browser_step_keeps_artifacts_private_with_the_default_host_umask(self) -> None:
        step = next(
            step
            for step in self.jobs["browser"]["steps"]
            if step.get("name") == "Run complete deterministic browser suite"
        )
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            binary = root / "bin/npm"
            binary.parent.mkdir()
            binary.write_text(
                "#!/usr/bin/env bash\nset -eu\nwhile (($#)); do\n"
                'if [[ "$1" == --output ]]; then mkdir -p "$2"; printf test > "$2/attachment"; fi\n'
                'shift\ndone\nmkdir -p "$PLAYWRIGHT_HTML_OUTPUT_DIR"\n'
                'printf html > "$PLAYWRIGHT_HTML_OUTPUT_DIR/index.html"\n',
                encoding="utf-8",
            )
            binary.chmod(0o700)
            result = subprocess.run(
                ["bash", "-c", "umask 022\n" + step["run"]],
                cwd=root,
                env={
                    **os.environ,
                    "PATH": str(binary.parent) + os.pathsep + os.environ["PATH"],
                    "RUNNER_TEMP": str(root / "runner"),
                    "PLAYWRIGHT_HTML_OUTPUT_DIR": str(root / "runner/browser-evidence/playwright-report"),
                },
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = root / "runner/browser-evidence"
            self.assertTrue((evidence / "playwright-report/index.html").is_file())
            self.assertTrue((evidence / "test-results/attachment").is_file())
            for path in (evidence, *evidence.rglob("*")):
                self.assertEqual(path.stat().st_mode & 0o077, 0, str(path))

    def test_installed_workloads_retain_unique_external_diagnostics_on_success_and_failure(self) -> None:
        for name in ("installer", "installed-security"):
            with self.subTest(job=name):
                job = self.jobs[name]
                artifact = next(
                    step
                    for step in job["steps"]
                    if step.get("with", {}).get("name") in ("${{ matrix.artifact }}", "installed-security-evidence")
                )
                self.assertEqual(artifact["if"], "always()")
                paths = artifact["with"]["path"].splitlines()
                if name == "installer":
                    self.assertTrue(all("runner.temp" in path for path in paths))
                workloads = [step for step in job["steps"] if "qemu-final-browser.sh" in step.get("run", "")]
                self.assertEqual(len(workloads), 1 if name == "installer" else 2)
                roots = [step.get("env", {}).get("NAS_FINAL_VM_EVIDENCE_DIR", "") for step in workloads]
                self.assertEqual(len(set(roots)), len(roots))
                for root in roots:
                    self.assertIn("runner.temp", root)
                    self.assertTrue(any(root.startswith(path + "/") for path in paths))

    def test_integration_keeps_only_the_two_useful_parallel_vm_legs(self) -> None:
        integration = self.jobs["integration"]
        self.assertEqual(integration["strategy"]["fail-fast"], "false")
        legs = integration["strategy"]["matrix"]["include"]
        self.assertEqual({leg["vm"] for leg in legs}, {"unencrypted", "encrypted"})
        self.assertEqual(
            {leg["check"] for leg in legs},
            {"nas-vm", "nas-vm-encrypted"},
        )
        self.assertEqual(self.needs(integration), {"prepare"})
        self.assertIn("!cancelled()", str(integration.get("if", "")))

    def test_installer_qualifies_fresh_and_upgrade_lifecycles_independently(self) -> None:
        installer = self.jobs["installer"]
        strategy = installer["strategy"]
        self.assertEqual(strategy["fail-fast"], "false")
        self.assertEqual(strategy["max-parallel"], "2")
        legs = strategy["matrix"]["include"]
        self.assertEqual(
            {leg["mode"]: leg["package_upgrade"] for leg in legs},
            {"initial-install": "0", "package-upgrade": "1"},
        )
        self.assertEqual(len(legs), 2)
        self.assertEqual(len({leg["artifact"] for leg in legs}), 2)
        self.assertEqual(len({leg["name"] for leg in legs}), 2)
        steps = installer["steps"]
        install = next(step for step in steps if step.get("id") == "lifecycle")
        browser = next(step for step in steps if "qemu-final-browser.sh" in step.get("run", ""))
        self.assertLess(steps.index(install), steps.index(browser))
        self.assertNotIn("continue-on-error", install)
        self.assertNotIn("continue-on-error", browser)
        self.assertEqual(install["env"]["NAS_QEMU_PACKAGE_UPGRADE"], "${{ matrix.package_upgrade }}")
        self.assertIn("./scripts/qemu-test.sh installer", install["run"])
        self.assertEqual(
            browser["if"],
            "${{ !cancelled() && matrix.package_upgrade == '0' && steps.lifecycle.outcome == 'success' }}",
        )
        for step in steps:
            if step.get("name") in {
                "Install exact final-browser dependencies",
                "Restore final-VM Playwright engines",
                "Install final-VM Playwright system dependencies",
            }:
                self.assertEqual(step["if"], "matrix.package_upgrade == '0'")
        engine_install = next(
            step for step in steps if step.get("name") == "Install final-VM Playwright engines on cache miss"
        )
        self.assertEqual(
            engine_install["if"],
            "matrix.package_upgrade == '0' && steps.installer-playwright.outputs.cache-hit != 'true'",
        )
        self.assertIn("matrix.mode", browser["env"]["NAS_FINAL_VM_EVIDENCE_DIR"])

    def test_installer_media_is_resolved_once_and_cached_by_content(self) -> None:
        prepare = self.jobs["prepare"]
        resolver = next(step for step in prepare["steps"] if step.get("id") == "installer-media")
        self.assertNotIn("if", resolver)
        self.assertIn("latest-nixos-minimal-x86_64-linux.iso.sha256", resolver["run"])
        self.assertEqual(prepare["outputs"]["installer-iso-url"], "${{ steps.installer-media.outputs.url }}")
        self.assertEqual(prepare["outputs"]["installer-iso-sha256"], "${{ steps.installer-media.outputs.sha256 }}")
        for name in ("installer", "installed-security"):
            job = self.jobs[name]
            self.assertEqual(job["env"]["NAS_NIXOS_ISO_URL"], "${{ needs.prepare.outputs.installer-iso-url }}")
            self.assertEqual(job["env"]["NAS_NIXOS_ISO_SHA256"], "${{ needs.prepare.outputs.installer-iso-sha256 }}")
            cache = next(step for step in job["steps"] if step.get("name") == "Restore immutable installer media")
            self.assertEqual(cache["with"]["path"], "~/.cache/nixos-nas-qemu/*.iso")
            self.assertTrue(cache["with"]["key"].endswith("-${{ needs.prepare.outputs.installer-iso-sha256 }}"))
            self.assertNotIn("restore-keys", cache["with"])

    def test_installer_media_resolution_rejects_invalid_or_moving_metadata(self) -> None:
        resolver = next(step for step in self.jobs["prepare"]["steps"] if step.get("id") == "installer-media")
        digest = "A" * 64
        release = "https://releases.nixos.org/nixos/26.05/revision/minimal.iso"
        cases = (
            (digest, release + ".sha256", 0),
            ("invalid", release + ".sha256", 1),
            (digest, "https://channels.nixos.org/latest.iso.sha256", 1),
        )
        for checksum, url, expected_status in cases:
            with self.subTest(checksum=checksum, url=url), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                curl = root / "curl"
                curl.write_text(
                    "#!/usr/bin/env bash\nset -eu\n"
                    'while (($#)); do if [[ "$1" == --output ]]; then '
                    'printf "%s  minimal.iso\\n" "$FAKE_CHECKSUM" > "$2"; shift; fi; shift; done\n'
                    'printf "%s" "$FAKE_URL"\n',
                    encoding="utf-8",
                )
                curl.chmod(0o700)
                output = root / "output"
                output.touch()
                result = subprocess.run(
                    ["bash", "-c", resolver["run"]],
                    env={
                        **os.environ,
                        "PATH": str(root) + os.pathsep + os.environ["PATH"],
                        "FAKE_CHECKSUM": checksum,
                        "FAKE_URL": url,
                        "GITHUB_OUTPUT": str(output),
                    },
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, expected_status, result.stderr)
                expected = f"url={release}\nsha256={digest.lower()}\n" if expected_status == 0 else ""
                self.assertEqual(output.read_text(encoding="utf-8"), expected)

    def test_vm_tier_is_selected_once_before_preparation(self) -> None:
        prepare = self.jobs["prepare"]
        condition = prepare["if"]
        self.assertEqual(
            " ".join(condition.split()),
            "!cancelled() && needs.qualification.result == 'success' && "
            "((github.event_name == 'pull_request' && github.event.pull_request.draft == false) || "
            "github.event_name == 'schedule' || github.event_name == 'push' || "
            "(github.event_name == 'workflow_dispatch' && "
            "(github.event.inputs.test-tier == 'installer' || github.event.inputs.test-tier == 'full')))",
        )
        self.assertEqual(
            " ".join(self.jobs["summary"]["name"].split()),
            "${{ ((github.event_name == 'pull_request' && github.event.pull_request.draft) || "
            "(github.event_name == 'workflow_dispatch' && github.event.inputs.test-tier == 'fast')) && "
            "'Basic pipeline summary' || (github.event_name == 'workflow_dispatch' && 'Dispatch pipeline summary') || "
            "'Pipeline summary' }}",
        )
        for name in ("integration", "installer"):
            self.assertEqual(self.jobs[name]["if"], "${{ !cancelled() && needs.prepare.result == 'success' }}")
        for step in prepare["steps"]:
            self.assertNotIn("github.event_name", step.get("if", ""))
        summary = next(step for step in self.jobs["summary"]["steps"] if "ci-summary.py" in step.get("run", ""))
        self.assertEqual(summary["env"]["PR_DRAFT"], "${{ github.event.pull_request.draft }}")

    def test_installed_zap_has_an_immutable_default_without_repository_variables(self) -> None:
        image = self.jobs["installed-security"]["env"]["NAS_ZAP_IMAGE"]
        self.assertRegex(image, r"vars\.NAS_ZAP_IMAGE\s*\|\|\s*'ghcr\.io/zaproxy/zaproxy@sha256:[a-f0-9]{64}'")

    def test_native_scanner_controls_are_independent_fatal_and_retain_evidence(self) -> None:
        job = self.jobs["scanner-controls"]
        installed = self.jobs["installed-security"]
        self.assertEqual(self.needs(job), {"qualification"})
        controls = next((step for step in job["steps"] if step.get("id") == "zap-controls"), None)
        self.assertIsNotNone(controls, "source-built scanners lack native hardened and vulnerable CI controls")
        assert controls is not None
        self.assertEqual(controls["env"]["NAS_ZAP_NATIVE_TEST"], "1")
        self.assertIn("tests.slow_zap_native", controls["run"])
        self.assertNotIn("continue-on-error", controls)
        self.assertEqual(job["env"]["NAS_ZAP_IMAGE"], installed["env"]["NAS_ZAP_IMAGE"])
        event_condition = (
            "(github.event_name == 'schedule' || "
            "(github.event_name == 'workflow_dispatch' && github.event.inputs.test-tier == 'full') || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main'))"
        )
        for candidate, prerequisite in ((job, "qualification"), (installed, "prepare")):
            self.assertEqual(
                " ".join(candidate["if"].split()),
                f"!cancelled() && needs.{prerequisite}.result == 'success' && {event_condition}",
            )
        self.assertNotIn("vm-bundle-handoff", self.serialized(job))
        self.assertNotIn("tests.slow_zap_native", self.serialized(installed))
        artifact = next(step for step in job["steps"] if step.get("name") == "Retain native scanner evidence")
        self.assertEqual(artifact["if"], "always()")
        self.assertIn("zap-native-controls", artifact["with"]["path"])
        self.assertIn("scanner-controls", self.needs(self.jobs["summary"]))

    def test_long_fuzz_searches_run_only_when_manually_triggered(self) -> None:
        fuzz = self.jobs["source-fuzz"]
        fuzz_if = str(fuzz.get("if", ""))
        self.assertIn("github.event_name == 'workflow_dispatch'", fuzz_if)
        self.assertIn("test-tier == 'full'", fuzz_if)
        for event in ("pull_request", "schedule", "github.event_name == 'push'"):
            self.assertNotIn(event, fuzz_if)

    def test_console_evidence_is_retained_outside_hidden_cache_directories(self) -> None:
        installer = self.serialized(self.jobs["installer"])
        installed = self.serialized(self.jobs["installed-security"])
        self.assertIn("runner.temp }}/final-vm-evidence", installer)
        self.assertIn("runner.temp }}/installed-security-evidence", installed)
        self.assertNotIn("~/.cache/nixos-nas-qemu/state/browser-console.log", installer + installed)

    def test_installed_security_provisions_once_and_aggregates_both_workloads(
        self,
    ) -> None:
        job = self.jobs["installed-security"]
        text = self.serialized(job)
        self.assertEqual(text.count("./scripts/qemu-test.sh installer"), 1)
        self.assertIn("installed-command-fuzz", text)
        self.assertIn("zap-fuzz", text)
        self.assertIn("continue-on-error", text)
        self.assertIn("ci-check-report.py", text)

    def test_full_dispatch_includes_installed_security(self) -> None:
        condition = self.jobs["installed-security"]["if"]
        self.assertIn("github.event_name == 'workflow_dispatch'", condition)
        self.assertIn("github.event.inputs.test-tier == 'full'", condition)

    def test_maintenance_prunes_only_repo_owned_state_without_blocking_ci(self) -> None:
        maintenance = self.jobs["maintenance"]
        self.assertEqual(self.needs(maintenance), {"summary"})
        self.assertIn("!cancelled()", str(maintenance.get("if", "")))
        self.assertIn("github.event_name == 'push'", str(maintenance.get("if", "")))
        self.assertNotIn("pull_request", str(maintenance.get("if", "")))
        self.assertEqual(maintenance["permissions"]["actions"], "write")
        self.assertEqual(maintenance["permissions"]["contents"], "read")
        text = self.serialized(maintenance)
        self.assertIn("continue-on-error", text)
        self.assertIn("/actions/runs?status=completed", text)
        self.assertIn("/actions/caches?per_page=100", text)
        self.assertIn('[[ "$key" == ci-* ]]', text)
        self.assertIn("$CI_CACHE_SCHEMA", text)
        self.assertIn("-forced-", text)
        self.assertIn("-source-archive-*) cutoff=", text)
        self.assertNotIn('|| "$key" == "$CI_CACHE_SCHEMA"-source-archive-', text)
        self.assertIn("CURRENT_RUN_ID", text)
        self.assertIn("active-workflows", text)
        self.assertIn("deleted_runs < 200", text)
        self.assertIn("deleted_caches < 200", text)

    def test_downstream_dependencies_follow_artifacts_and_qualification_policy(self) -> None:
        self.assertEqual(self.needs(self.jobs["prepare"]), {"qualification"})
        self.assertEqual(self.needs(self.jobs["browser"]), {"prerequisites", "cockpit"})
        browser_if = self.jobs["browser"]["if"]
        self.assertIn("needs.prerequisites.result == 'success'", browser_if)
        self.assertIn("needs.cockpit.result == 'success'", browser_if)
        self.assertNotIn("needs.prepare", browser_if)
        self.assertEqual(self.needs(self.jobs["integration"]), {"prepare"})
        self.assertEqual(
            self.needs(self.jobs["installer"]),
            {"prepare"},
        )
        self.assertEqual(
            self.needs(self.jobs["source-fuzz"]),
            {"integration", "browser", "installer"},
        )
        self.assertEqual(
            self.needs(self.jobs["installed-security"]),
            {"prepare"},
        )
        for name in ("installer", "installed-security"):
            condition = self.jobs[name]["if"]
            self.assertIn("needs.prepare.result == 'success'", condition)
            self.assertNotIn("needs.installer", condition)
            self.assertNotIn("needs.browser", condition)
            self.assertNotIn("needs.integration", condition)
        self.assertEqual(self.needs(self.jobs["summary"]), self.JOBS - {"summary", "maintenance"})
        self.assertEqual(self.needs(self.jobs["maintenance"]), {"summary"})

    def test_github_hosted_job_timeouts_stay_within_platform_limit(self) -> None:
        for name, job in self.jobs.items():
            timeout = int(job.get("timeout-minutes", "360"))
            self.assertLessEqual(timeout, 360, name)
        for name in ("integration", "installer", "installed-security"):
            self.assertEqual(int(self.jobs[name]["timeout-minutes"]), 355)
        self.assertEqual(int(self.jobs["maintenance"]["timeout-minutes"]), 10)

    def test_actionlint_covers_both_workflows_before_build(self) -> None:
        self.assertIn("actionlint", self.qualification_script)
        self.assertIn(".github/workflows/ci.yml", self.qualification_script)
        self.assertIn(".github/workflows/release.yml", self.qualification_script)
        self.assertEqual(
            self.qualification_script.count('unexpected key "queue" for "concurrency" section'),
            1,
        )


if __name__ == "__main__":
    unittest.main()
