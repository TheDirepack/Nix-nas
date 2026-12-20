from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tests" / "vm" / "timeout-budget.json"
TIMEOUT_HELPER = ROOT / "tests" / "vm" / "timeout-budget.sh"
INTEGRATION = ROOT / "tests" / "nixos" / "integration.nix"
ENCRYPTED = ROOT / "tests" / "nixos" / "encrypted.nix"
ENCRYPTED_GUEST = ROOT / "tests" / "vm" / "encrypted-guest-test.sh"
GUEST_TEST = ROOT / "tests" / "vm" / "guest-test.sh"
QEMU = ROOT / "scripts" / "qemu-test.sh"


class VmTimeoutBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_persistent_outpost_waits_use_the_shared_readiness_budget(self) -> None:
        wrapper = QEMU.read_text(encoding="utf-8")
        startup = wrapper.split('log "Running the complete source and appliance suite inside the persistent VM"', 1)[1]
        startup = startup.split('log "Persistent VM is ready', 1)[0]
        self.assertNotIn("timeout 120s", startup)
        self.assertEqual(startup.count("$(nas_vm_ordinary_wait_seconds)s sh -c"), 2)
        self.assertEqual(startup.count("systemctl is-failed --quiet nas-identity-bootstrap.service && exit 1"), 2)

    def test_manifest_derives_guest_watchdog_and_is_used_by_wrappers(self) -> None:
        expected = (
            sum(
                phase["fixedSeconds"]
                + phase["ordinaryWaits"] * self.manifest["ordinaryWaitSeconds"]
                + sum(self.manifest["timeouts"][key] for key in phase["timeoutKeys"])
                for phase in self.manifest["phases"]
            )
            + self.manifest["slackSeconds"]
        )
        result = subprocess.run(
            [
                "bash",
                "-c",
                f"source {TIMEOUT_HELPER!s}; nas_vm_guest_watchdog_seconds",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(int(result.stdout.strip()), expected)
        integration = INTEGRATION.read_text(encoding="utf-8")
        qemu = QEMU.read_text(encoding="utf-8")
        self.assertIn("timeoutBudget = builtins.fromJSON", integration)
        self.assertIn("guestWatchdog", integration)
        self.assertIn("nas_vm_guest_watchdog_seconds", qemu)
        self.assertIn("nas_vm_timeout_value", GUEST_TEST.read_text(encoding="utf-8"))

    def test_native_full_stack_driver_allows_follow_on_checks_after_the_guest_suite(self) -> None:
        integration = INTEGRATION.read_text(encoding="utf-8")
        self.assertIn("globalTimeout = 2 * 60 * 60;", integration)
        self.assertIn("timeoutBudget.timeouts.secretAdversarial", integration)
        self.assertIn("timeoutBudget.timeouts.installedSmoke", integration)

    def test_outer_budgets_are_derived_from_guest_and_follow_on_phases(self) -> None:
        helper_script = """
source "$1"
printf '%s\n' "$(nas_vm_integration_timeout_seconds)"
printf '%s\n' "$(nas_vm_encrypted_timeout_seconds)"
printf '%s\n' "$(nas_vm_installer_timeout_seconds)"
printf '%s\n' "$(nas_vm_full_suite_timeout_seconds)"
printf '%s\n' "$(nas_vm_ci_integration_timeout_seconds)"
printf '%s\n' "$(nas_vm_ci_installer_timeout_seconds)"
"""
        result = subprocess.run(
            ["bash", "-c", helper_script, "budget", str(TIMEOUT_HELPER)],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        guest = int(
            subprocess.run(
                ["bash", "-c", 'source "$1"; nas_vm_guest_watchdog_seconds', "guest", str(TIMEOUT_HELPER)],
                cwd=ROOT,
                env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()
        )
        integration, encrypted, installer, full_suite, ci_integration, ci_installer = map(
            int, result.stdout.splitlines()
        )
        outer = self.manifest["outer"]
        self.assertEqual(integration, self.integration_budget())
        guest_lifecycle = (
            self.encrypted_guest_budget()
            + self.manifest["timeouts"]["killAfter"]
            + outer["nativeBoot"]
            + outer["nativeShutdown"]
        )
        self.assertEqual(encrypted, 2 * guest_lifecycle + outer["slack"])
        self.assertEqual(
            installer,
            guest
            + self.manifest["timeouts"]["setupRebootLifecycle"]
            + self.manifest["timeouts"]["reconfigure"]
            + outer["installerSetup"]
            + outer["installerBoot"]
            + outer["installerReboot"]
            + outer["nativeShutdown"]
            + outer["slack"],
        )
        self.assertEqual(full_suite, outer["fullSuiteSetup"] + integration)
        self.assertEqual(ci_integration, integration + outer["ciSetup"])
        self.assertEqual(ci_installer, installer + outer["ciSetup"])

    def test_persistent_test_outer_budget_covers_the_guest_rebuild(self) -> None:
        result = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; nas_vm_persistent_test_timeout_seconds',
                "budget",
                str(TIMEOUT_HELPER),
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        outer = self.manifest["outer"]
        self.assertEqual(
            int(result.stdout.strip()),
            outer["fullSuiteSetup"]
            + self.integration_budget()
            + self.manifest["timeouts"]["reconfigureBuild"]
            + outer["slack"],
        )
        qemu = QEMU.read_text(encoding="utf-8")
        self.assertIn(
            'persistent-test) timeout_seconds="${NAS_QEMU_FULL_SUITE_TIMEOUT:-$(nas_vm_persistent_test_timeout_seconds)}"',
            qemu,
        )

    def encrypted_guest_budget(self) -> int:
        return (
            sum(
                phase["fixedSeconds"]
                + phase["ordinaryWaits"] * self.manifest["ordinaryWaitSeconds"]
                + sum(self.manifest["timeouts"][key] for key in phase["timeoutKeys"])
                for phase in self.manifest["encryptedPhases"]
            )
            + self.manifest["encryptedSlackSeconds"]
        )

    def test_encrypted_budget_accounts_for_both_guests_and_all_phases(self) -> None:
        guest = ENCRYPTED_GUEST.read_text(encoding="utf-8")
        labels = [line[5:-1] for line in guest.splitlines() if line.startswith('log "') and line.endswith('"')]
        self.assertIn("job_deadline=$((SECONDS + $(nas_vm_timeout_value encryptedFirstRun)))", guest)
        self.assertIn('"$(nas_vm_timeout_value encryptedFirstRun)" nas-setup first-run', guest)
        phases = self.manifest["encryptedPhases"]
        self.assertEqual(labels, [phase["label"] for phase in phases])
        self.assertEqual(
            [key for phase in phases for key in phase["timeoutKeys"]].count("secretActivation"),
            1,
        )
        self.assertEqual([key for phase in phases for key in phase["timeoutKeys"]].count("runtimeBrowserUnlock"), 1)
        self.assertEqual([key for phase in phases for key in phase["timeoutKeys"]].count("encryptedFirstRun"), 1)
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; nas_vm_encrypted_guest_watchdog_seconds', "budget", str(TIMEOUT_HELPER)],
            cwd=ROOT,
            env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(int(result.stdout.strip()), self.encrypted_guest_budget())
        fixture = ENCRYPTED.read_text(encoding="utf-8")
        self.assertIn("timeoutBudget.encryptedPhases", fixture)
        self.assertIn("timeoutBudget.encryptedSlackSeconds", fixture)
        self.assertIn("2 * (guestWatchdog + outerKillAfter", fixture)
        self.assertEqual(fixture.count("${toString guestWatchdog}s nas-vm-encrypted-guest-test"), 2)
        outer = self.manifest["outer"]
        guest_lifecycle = (
            self.encrypted_guest_budget()
            + self.manifest["timeouts"]["killAfter"]
            + outer["nativeBoot"]
            + outer["nativeShutdown"]
        )
        driver = 2 * guest_lifecycle + outer["slack"]
        self.assertLessEqual(driver + outer["ciSetup"], 355 * 60)

    def integration_budget(self) -> int:
        guest = (
            sum(
                phase["fixedSeconds"]
                + phase["ordinaryWaits"] * self.manifest["ordinaryWaitSeconds"]
                + sum(self.manifest["timeouts"][key] for key in phase["timeoutKeys"])
                for phase in self.manifest["phases"]
            )
            + self.manifest["slackSeconds"]
        )
        outer = self.manifest["outer"]
        return (
            guest
            + self.manifest["timeouts"]["secretAdversarial"]
            + self.manifest["timeouts"]["installedSmoke"]
            + outer["nativeBoot"]
            + outer["nativeShutdown"]
            + outer["slack"]
        )

    def test_manifest_phase_labels_match_the_guest_runner(self) -> None:
        manifest_labels = [phase["label"] for phase in self.manifest["phases"]]
        guest_labels = []
        for line in GUEST_TEST.read_text(encoding="utf-8").splitlines():
            if line.startswith('log "') and line.endswith('"'):
                guest_labels.append(line[5:-1])
        self.assertEqual(guest_labels, manifest_labels)

    def test_every_guest_phase_label_has_a_manifest_budget(self) -> None:
        phases = self.manifest["phases"] + self.manifest["encryptedPhases"]
        manifest_labels = [phase["label"] for phase in phases]
        for label in manifest_labels:
            with self.subTest(label=label):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        'source "$1"; nas_vm_phase_metadata "$2"',
                        "phase-metadata",
                        str(TIMEOUT_HELPER),
                        label,
                    ],
                    cwd=ROOT,
                    text=True,
                    capture_output=True,
                    check=False,
                    env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                phase_id, budget = result.stdout.strip().split("\t")
                self.assertEqual(phase_id, next(phase["id"] for phase in phases if phase["label"] == label))
                self.assertGreater(int(budget), 0)

    def test_guest_error_diagnostics_identify_safe_script_location(self) -> None:
        for guest in (GUEST_TEST, ROOT / "tests" / "vm" / "encrypted-guest-test.sh"):
            with self.subTest(guest=guest.name):
                source = guest.read_text(encoding="utf-8")
                beginning = source.index("on_error() {\n")
                ending = source.index("\n}\n", beginning) + len("\n}\n")
                trap_function = source[beginning:ending]
                script = (
                    "set -Eeuo pipefail\n"
                    "AUTHENTIK_PUBLIC_HOST=nas-test.local:8443\n"
                    "PUBLIC_HOST=nas-test.local\n"
                    "BROWSER_PORT_FORWARD_PID=\n"
                    "BROWSER_PORT_FORWARD_LOG=/tmp/nas-test-absent-proxy.log\n"
                    + trap_function
                    + "\nsystemctl() { :; }\njournalctl() { :; }\nzpool() { :; }\n"
                    + "trap on_error ERR\n"
                    + "private_failure() { false 'do-not-print-this-secret'; }\n"
                    + "private_failure\n"
                )
                result = subprocess.run(
                    ["bash", "-c", script],
                    cwd=ROOT,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertRegex(result.stderr, r"validation failed with status 1 at [^\n]+:[0-9]+ \(private_failure\)")
                self.assertNotIn("do-not-print-this-secret", result.stderr)

    def test_first_run_browser_watchdog_allows_startup_and_job_result_collection(self) -> None:
        guest = GUEST_TEST.read_text(encoding="utf-8")
        start = guest.index("first_run_phase_budget=")
        stop = guest.index("\ncleanup_wizard_secrets", start)
        stub = """
PUBLIC_HOST=nas-test.local
AUTHENTIK_PUBLIC_HOST=$PUBLIC_HOST
wizard_secret_dir=/run/nas-test-fixture
ZFS_DEVICE=/dev/vdb
timeout() { printf '%s\n' "$@"; }
"""
        result = subprocess.run(
            ["bash", "-euc", 'source "$1"\n' + stub + guest[start:stop], "budget", str(TIMEOUT_HELPER)],
            cwd=ROOT,
            env={**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(MANIFEST)},
            text=True,
            capture_output=True,
            check=True,
        )
        argv = result.stdout.splitlines()
        browser_deadline = int(argv[3])
        job_deadline = int(argv[argv.index("--job-timeout-seconds") + 1])
        phase = next(phase for phase in self.manifest["phases"] if phase["id"] == "first-run")
        self.assertEqual(job_deadline, self.manifest["timeouts"]["firstRun"])
        self.assertGreater(browser_deadline, job_deadline)
        self.assertEqual(browser_deadline, job_deadline + phase["fixedSeconds"])

    def test_browser_timeout_is_charged_to_both_authorization_passes(self) -> None:
        guest = GUEST_TEST.read_text(encoding="utf-8")
        self.assertGreaterEqual(guest.count("nas_vm_timeout_value browserAuthorization"), 2)
        locked = next(phase for phase in self.manifest["phases"] if phase["id"] == "locked-state")
        browser = next(phase for phase in self.manifest["phases"] if phase["id"] == "browser")
        self.assertIn("browserAuthorization", locked["timeoutKeys"])
        self.assertIn("browserAuthorization", browser["timeoutKeys"])

    def test_real_phase_timeout_reports_the_failed_phase_and_outer_budget(self) -> None:
        scaled = json.loads(json.dumps(self.manifest))
        scaled["ordinaryWaitSeconds"] = 1
        scaled["slackSeconds"] = 2
        for phase in scaled["phases"]:
            phase["fixedSeconds"] = 1
            phase["ordinaryWaits"] = 0
            phase["timeoutKeys"] = []

        with tempfile.TemporaryDirectory() as temporary:
            manifest = pathlib.Path(temporary) / "timeout-budget.json"
            manifest.write_text(json.dumps(scaled), encoding="utf-8")
            env = {**os.environ, "NAS_VM_TIMEOUT_BUDGET_FILE": str(manifest)}
            label = scaled["phases"][3]["label"]
            phase_script = r"""
set -Eeuo pipefail
source "$1"
metadata="$(nas_vm_phase_metadata "$2")"
IFS=$'\t' read -r phase_id budget <<<"$metadata"
printf 'VM-PHASE-START: %s\n' "$phase_id"
if timeout --foreground "$budget" bash -c 'sleep "$1"' phase "$3"; then
  printf 'VM-PHASE-COMPLETE: %s\n' "$phase_id"
else
  status=$?
  printf 'VM-PHASE-FAILED: %s: %s\n' "$phase_id" "$status"
  exit "$status"
fi
"""
            slow = subprocess.run(
                ["bash", "-c", phase_script, "phase", str(TIMEOUT_HELPER), label, "2"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(slow.returncode, 124, slow.stderr + slow.stdout)
            self.assertIn(f"VM-PHASE-FAILED: {scaled['phases'][3]['id']}: 124", slow.stdout)

            watchdog = int(
                subprocess.run(
                    ["bash", "-c", 'source "$1"; nas_vm_guest_watchdog_seconds', "watchdog", str(TIMEOUT_HELPER)],
                    cwd=ROOT,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=True,
                ).stdout.strip()
            )
            self.assertEqual(watchdog, len(scaled["phases"]) + scaled["slackSeconds"])
            outer_script = r"""
set -Eeuo pipefail
source "$1"
while IFS= read -r label; do
  metadata="$(nas_vm_phase_metadata "$label")"
  IFS=$'\t' read -r phase_id budget <<<"$metadata"
  timeout --foreground "$budget" bash -c 'sleep "$1"' phase 0.05
  printf 'VM-PHASE-COMPLETE: %s\n' "$phase_id"
done < <(jq -er '.phases[].label' "$NAS_VM_TIMEOUT_BUDGET_FILE")
"""
            complete = subprocess.run(
                [
                    "timeout",
                    "--foreground",
                    str(watchdog),
                    "bash",
                    "-c",
                    outer_script,
                    "outer",
                    str(TIMEOUT_HELPER),
                ],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(complete.returncode, 0, complete.stderr + complete.stdout)
            self.assertEqual(complete.stdout.count("VM-PHASE-COMPLETE:"), len(scaled["phases"]))


if __name__ == "__main__":
    unittest.main()
