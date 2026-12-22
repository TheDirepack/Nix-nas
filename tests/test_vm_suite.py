from __future__ import annotations

import hashlib
import os
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "scripts" / "vm-pytest.sh"
QEMU = ROOT / "scripts" / "qemu-test.sh"
GUEST_SUITE = ROOT / "tests" / "vm" / "full-suite.sh"
GUEST_TEST = ROOT / "tests" / "vm" / "guest-test.sh"
ENCRYPTED_GUEST_TEST = ROOT / "tests" / "vm" / "encrypted-guest-test.sh"
SECRET_ADVERSARIAL = ROOT / "tests" / "vm" / "secret-adversarial.sh"
INSTALLED_ADVERSARIAL = ROOT / "tests" / "vm" / "adversarial-installed.py"
FIRST_RUN_BROWSER = ROOT / "tests" / "browser" / "first-run-wizard.py"
FINAL_BROWSER = ROOT / "scripts" / "qemu-final-browser.sh"
QEMU_PROCESS = ROOT / "scripts" / "lib" / "nas-qemu-process.sh"
VM_COMMON = ROOT / "tests" / "nixos" / "vm-common.nix"


class VmSuiteWrapperTests(unittest.TestCase):
    def test_locked_boot_requires_skipped_unexecuted_managed_authentik_projection(self) -> None:
        for path in (GUEST_TEST, ENCRYPTED_GUEST_TEST):
            source = path.read_text(encoding="utf-8")
            start = source.index("[[ ! -e /run/nas-secrets/ready ]]")
            end = (
                source.index("\nwait_http http://127.0.0.1:1021", start)
                if path == GUEST_TEST
                else source.index("\nfor _ in", start)
            )
            block = source[start:end]
            for started, condition, state, start_status, accepted in (
                (0, "no", "inactive", 0, True),
                (1, "no", "inactive", 0, False),
                (0, "yes", "inactive", 0, False),
                (0, "no", "activating", 0, False),
                (0, "no", "inactive", 73, False),
            ):
                with self.subTest(
                    path=path.name, started=started, condition=condition, state=state, status=start_status
                ):
                    result = self.run_projection_check(source, block, started, condition, state, start_status)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)

    def test_setup_requires_executed_managed_authentik_projection(self) -> None:
        marker = 'pass "managed Authentik projection executes after secret activation"'
        call = "wait_oneshot_completed nas-managed-services-authentik-reconcile.service"
        for path in (GUEST_TEST, ENCRYPTED_GUEST_TEST):
            source = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertTrue(marker in source, "post-activation projection assertion is absent")
                before = source.split(marker, 1)[0]
                block = call + before.rsplit(call, 1)[1]
                self.assertGreater(
                    before.rfind(call),
                    source.index("--create-plan" if path == GUEST_TEST else "--secret-payload-stdin"),
                )
                for started, condition, state, accepted in (
                    (1, "yes", "inactive", True),
                    (0, "no", "inactive", False),
                    (1, "no", "inactive", False),
                    (1, "yes", "failed", False),
                    (1, "yes", "activating", False),
                ):
                    with self.subTest(started=started, condition=condition, state=state):
                        result = self.run_projection_check(source, block, started, condition, state, 0)
                        self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)

    def run_projection_check(
        self, source: str, block: str, started: int, condition: str, state: str, start_status: int
    ) -> subprocess.CompletedProcess[str]:
        wait = (
            "wait_oneshot_completed() {"
            + source.split("wait_oneshot_completed() {", 1)[1].split("\n}\n", 1)[0]
            + "\n}\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            control = pathlib.Path(directory)
            (control / "authentik-v2-objects.json").write_text("{}\n", encoding="utf-8")
            return subprocess.run(
                [
                    "bash",
                    "-c",
                    """set -euo pipefail
TEST_TIMEOUT=1
wait_active() { :; }
sleep() { SECONDS=$((SECONDS + 2)); }
fail() { echo "$*" >&2; exit 1; }
systemctl() {
  case "$*" in
    'show nas-identity-bootstrap.service --property=NRestarts --value') echo 0 ;;
    'start nas-managed-services-authentik-reconcile.service') return "$START_STATUS" ;;
    'show nas-managed-services-authentik-reconcile.service --property=ExecMainStartTimestampMonotonic --value') echo "$STARTED" ;;
    'show nas-managed-services-authentik-reconcile.service --property=ConditionResult --value') echo "$CONDITION" ;;
    'show nas-managed-services-authentik-reconcile.service --property=ActiveState --value') echo "$STATE" ;;
    'show nas-managed-services-authentik-reconcile.service --property=Result --value')
      if [[ "$STATE" == failed ]]; then echo exit-code; else echo success; fi ;;
    'is-active --quiet copyparty.service'|'is-active --quiet nas-protected-services.target') return 3 ;;
    'status nas-managed-services-authentik-reconcile.service --no-pager') echo "projection: $STATE" ;;
    *) echo "unexpected systemctl: $*" >&2; return 99 ;;
  esac
}
"""
                    + wait
                    + block.replace("/run/nas-control", directory)
                    .replace("/var/lib/nas-control", directory)
                    .replace("/run/nas-secrets", directory + "/secrets"),
                ],
                env={
                    **os.environ,
                    "STARTED": str(started),
                    "CONDITION": condition,
                    "STATE": state,
                    "START_STATUS": str(start_status),
                },
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )

    def test_encrypted_lock_drill_only_starts_reconciliation_when_needed(self) -> None:
        source = ENCRYPTED_GUEST_TEST.read_text(encoding="utf-8")
        guard = (
            "wait_reconciliation_idle() {"
            + source.split("wait_reconciliation_idle() {", 1)[1].split("\n}\n", 1)[0]
            + "\n}\n"
        )
        cases = (
            ("1", "inactive", "success", False, False),
            ("0", "inactive", "success", False, True),
            ("1", "inactive", "success", True, True),
            ("1", "failed", "exit-code", False, True),
            ("1", "activating", "success", False, True),
        )
        for started, state, result, pending, needs_start in cases:
            with self.subTest(started=started, state=state, result=result, pending=pending):
                with tempfile.TemporaryDirectory() as directory:
                    marker = pathlib.Path(directory) / "reconcile.pending"
                    if pending:
                        marker.touch()
                    script = r"""
set -euo pipefail
fail() { echo "$*" >&2; exit 1; }
systemctl() {
  case "$*" in
    'show nas-managed-services-reconcile.service --property=ExecMainStartTimestampMonotonic --value') echo "$STARTED" ;;
    'show nas-managed-services-reconcile.service --property=ActiveState --value') echo "$STATE" ;;
    'show nas-managed-services-reconcile.service --property=Result --value') echo "$RESULT" ;;
    'start nas-managed-services-reconcile.service') echo start; rm -f "$PENDING" ;;
    *) exit 99 ;;
  esac
}
wait_oneshot_completed() { echo completed; }
wait_inactive() { echo inactive; }
"""
                    run = subprocess.run(
                        [
                            "bash",
                            "-c",
                            script
                            + guard.replace("/run/nas-control/reconcile.pending", str(marker))
                            + "\nwait_reconciliation_idle",
                        ],
                        env={
                            **os.environ,
                            "STARTED": started,
                            "STATE": state,
                            "RESULT": result,
                            "PENDING": str(marker),
                        },
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    expected = ["start", "completed", "inactive"] if needs_start else ["completed", "inactive"]
                    self.assertEqual(run.stdout.splitlines(), expected)

    def test_installed_zap_runs_every_mode_and_keeps_each_failure_fatal(self) -> None:
        source = FINAL_BROWSER.read_text(encoding="utf-8")
        block = source.split("  zap-fuzz)\n", 1)[1].split("\n    ;;", 1)[0]
        labels = ("public", "cockpit", "unauthenticated", "authenticated")
        for failures in ((), *[(label,) for label in labels], labels):
            with self.subTest(failures=failures), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        """set -euo pipefail
ROOT=$1
NAS_ZAP_OUT_DIR=$2/reports
NAS_ZAP_IMAGE=fixture-pinned-image
NAS_ZAP_CONFIRM_ACTIVE=1
TEST_USER=fixture-user
TEST_PASSWORD=must-not-appear-in-command-logs
HTTPS_PORT=8443
log() { :; }
die() { echo "$*" >&2; exit 1; }
bash() {
  local label=$2
  if [[ "$1" == */zap-scan.sh ]]; then label=$NAS_ZAP_REPORT_PREFIX; fi
  printf '%s\n' "$label" >> "$ATTEMPTS"
  if [[ "$label" == authenticated ]]; then
    [[ "$NAS_ZAP_AUTH_USER" == "$TEST_USER" && "$NAS_ZAP_AUTH_PASSWORD" == "$TEST_PASSWORD" ]] || return 99
  fi
  [[ ",$FAILURES," != *",$label,"* ]] || return 2
}
"""
                        + block
                        + "\necho qualification-passed\n",
                        "test",
                        str(ROOT),
                        directory,
                    ],
                    env={
                        **os.environ,
                        "FAILURES": ",".join(failures),
                        "ATTEMPTS": str(pathlib.Path(directory) / "attempts"),
                        "GITHUB_STEP_SUMMARY": str(pathlib.Path(directory) / "summary"),
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual((pathlib.Path(directory) / "attempts").read_text().splitlines(), list(labels))
                self.assertEqual(result.returncode, 1 if failures else 0, result.stdout + result.stderr)
                self.assertEqual("qualification-passed" in result.stdout, not failures)
                results = pathlib.Path(directory) / "reports/final-vm/logs/results.tsv"
                self.assertTrue(results.is_file(), "each installed scan needs an independent recorded outcome")
                self.assertEqual(len(results.read_text().splitlines()), len(labels))
                self.assertNotIn("must-not-appear-in-command-logs", results.read_text())

    def test_final_workload_reuses_the_successful_ssh_probe_without_retrying_mutations(self) -> None:
        source = FINAL_BROWSER.read_text(encoding="utf-8")
        block = "ssh_args=(" + source.split("ssh_args=(", 1)[1].split("for _ in $(seq 1 90)", 1)[0]
        for workload_status in (0, 73):
            with self.subTest(workload_status=workload_status), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        """set -euo pipefail
SSH_KEY=fixture-key
SSH_PORT=2222
BOOT_LOG=/dev/null
ssh_control_dir=$1/control
mkdir -m 0700 "$ssh_control_dir"
connections=0
ssh() {
  local option control_path='' master=0
  for option in "$@"; do
    case "$option" in
      ControlPath=*) control_path=${option#ControlPath=} ;;
      ControlMaster=auto) master=1 ;;
    esac
  done
  if [[ -z "$control_path" || ! -e "$control_path" ]]; then
    connections=$((connections + 1))
    if (( connections > 1 )); then
      echo 'new SSH connection stalled during banner exchange' >&2
      return 255
    fi
    if [[ "$master" == 1 && -n "$control_path" ]]; then touch "$control_path"; fi
  fi
  if [[ "$*" == *nas-vm-guest-test* ]]; then
    printf 'workload-invoked\n'
    return "$WORKLOAD_STATUS"
  fi
}
sleep() { :; }
log() { :; }
die() { echo "$*" >&2; exit 1; }
"""
                        + block,
                        "test",
                        directory,
                    ],
                    cwd=directory,
                    env={**os.environ, "WORKLOAD_STATUS": str(workload_status)},
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, workload_status, result.stderr)
                self.assertEqual(result.stdout.count("workload-invoked"), 1)

    def test_final_workload_cleanup_closes_and_removes_its_private_ssh_master(self) -> None:
        source = FINAL_BROWSER.read_text(encoding="utf-8")
        cleanup = "cleanup() {" + source.split("cleanup() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    """set -euo pipefail
PIDFILE=$1/qemu.pid
OVERLAY=$1/os.qcow2
DATA_DISK=$1/data.qcow2
SSH_PORT=2222
ssh_calls=$1/ssh-calls
ssh_control_dir=$(mktemp -d "$1/ssh.XXXXXX")
private_dir=$ssh_control_dir
touch "$ssh_control_dir/control"
nas_qemu_stop_pidfile() { :; }
die() { echo "$*" >&2; exit 1; }
ssh() { printf 'close-master: %s\n' "$*" >> "$ssh_calls"; }
"""
                    + cleanup
                    + '\ncleanup\ncleanup\ntest ! -e "$private_dir"\n',
                    "test",
                    directory,
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = (pathlib.Path(directory) / "ssh-calls").read_text()
            self.assertEqual(calls.count("close-master:"), 1)
            self.assertIn("-O exit", calls)

    def test_installer_cleanup_runs_when_control_socket_cleanup_fails(self) -> None:
        source = QEMU.read_text(encoding="utf-8")
        cleanup = "cleanup_installer() {" + source.split("cleanup_installer() {", 1)[1].split("\n  }", 1)[0] + "\n}"
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    r"""
set -euo pipefail
NAS_QEMU_SSH_CONTROL_DIR=$1
SSH_PORT=2222
ssh() { return 1; }
rm() { return 1; }
rmdir() { return 1; }
cleanup_vm() { echo vm-cleaned; }
"""
                    + cleanup
                    + "\ncleanup_installer\n",
                    "test",
                    directory,
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "vm-cleaned")
        allocation = source.split("trap cleanup_installer EXIT INT TERM", 1)[1].split('if [[ "$host_cache"', 1)[0]
        self.assertIn('if [[ "$persistent_mode" != 1 ]]; then', allocation)
        self.assertIn('NAS_QEMU_SSH_CONTROL_DIR="$(mktemp', allocation)
        self.assertIn("trap - EXIT INT TERM\n  cleanup_installer", source)

    def test_installer_reuses_ssh_connection_for_reboot_dispatch(self) -> None:
        source = QEMU.read_text(encoding="utf-8")
        functions = source.split("ssh_options() {", 1)[1].split("\nsync_source_to_guest() {", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    "set -euo pipefail\nssh_options() {"
                    + functions
                    + "\n"
                    + r"""
SSH_PORT=2222
NAS_QEMU_SSH_CONTROL_DIR=$1
pidfile=$1/qemu.pid
log() { :; }
die() { echo "$*" >&2; exit 1; }
fixture_dir=$1
ssh() {
  local arg path= master=0
  for arg in "$@"; do
    case "$arg" in
      ControlPath=*) path=${arg#ControlPath=} ;;
      ControlMaster=auto) master=1 ;;
    esac
  done
  [[ "$master" == 1 && -n "$path" ]] || return 90
  if [[ ! -e "$path" ]]; then
    [[ ! -e "$fixture_dir/connection-established" ]] || return 91
    touch "$path" "$fixture_dir/connection-established"
  fi
  if [[ "$*" == *--setup-reboot-e2e* ]]; then echo dispatched; fi
}
wait_for_setup_reboot_e2e() { echo waited; }
mapfile -t args < <(ssh_options fixture-key)
ssh "${args[@]}" admin@127.0.0.1 true
ssh "${args[@]}" admin@127.0.0.1 'guest suite'
run_setup_reboot_e2e fixture-key
""",
                    "test",
                    directory,
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["dispatched", "waited"])

    def test_reboot_failure_exports_guest_journal_without_changing_failure_status(self) -> None:
        source = QEMU.read_text(encoding="utf-8")
        functions = source.split("ssh_options() {", 1)[1].split("\nsync_source_to_guest() {", 1)[0]
        for outcome, diagnostics_status in (
            ("failed", 0),
            ("failed", 23),
            ("timeout", 0),
            ("timeout", 23),
            ("ok", 0),
            ("upgrade", 0),
        ):
            with self.subTest(outcome=outcome, diagnostics_status=diagnostics_status):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        "set -euo pipefail\nssh_options() {"
                        + functions
                        + "\n"
                        + """
SSH_PORT=2222
log() { :; }
die() { echo "$*" >&2; exit 1; }
nas_vm_timeout_value() { if [[ "$OUTCOME" == timeout ]]; then echo 0; else echo 600; fi; }
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
pidfile=$scratch/qemu.pid
boot=0
expected=2
if [[ "$OUTCOME" == upgrade ]]; then expected=1; fi
start_installed_vm() {
  [[ "$*" == -no-reboot ]] || exit 99
  boot=$((boot + 1))
  touch "$pidfile"
}
sleep() { :; }
ssh() {
  case "$*" in
    *journalctl*) echo "REBOOT-RUNNER-JOURNAL"; return "$DIAGNOSTICS_STATUS" ;;
    *setup-reboot-e2e-result.json*)
      if (( boot < expected )); then
        rm "$pidfile"
        return 255
      fi
      if [[ "$OUTCOME" == ok || "$OUTCOME" == upgrade ]]; then
        printf '{"schemaVersion":1,"ok":true,"verifiedReboots":%s}' "$expected"
      else
        echo '{"schemaVersion":1,"ok":false,"error":"ORIGINAL-BROWSER-FAILURE"}'
      fi ;;
    *) return 99 ;;
  esac
}
timeout() { echo "DIAGNOSTICS-BOUND: $*" >&2; shift 4; "$@"; }
wait_for_setup_reboot_e2e unused-test-key "$pidfile" "$expected"
[[ "$boot" == "$expected" ]]
""",
                    ],
                    env={**os.environ, "OUTCOME": outcome, "DIAGNOSTICS_STATUS": str(diagnostics_status)},
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                if outcome in ("ok", "upgrade"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn("REBOOT-RUNNER-JOURNAL", result.stderr)
                    self.assertNotIn("DIAGNOSTICS-BOUND", result.stderr)
                    continue
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("REBOOT-RUNNER-JOURNAL", result.stderr)
                self.assertIn("--kill-after=5s 30s", result.stderr)
                self.assertIn("nas-vm-setup-reboot-e2e.service", result.stderr)
                self.assertIn("-n 120", result.stderr)
                self.assertIn("tail -c 16000", result.stderr)
                if outcome == "failed":
                    self.assertIn("ORIGINAL-BROWSER-FAILURE", result.stderr)
                    self.assertIn("setup reboot E2E reported a failure", result.stderr)
                else:
                    self.assertIn("timed out waiting for the setup reboot E2E report", result.stderr)

    def test_isolated_authentik_outage_cancels_pending_sync_retries_and_restores_timers(self) -> None:
        source = GUEST_TEST.read_text(encoding="utf-8")
        block = source.split('log "Authentication dependency outage stays fail-closed"', 1)[1].split(
            'pass "protected proxy routes fail closed and recover after Authentik outage"', 1
        )[0]
        for enabled in (True, False):
            with self.subTest(timers_active=enabled):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        """set -euo pipefail
PUBLIC_HOST=nas-test.local
AUTHENTIK_PUBLIC_HOST=nas-test.local:8443
AUTHENTIK_OUTPOST_PORT=1022
timers_stopped=0
retry_cancelled=0
systemctl() {
  printf '%s\\n' "$*"
  case "$*" in
    'is-active --quiet '*.timer) [[ "$1" && "$TIMERS_ACTIVE" == 1 ]]; return ;;
    'stop nas-v2-timer-identity-sync-0.timer nas-v2-timer-syncthing-sync-0.timer') timers_stopped=1 ;;
    'stop nas-syncthing-sync.service') retry_cancelled=1 ;;
    'stop --job-mode=ignore-dependencies authentik.service')
      [[ "$timers_stopped" == 1 && "$retry_cancelled" == 1 ]] || {
        echo 'scheduled retry raced the isolated outage' >&2; return 1;
      } ;;
  esac
}
wait_inactive() { :; }
wait_active() { :; }
wait_http() { :; }
curl() { echo 503; }
fail() { echo "$*" >&2; exit 1; }
"""
                        + block,
                    ],
                    env={**os.environ, "TIMERS_ACTIVE": "1" if enabled else "0"},
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                restore = "start nas-v2-timer-identity-sync-0.timer nas-v2-timer-syncthing-sync-0.timer"
                self.assertEqual(restore in result.stdout, enabled)
                self.assertIn("start nas-identity-sync.service", result.stdout)

    def test_secret_stop_checks_the_old_invocation_when_locked_services_restart(self) -> None:
        source = GUEST_TEST.read_text(encoding="utf-8")
        start = source.index("wait_invocation_stopped() {")
        wait = source[start : source.index("\n}", start) + 2]
        phase = source.split('log "Secret stop/reactivation transaction"', 1)[1].split('log "Final state"', 1)[0]
        before, after = phase.split(
            "\nretry_when_operation_busy /tmp/nas-secrets-stop.log run_as_admin nas-secrets stop\n", 1
        )
        for unit, variable in (
            ("authentik.service", "authentik_invocation"),
            ("caddy.service", "caddy_invocation"),
            ("nas-zfs-mount-guard.service", "mount_guard_invocation"),
        ):
            self.assertIn(f'{variable}="$(systemctl show {unit} --property=InvocationID --value)"', before)
            self.assertIn(f'wait_invocation_stopped {unit} "${variable}"', after)
        self.assertIn("! systemctl is-active --quiet nas-protected-services.target", after)
        self.assertIn("[[ ! -e /run/nas-secrets ]]", after)
        for invocation, state, expected in (("new", "active", 0), ("old", "inactive", 0), ("old", "active", 1)):
            with self.subTest(invocation=invocation, state=state):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        """set -euo pipefail
TEST_TIMEOUT=0
systemctl() {
  case "$*" in
    *InvocationID*) echo "$UNIT_INVOCATION" ;;
    *ActiveState*) echo "$UNIT_STATE" ;;
    status*) : ;;
  esac
}
fail() { echo "$*" >&2; exit 1; }
"""
                        + wait
                        + "\nwait_invocation_stopped authentik.service old",
                    ],
                    env={**os.environ, "UNIT_INVOCATION": invocation, "UNIT_STATE": state},
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual("retained its previous invocation" in result.stderr, expected == 1)

    def test_reactivation_waits_for_syncthing_sync_to_recover(self) -> None:
        source = GUEST_TEST.read_text(encoding="utf-8")
        start = source.index("wait_syncthing_sync_success() {")
        wait = source[start : source.index("\n}", start) + 2]
        reactivation = source.split('log "Secret stop/reactivation transaction"', 1)[1].split('log "Final state"', 1)[0]
        self.assertIn("\nwait_syncthing_sync_success\n", reactivation)
        for timeout, expected in ((10, 0), (0, 1)):
            with self.subTest(timeout=timeout):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        """set -euo pipefail
TEST_TIMEOUT=$1
retried=0
sleep() { retried=1; }
systemctl() {
  case "$*" in
    *ActiveState*) if ((retried)); then echo inactive; else echo failed; fi ;;
    *Result*) if ((retried)); then echo success; else echo exit-code; fi ;;
    status*) : ;;
  esac
}
fail() { echo "$*" >&2; exit 1; }
"""
                        + wait
                        + "\nwait_syncthing_sync_success\n[[ $retried == 1 ]]",
                        "bash",
                        str(timeout),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual("did not recover" in result.stderr, expected == 1)

    def test_installed_fuzz_evidence_matches_both_canonical_inventories(self) -> None:
        source = FINAL_BROWSER.read_text(encoding="utf-8")
        verifier = source.split("    python3 - ", 1)[1].split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
        strategies = {}
        for name in ("custom-script-contracts.json", "custom-script-contracts-v2.json"):
            inventory = json.loads((ROOT / "tests" / name).read_text(encoding="utf-8"))
            strategies.update(
                {name: row["fuzzStrategy"] for name, row in inventory["executables"].items() if row.get("fuzzStrategy")}
            )
        delegated = sorted(
            name
            for name, strategy in strategies.items()
            if strategy in {"protocol-system-test", "system-lifecycle", "disposable-zfs-lifecycle"}
        )
        executed = sorted(set(strategies) - set(delegated))
        complete = {
            "ok": True,
            "smoke": False,
            "commands": len(executed),
            "strategies": strategies,
            "discovered": len(strategies),
            "executed": executed,
            "delegated": delegated,
            "skipped": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            report = pathlib.Path(directory) / "fuzz.json"
            for payload, accepted in (
                (complete, True),
                ({**complete, "commands": len(executed) - 1}, False),
                ({**complete, "executed": []}, False),
                ({**complete, "strategies": {}}, False),
                ({**complete, "smoke": True}, False),
                ({**complete, "ok": False}, False),
            ):
                with self.subTest(payload=payload):
                    report.write_text(json.dumps(payload), encoding="utf-8")
                    result = subprocess.run(
                        ["python3", "-c", verifier, str(ROOT), str(report)],
                        text=True,
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_final_workloads_preserve_storage_and_use_the_real_authentik_gate(self) -> None:
        source = FINAL_BROWSER.read_text(encoding="utf-8")
        self.assertIn('-b "$INSTALLED_DATA_DISK" "$DATA_DISK"', source)
        self.assertIn("nas-vm-guest-test --setup-reboot-e2e --verify", source)
        self.assertNotIn("useradd", source)
        self.assertNotIn("chpasswd", source)
        self.assertNotIn("COCKPIT_PORT", source)
        self.assertIn('NAS_VM_BASE_URL="https://nas-test.local:$HTTPS_PORT"', source)

    def test_final_browser_config_does_not_depend_on_npm_exec_working_directory(self) -> None:
        source = FINAL_BROWSER.read_text(encoding="utf-8")
        self.assertIn('--config "$ROOT/cockpit/e2e/playwright.config.mjs"', source)

    def test_final_browser_and_scanner_resolve_the_public_test_hostname(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1 nas-test.local", workflow)
        scanner = (ROOT / "scripts/zap-automation-scan.sh").read_text(encoding="utf-8")
        self.assertIn('runtime_args+=(--add-host "$NAS_ZAP_EXTRA_HOST")', scanner)

    def test_installed_guest_emits_boot_diagnostics_to_the_harness_serial_log(self) -> None:
        fixture = (ROOT / "tests/nixos/qemu-installed.nix").read_text(encoding="utf-8")
        self.assertIn('boot.kernelParams = [ "console=ttyS0,115200n8" ];', fixture)

    def test_live_setup_uses_fresh_gui_and_cli_entrypoints(self) -> None:
        guest = GUEST_TEST.read_text(encoding="utf-8")
        encrypted = ENCRYPTED_GUEST_TEST.read_text(encoding="utf-8")
        self.assertIn("--create-plan", guest)
        self.assertNotIn("<<EOFSETUP", guest)
        self.assertNotIn("systemctl restart nas-authentik-proxy-outpost.service", guest)
        self.assertIn("create-first-start-plan", encrypted)
        self.assertIn("--secret-payload-stdin", encrypted)
        self.assertNotIn("--skip-preflight", encrypted)
        self.assertNotIn("<<EOFSETUP", encrypted)

    def test_encrypted_cli_plan_matches_configured_setup_api_path(self) -> None:
        fixture = (ROOT / "tests/nixos/encrypted.nix").read_text(encoding="utf-8")
        configured = re.search(r'nas\.firstStart\.configFile = lib\.mkForce "([^"]+)";', fixture)
        self.assertIsNotNone(configured)
        assert configured is not None
        guest = ENCRYPTED_GUEST_TEST.read_text(encoding="utf-8")
        plan = re.search(r"^plan_path=(.+)$", guest, re.MULTILINE)
        self.assertIsNotNone(plan)
        assert plan is not None
        self.assertEqual(plan.group(1), configured.group(1))

    def test_encrypted_api_success_uses_a_separate_fresh_guest_sequentially(self) -> None:
        fixture = (ROOT / "tests/nixos/encrypted.nix").read_text(encoding="utf-8")
        self.assertIn("machine = encryptedNode;", fixture)
        self.assertIn("api = encryptedNode;", fixture)
        self.assertLess(fixture.index("machine.shutdown()"), fixture.index('api.wait_for_unit("multi-user.target")'))
        self.assertIn("nas-vm-encrypted-guest-test /dev/vdb api", fixture)
        guest = ENCRYPTED_GUEST_TEST.read_text(encoding="utf-8")
        self.assertIn('if [[ "$SETUP_ENTRYPOINT" == api ]]; then', guest)
        self.assertIn('make_setup_api_payload "$plan_digest"', guest)
        self.assertIn('[[ "$job_status" == complete ]]', guest)
        self.assertIn(".storage.encrypted == true", guest)
        self.assertIn("--secret-payload-stdin --encrypt-storage", guest)

    def test_source_refresh_waits_for_boot_repository_materialization(self) -> None:
        source = QEMU.read_text(encoding="utf-8")
        refresh = source.split("sync_source_to_guest() {", 1)[1].split("\n}", 1)[0]
        wait = "sudo -n systemctl start nas-vm-test-repository.service"
        self.assertIn(wait, refresh)
        self.assertLess(refresh.index(wait), refresh.index("sudo -n rm -rf /var/lib/nas-test/repo"))

    def test_reconfigure_prints_failed_doctor_report_and_preserves_status(self) -> None:
        source = (ROOT / "tests/vm/reconfigure-system.sh").read_text(encoding="utf-8")
        self.assertIn("check_doctor() {", source)
        function = source.split("check_doctor() {", 1)[1].split("\n}", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            report = pathlib.Path(directory) / "doctor.json"
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    'nas-doctor() { echo \'{"status":"critical"}\'; return 2; }\n'
                    + "check_doctor() {"
                    + function
                    + '\n}\ncheck_doctor "$1"',
                    "test",
                    str(report),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn('"status":"critical"', result.stderr)
            self.assertEqual(report.read_text(), '{"status":"critical"}\n')

    def _stage(self, source: pathlib.Path, cache: pathlib.Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(QEMU), "stage-source"],
            cwd=ROOT,
            env={
                **os.environ,
                "NAS_QEMU_SOURCE_ROOT": str(source),
                "NAS_QEMU_CACHE_DIR": str(cache),
                "NAS_QEMU_STATE_DIR": str(cache / "state"),
            },
            text=True,
            capture_output=True,
            check=False,
        )

    def test_help_is_safe_and_describes_the_persistent_vm_contract(self) -> None:
        result = subprocess.run(
            ["bash", str(WRAPPER), "--help"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("persistent NixOS QEMU VM", result.stdout)
        self.assertIn("host bridge", result.stdout)
        self.assertNotIn("nix build", result.stdout)

    def test_wrapper_uses_the_existing_official_iso_lifecycle(self) -> None:
        wrapper = WRAPPER.read_text(encoding="utf-8")
        qemu = QEMU.read_text(encoding="utf-8")
        qemu_process = QEMU_PROCESS.read_text(encoding="utf-8")
        final_browser = FINAL_BROWSER.read_text(encoding="utf-8")
        installer = (ROOT / "tests" / "vm" / "install-system.sh").read_text(encoding="utf-8")
        install_expect = (ROOT / "tests" / "vm" / "install.expect").read_text(encoding="utf-8")
        guest_suite = GUEST_SUITE.read_text(encoding="utf-8")
        guest_test = GUEST_TEST.read_text(encoding="utf-8")
        first_run_browser = FIRST_RUN_BROWSER.read_text(encoding="utf-8")
        for mode in (
            "persistent-start",
            "persistent-test",
            "persistent-stop",
            "persistent-reset",
        ):
            self.assertIn(mode, qemu)
        self.assertIn('exec "$ROOT/scripts/qemu-test.sh" persistent-test', wrapper)
        self.assertIn("tests/vm/install.expect", qemu)
        self.assertIn("nixos-install", installer)
        self.assertIn('OS_DISK_GIB="${NAS_QEMU_OS_DISK_GIB:-64}"', qemu)
        self.assertIn('BASELINE_SNAPSHOT="nas-test-clean"', qemu)
        self.assertIn("restore_persistent_baseline", qemu)
        self.assertIn("CACHE_MARKER_CONTENT=", qemu)
        self.assertIn("nas_qemu_pid_from_pidfile", qemu)
        self.assertIn('executable="${executable% (deleted)}"', qemu_process)
        self.assertIn("QEMU source path is missing", qemu)
        self.assertIn("realpath", qemu)
        self.assertIn('qemu-img snapshot -c "$BASELINE_SNAPSHOT"', qemu)
        self.assertIn('qemu-img snapshot -a "$BASELINE_SNAPSHOT"', qemu)
        self.assertIn('mount -t ext4 "$ROOT_PARTITION" "$TARGET"', installer)
        self.assertIn('fallocate -l "${NAS_INSTALL_SWAP_GIB:-8}G" "$swap_file"', installer)
        self.assertIn(
            'swapDevices = [{ device = "/swapfile"; }];',
            (ROOT / "tests" / "nixos" / "qemu-installed.nix").read_text(encoding="utf-8"),
        )
        self.assertNotIn('send -- "root\\r"', install_expect)
        self.assertIn('"user,id=net0,hostfwd=', qemu)
        self.assertIn('HOST_BIND_ADDRESS="${NAS_QEMU_HOST_BIND_ADDRESS:-127.0.0.1}"', qemu)
        self.assertIn("qemu_network_args", qemu)
        self.assertNotIn("hostfwd=tcp:$HOST_BIND_ADDRESS:$HTTP_PORT-:80", qemu)
        self.assertIn("hostfwd=tcp:$HOST_BIND_ADDRESS:$HTTPS_PORT-:443", qemu)
        self.assertNotIn("hostfwd=tcp:$HOST_BIND_ADDRESS:$COCKPIT_PORT-:9092", qemu)
        self.assertIn('HOST_BIND_ADDRESS="${NAS_QEMU_HOST_BIND_ADDRESS:-127.0.0.1}"', final_browser)
        self.assertNotIn("hostfwd=tcp:$HOST_BIND_ADDRESS:$COCKPIT_PORT-:9092", final_browser)
        self.assertNotIn("-netdev tap", qemu)
        self.assertNotIn("bridge=", qemu)
        self.assertIn("sync_source_to_guest", qemu)
        self.assertIn("selected.extend(", qemu)
        self.assertIn('policy = "git-tracked-and-worktree"', qemu)
        self.assertIn('tar --exclude=./.nas-source-selection.json -C "$source_stage" -cf - .', qemu)
        self.assertIn("git -C /var/lib/nas-test/repo config gc.auto 0", qemu)
        self.assertIn("nix develop path:/var/lib/nas-test/repo#test", qemu)
        self.assertIn('if [[ "${GITHUB_ACTIONS:-false}" == "true" ]]; then', qemu)
        self.assertIn("GITHUB_ACTIONS=$github_actions", qemu)
        self.assertIn(
            "systemctl start caddy.service authentik-worker.service authentik.service nas-cockpit-sso.service",
            qemu,
        )
        self.assertIn(
            "systemctl start nas-authentik-proxy-outpost.service || true",
            qemu,
        )
        self.assertIn(
            "until systemctl is-active --quiet nas-authentik-proxy-outpost.service",
            qemu,
        )

        self.assertIn("./scripts/preflight.sh", guest_suite)
        self.assertIn("./scripts/run-fuzz.py", guest_suite)
        self.assertIn("nas-vm-guest-test /dev/vdb", guest_suite)
        self.assertIn("args.keepass_password_file", first_run_browser)
        self.assertNotIn("args.kee_pass_password_file", first_run_browser)
        self.assertIn("def search_roots", first_run_browser)
        self.assertIn('execute_script("return arguments[0].shadowRoot", child)', first_run_browser)
        self.assertIn('origin.rstrip("/") + "/setup/"', first_run_browser)
        self.assertIn('send("#wizard-admin-password-confirm"', first_run_browser)
        self.assertIn('send("#wizard-keepass-password-confirm"', first_run_browser)
        self.assertIn('click_button("Run setup")', first_run_browser)
        self.assertIn(".pf-v6-c-alert.pf-m-danger", first_run_browser)
        self.assertIn("--host-resolver-rules=MAP nas-test.local", first_run_browser)
        self.assertNotIn("#first-start-", first_run_browser)
        self.assertIn(
            "export NAS_VM_TIMEOUT_BUDGET_FILE=/var/lib/nas-test/repo/tests/vm/timeout-budget.json",
            VM_COMMON.read_text(encoding="utf-8"),
        )
        self.assertIn("systemd-socket-activate", guest_test)
        self.assertIn("systemd-socket-proxyd", guest_test)
        self.assertIn('public_address="${NAS_BROWSER_HOST_ADDRESS:-127.0.0.1}"', guest_test)
        self.assertIn('"$activate_path" --listen "$public_address:$public_port"', guest_test)
        self.assertNotIn('"$activate_path" --accept --listen', guest_test)
        self.assertNotIn("--exit-idle-time=300s", guest_test)
        self.assertIn("wait_for_setup_reboot_e2e", qemu)
        self.assertIn("setupRebootLifecycle", qemu)
        self.assertIn("nas-vm-guest-test --setup-reboot-e2e --start'", qemu)
        self.assertLess(qemu.index("nas-vm-guest-test /dev/vdb"), qemu.index('run_setup_reboot_e2e "$ssh_key"'))

    def test_install_ready_reference_does_not_declaratively_synthesize_a_runtime_administrator(self) -> None:
        ready = (ROOT / "tests/nixos/ready.nix").read_text(encoding="utf-8")
        self.assertNotIn("users.users.admin", ready)
        self.assertNotIn("users.users.akadmin", ready)
        self.assertIn("hostPolicy.consoleRecoveryVerified = true;", ready)

    def test_unencrypted_negative_fixture_explicitly_disables_the_default_encryption_capability(self) -> None:
        fixture = (ROOT / "tests/nixos/invalid/installation-ready-unencrypted.nix").read_text(encoding="utf-8")
        self.assertIn("zfsEncryption.enable = lib.mkForce false;", fixture)
        self.assertIn("zfsEncryption.acknowledgeUnencrypted = lib.mkForce false;", fixture)

    def test_native_unencrypted_leg_checks_the_wizard_selected_dataset(self) -> None:
        fixture = (ROOT / "tests/nixos/integration.nix").read_text(encoding="utf-8")
        self.assertIn("zfs get -H -o value encryption tank/nas) = off", fixture)
        self.assertNotIn("nas.zfsEncryption.enable = pkgs.lib.mkForce false;", fixture)

    def test_first_run_uses_the_bootstrap_then_promoted_local_administrator(self) -> None:
        guest = GUEST_TEST.read_text(encoding="utf-8")
        self.assertIn('administrator="akadmin"', guest)
        self.assertIn("/var/lib/nas-setup/local-administrator.json", guest)
        self.assertIn("--create-plan", guest)
        self.assertNotIn("cat >/var/lib/nas-first-start/first-run.json", guest)
        self.assertIn("chown -R nasadmin:users /var/lib/nas-test/setup", guest)
        self.assertIn("install -d -m 0700 -o akadmin -g users /var/lib/nas-test/setup", guest)
        self.assertIn('.result.localAdministrator.username == "nasadmin"', guest)
        self.assertIn("getent passwd akadmin", guest)
        self.assertIn("one-time Authentik setup application still exists after setup", guest)
        self.assertIn("getent passwd nasadmin | cut -d: -f6", guest)
        self.assertIn("/tank/homes/nasadmin", guest)
        self.assertIn("findmnt -n -o FSTYPE -T /tank/homes/nasadmin", guest)
        self.assertIn("spawn runuser -u admin -- su - akadmin", guest)
        self.assertIn("spawn runuser -u admin -- su - nasadmin", guest)
        self.assertIn("fresh setup unexpectedly has a KeePass database", guest)
        self.assertIn("keepassxc-cli db-info --quiet", guest)
        self.assertNotIn("keepassxc-cli db-info --quiet --pw-stdin", guest)
        self.assertIn("state-bundle-signing-key", guest)
        self.assertNotIn("spawn su - akadmin", guest)
        self.assertIn(
            'wait_http "http://127.0.0.1:$AUTHENTIK_OUTPOST_PORT/outpost.goauthentik.io/ping"',
            guest,
        )
        self.assertNotIn("chown operator:users /var/lib/nas-test/setup", guest)
        self.assertIn('runuser -u "$administrator" -- env -C / HOME="$home"', guest)
        self.assertIn("--setup-reboot-e2e", (ROOT / "tests/nixos/vm-common.nix").read_text(encoding="utf-8"))

    def test_guest_administrator_commands_enter_a_mount_independent_directory(self) -> None:
        guest = GUEST_TEST.read_text(encoding="utf-8")
        encrypted_guest = ENCRYPTED_GUEST_TEST.read_text(encoding="utf-8")
        self.assertEqual(guest.count('env -C / HOME="$home"'), 2)
        self.assertEqual(guest.count("env -C / HOME=/tank/homes/nasadmin"), 1)
        self.assertEqual(encrypted_guest.count("env -C / HOME=/tank/homes/nasadmin"), 2)
        self.assertEqual(encrypted_guest.count("env -C / HOME=/home/admin"), 2)

    def test_host_cache_guest_options_fail_closed_and_keep_signature_checks(self) -> None:
        helper = ROOT / "scripts/lib/nas-qemu-cache.sh"
        with tempfile.TemporaryDirectory() as raw:
            cache = pathlib.Path(raw)
            public_key = "nas-qemu-run:" + "A" * 43 + "="
            for mode, key, mount_status, expected in (
                ("0", "invalid", 99, 0),
                ("1", public_key, 0, 0),
                ("1", "invalid", 0, 2),
                ("1", public_key, 17, 17),
                ("invalid", public_key, 0, 2),
            ):
                with self.subTest(mode=mode, key=key, mount_status=mount_status):
                    (cache / "public-key").write_text(key, encoding="utf-8")
                    result = subprocess.run(
                        [
                            "bash",
                            "-c",
                            'set -euo pipefail; source "$1"; '
                            'mount_status="$4"; '
                            'mount() { printf "mount:%s\\n" "$*"; return "$mount_status"; }; '
                            'nas_qemu_guest_cache_options "$2" "$3"; '
                            'printf "arg:%s\\n" "${NAS_QEMU_GUEST_CACHE_OPTIONS[@]}"',
                            "test",
                            str(helper),
                            mode,
                            str(cache),
                            str(mount_status),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertNotIn("require-sigs", result.stdout)
                    if mode == "0" or mode == "invalid":
                        self.assertNotIn("mount:", result.stdout)
                    if mode == "1" and expected == 0:
                        lines = result.stdout.splitlines()
                        self.assertEqual(
                            lines,
                            [
                                f"mount:-t 9p -o ro,trans=virtio,version=9p2000.L,msize=1048576 nas-nix-cache {cache}",
                                f"Using signed read-only host Nix cache at {cache}",
                                "arg:--option",
                                "arg:extra-substituters",
                                f"arg:file://{cache}",
                                "arg:--option",
                                "arg:extra-trusted-public-keys",
                                f"arg:{public_key}",
                            ],
                        )

    def test_host_cache_exports_only_realized_root_and_removes_private_key(self) -> None:
        helper = ROOT / "scripts/lib/nas-qemu-cache.sh"
        with tempfile.TemporaryDirectory() as raw:
            destination = pathlib.Path(raw)
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    """set -euo pipefail
source "$1"
mock_destination="$2"
expected_root=/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-system
nix() {
  case "$1" in
    eval)
      [[ "$#" == 4 && "$2" == --raw && "$3" == --no-write-lock-file &&
         "$4" == .#nixosConfigurations.nas-qemu.config.system.build.toplevel.outPath ]] || return 56
      printf '%s' "$expected_root"
      ;;
    copy)
      [[ "$2" == --to && "$3" == *secret-key=* && "$4" == "$expected_root" ]]
      printf 'Sig: nas-qemu-run:mock\\n' > "$mock_destination/public/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo"
      ;;
    *) return 55 ;;
  esac
}
nix-store() {
  case "$1" in
    --check-validity) [[ "$2" == "$expected_root" ]] ;;
    --generate-binary-cache-key)
      printf private > "$3"
      printf 'nas-qemu-run:%043d=' 0 > "$4"
      ;;
    *) return 55 ;;
  esac
}
nas_qemu_prepare_host_cache "$3" "$mock_destination"
""",
                    "test",
                    str(helper),
                    str(destination),
                    str(ROOT),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((destination / "public/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo").is_file())
            self.assertTrue((destination / "public/public-key").is_file())
            self.assertEqual(list(destination.glob("signing.*")), [])
            self.assertEqual(list(destination.rglob("private")), [])

    def test_package_upgrade_cache_builds_and_exports_both_selected_generations(self) -> None:
        helper = ROOT / "scripts/lib/nas-qemu-cache.sh"
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            stage = root / "stage"
            destination = root / "cache"
            (stage / "tests/vm").mkdir(parents=True)
            baseline = ROOT / "tests/vm/package-upgrade-baseline.sh"
            (stage / "tests/vm/package-upgrade-baseline.sh").write_bytes(baseline.read_bytes())
            (stage / ".nas-source-selection.json").write_text("{}", encoding="utf-8")
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    """set -euo pipefail
source "$1"
mock_destination="$2"
old=/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-old
new=/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-new
# Assertions inside nix's build command substitutions must fail explicitly.
nix() {
  case "$1" in
    build)
      [[ "$2" == --no-link && "$3" == --print-out-paths && "$4" == --no-write-lock-file ]] || return 1
      if [[ "$5" == --override-input ]]; then
        [[ "$6" == nixpkgs && "$7" == "github:NixOS/nixpkgs/$OLDER_NIXPKGS_REV" ]] || return 1
        [[ "$8" == "path:$stage#nixosConfigurations.$PACKAGE_UPGRADE_FLAKE.config.system.build.toplevel" ]] || return 1
        printf '%s' "$old"
      else
        [[ "$5" == path:*/reviewed-source#nixosConfigurations."$PACKAGE_UPGRADE_FLAKE".config.system.build.toplevel ]] || return 1
        reviewed="${5#path:}"
        reviewed="${reviewed%%#*}"
        [[ -f "$reviewed/tests/vm/package-upgrade-baseline.sh" ]] || return 1
        [[ ! -e "$reviewed/.nas-source-selection.json" ]] || return 1
        printf '%s' "$new"
      fi
      ;;
    copy)
      [[ "$#" == 5 && "$2" == --to && "$3" == *secret-key=* && "$4" == "$old" && "$5" == "$new" ]] || return 1
      for hash in aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; do
        printf 'Sig: nas-qemu-run:mock\\n' > "$mock_destination/public/$hash.narinfo"
      done
      ;;
    *) return 55 ;;
  esac
}
nix-store() {
  case "$1" in
    --check-validity) [[ "$2" == "$old" || "$2" == "$new" ]] ;;
    --generate-binary-cache-key)
      printf private > "$3"
      printf 'nas-qemu-run:%043d=' 0 > "$4"
      ;;
    *) return 55 ;;
  esac
}
stage="$3"
nas_qemu_prepare_host_cache "$stage" "$mock_destination" 1 "$stage"
""",
                    "test",
                    str(helper),
                    str(destination),
                    str(stage),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(list((destination / "public").glob("*.narinfo"))), 2)
            self.assertEqual(list(destination.glob("signing.*")), [])

    def test_host_cache_is_used_only_by_installer_consumers(self) -> None:
        qemu = QEMU.read_text(encoding="utf-8")
        self.assertIn("mount_tag=nas-nix-cache,security_model=none,readonly=on", qemu)
        self.assertIn("NAS_TEST_HOST_CACHE=$host_cache", qemu)
        # Every boot of the installed disk, including each setup-reboot
        # relaunch, must expose the share the reconfigure test mounts.
        relaunch = qemu[
            qemu.index("start_installed_vm() (") : qemu.index("\n)\n", qemu.index("start_installed_vm() ("))
        ]
        self.assertIn('"${host_cache_args[@]}"', relaunch)
        # The post-switch reboot runs after cleanup removed the share, so the
        # boot arguments must be dropped together with the directory.
        cleanup = qemu[qemu.index("  cleanup_vm() {") : qemu.index("\n  }\n", qemu.index("  cleanup_vm() {"))]
        self.assertIn('rm -rf -- "$NAS_QEMU_RUN_CACHE_DIR"', cleanup)
        self.assertIn("host_cache_args=()", cleanup)
        self.assertIn('NAS_QEMU_HOST_CACHE="$host_cache" expect', qemu)
        expect = (ROOT / "tests/vm/install.expect").read_text(encoding="utf-8")
        installer = (ROOT / "tests/vm/install-system.sh").read_text(encoding="utf-8")
        self.assertIn("set host_cache $env(NAS_QEMU_HOST_CACHE)", expect)
        self.assertIn("NAS_INSTALL_HOST_CACHE=$host_cache NAS_INSTALL_SSH_PUBLIC_KEY=", expect)
        self.assertIn('HOST_CACHE="${NAS_INSTALL_HOST_CACHE:-0}"', installer)
        self.assertIn('nas_qemu_guest_cache_options "$HOST_CACHE" /run/nas-qemu-cache', installer)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        jobs = yaml.load(workflow, Loader=yaml.BaseLoader)["jobs"]
        for name in ("installer", "installed-security"):
            step = next(
                step for step in jobs[name]["steps"] if "./scripts/qemu-test.sh installer" in step.get("run", "")
            )
            self.assertEqual(step["env"]["NAS_QEMU_HOST_CACHE"], "1")
        self.assertNotIn("NAS_QEMU_HOST_CACHE", yaml.dump(jobs["integration"]))
        self.assertNotIn("NAS_QEMU_HOST_CACHE", yaml.dump(jobs["prerequisites"]))

    def test_installer_qualifies_pinned_old_packages_before_current_generation(self) -> None:
        qemu = QEMU.read_text(encoding="utf-8")
        reconfigure = (ROOT / "tests/vm/reconfigure-system.sh").read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("NAS_TEST_PACKAGE_UPGRADE=$package_upgrade", qemu)
        baseline = (ROOT / "tests/vm/package-upgrade-baseline.sh").read_text(encoding="utf-8")
        self.assertIn("36f2e6c0b6b6de4e7269e8996cf2dbb9cb5a29ac", baseline)
        self.assertIn("core_package_paths()", reconfigure)
        self.assertIn('[[ "$reviewed_core" != "$older_core" ]]', reconfigure)
        self.assertIn('[[ "$reviewed_system" != "$older_system" ]]', reconfigure)
        self.assertIn('configuration="$PACKAGE_UPGRADE_FLAKE"', reconfigure)
        self.assertIn('rebuild switch --flake "path:$SOURCE#$configuration"', reconfigure)
        self.assertIn('sha256sum --check --quiet "$UPGRADE_STATE/config.sha256" >&2', reconfigure)
        self.assertIn("services/*.yaml", reconfigure)
        self.assertIn("NAS.kdbx", reconfigure)
        self.assertIn("package-upgrade-sentinel", reconfigure)
        self.assertIn("--verify-package-upgrade", reconfigure)
        self.assertIn("--verify-upgrade", qemu)
        upgrade_branch = reconfigure.split('configuration="$PACKAGE_UPGRADE_FLAKE"', 1)[1]
        upgrade_branch = upgrade_branch.split('log "Reviewed configuration dry-activate', 1)[0]
        self.assertEqual(upgrade_branch.count("rebuild switch"), 1)
        self.assertIn("exit 0", upgrade_branch)
        installer_job = yaml.load(workflow, Loader=yaml.BaseLoader)["jobs"]["installer"]
        legs = installer_job["strategy"]["matrix"]["include"]
        upgrade = next(leg for leg in legs if leg["mode"] == "package-upgrade")
        self.assertEqual(upgrade["package_upgrade"], "1")
        lifecycle = next(step for step in installer_job["steps"] if step.get("id") == "lifecycle")
        self.assertEqual(lifecycle["env"]["NAS_QEMU_PACKAGE_UPGRADE"], "${{ matrix.package_upgrade }}")
        self.assertIn("./scripts/qemu-test.sh installer", lifecycle["run"])
        self.assertIn("final-vm-evidence/installed-console.log", workflow)

    def test_upgrade_initializes_older_packages_before_mutable_application_state(self) -> None:
        installer = (ROOT / "tests/vm/install-system.sh").read_text(encoding="utf-8")
        expect = (ROOT / "tests/vm/install.expect").read_text(encoding="utf-8")
        reconfigure = (ROOT / "tests/vm/reconfigure-system.sh").read_text(encoding="utf-8")
        self.assertIn("NAS_INSTALL_PACKAGE_UPGRADE=$package_upgrade", expect)
        self.assertIn('--override-input nixpkgs "github:NixOS/nixpkgs/$OLDER_NIXPKGS_REV"', installer)
        self.assertIn("install_args+=(--override-input nixpkgs", installer)
        self.assertIn('install_args=(--flake "path:$SOURCE#$PACKAGE_UPGRADE_FLAKE")', installer)
        self.assertNotIn('rebuild switch --flake "path:$SOURCE#$configuration" --override-input', reconfigure)
        self.assertIn('fail "upgrade did not change any tested core OS package"', reconfigure)
        guest = GUEST_TEST.read_text(encoding="utf-8")
        setup_only = guest.split("# Initialize real persistent state on the older OS.", 1)[1]
        setup_only = setup_only.split("wait_oneshot_completed nas-managed-services-authentik-reconcile.service", 1)[0]
        self.assertIn('if [[ "$PACKAGE_UPGRADE" == 1 ]]; then', setup_only)
        self.assertIn("exit 0", setup_only)
        qemu = QEMU.read_text(encoding="utf-8")
        self.assertIn('if [[ "$package_upgrade" == 0 ]]; then\n    run_setup_reboot_e2e', qemu)
        self.assertIn('run_setup_reboot_e2e "$ssh_key" upgrade-baseline', qemu)
        self.assertLess(
            qemu.index('run_setup_reboot_e2e "$ssh_key" upgrade-baseline'),
            qemu.index('log "Qualifying the core OS package upgrade'),
        )
        self.assertLess(
            reconfigure.index("package-upgrade baseline must complete the first post-setup unlock"),
            reconfigure.index("sha256sum /var/lib/nas-control/services/*.yaml"),
        )

    def test_secret_adversarial_retries_temporary_operation_conflicts(self) -> None:
        adversarial = SECRET_ADVERSARIAL.read_text(encoding="utf-8")
        self.assertIn("activate_secrets_with_retry()", adversarial)
        self.assertIn('if [[ "$rc" -ne 75 ]]; then', adversarial)
        self.assertIn("sleep 1", adversarial)
        self.assertIn("/tmp/nas-secret-adversarial.out /tmp/nas-secret-adversarial.err", adversarial)
        self.assertIn(
            "/tmp/nas-secret-adversarial-recovery.out /tmp/nas-secret-adversarial-recovery.err",
            adversarial,
        )

    def test_guest_secret_transactions_relaunch_only_after_operation_lock_refusals(self) -> None:
        # Recovered sync timers fire at once and can take the operation lock
        # between an idle check and a nas-secrets launch, which exits 75.
        guest = GUEST_TEST.read_text(encoding="utf-8")
        start = guest.index('log "Secret stop/reactivation transaction"')
        lines = guest[start : guest.index('log "Final state"', start)].splitlines()
        launch = re.compile(r"run_as_admin nas-secrets (?:stop|activate)|\bactivate_(?:secrets|wrong_password)\b")
        launches = [line for line in lines if launch.search(line) and not line.lstrip().startswith("#")]
        self.assertEqual(len(launches), 6)
        for line in launches:
            self.assertRegex(line, r"^(?:! )?retry_when_operation_busy /tmp/\S+\.log ", line)

        helper = re.search(r"^retry_when_operation_busy\(\) \{\n.*?^\}\n", guest, re.MULTILINE | re.DOTALL)
        assert helper is not None
        cases = {
            "conflict-then-ok": (0, 3),
            "conflict-then-fail": (71, 2),
            "other-75": (75, 1),
            "fail": (71, 1),
            "always-conflict": (75, 3),
        }
        script = (
            "set -Eeuo pipefail\n"
            "trap 'exit 99' ERR\n"
            'TEST_TIMEOUT="$1"; mode="$2"; calls="$3"\n'
            "unset SECONDS; SECONDS=0\n"
            "wait_operation_lock_idle() { SECONDS=$((SECONDS + 1)); }\n" + helper.group(0) + "launch() {\n"
            '  local n=$(( $(cat "$calls") + 1 )); echo "$n" >"$calls"\n'
            '  case "$mode:$n" in\n'
            "    conflict-then-ok:[12]|conflict-then-fail:1|always-conflict:*)\n"
            "      echo 'Another privileged operation conflicts with nas-secrets:stop' >&2; return 75 ;;\n"
            "    other-75:*) echo 'temporary failure' >&2; return 75 ;;\n"
            "    conflict-then-ok:*) echo done ;;\n"
            "    *) echo 'injected failure' >&2; return 71 ;;\n"
            "  esac\n"
            "}\n"
            'status=0; retry_when_operation_busy "$4" launch || status=$?; exit "$status"\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for mode, (expected_status, expected_calls) in cases.items():
                with self.subTest(mode=mode):
                    calls = root / f"{mode}.calls"
                    calls.write_text("0\n", encoding="utf-8")
                    output = root / f"{mode}.log"
                    timeout = "3" if mode == "always-conflict" else "600"
                    result = subprocess.run(
                        ["bash", "-c", script, "retry-test", timeout, mode, str(calls), str(output)],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    self.assertEqual(int(calls.read_text(encoding="utf-8")), expected_calls)
                    self.assertEqual(result.stdout, output.read_text(encoding="utf-8"))

    def test_secret_adversarial_uses_the_promoted_local_administrator(self) -> None:
        adversarial = SECRET_ADVERSARIAL.read_text(encoding="utf-8")
        self.assertIn("/var/lib/nas-setup/local-administrator.json", adversarial)
        self.assertIn('cd "$administrator_home"', adversarial)
        self.assertIn('runuser -u "$administrator" -- env HOME="$administrator_home"', adversarial)
        self.assertNotIn("runuser -u admin", adversarial)
        self.assertNotIn("  authentik-bootstrap-token \\", adversarial)
        self.assertNotIn("  authentik-bootstrap-password \\", adversarial)

    def test_installed_smoke_requires_every_inventoried_command(self) -> None:
        installed = INSTALLED_ADVERSARIAL.read_text(encoding="utf-8")
        vm_common = VM_COMMON.read_text(encoding="utf-8")
        self.assertNotIn("OPTIONAL_INSTALLED_COMMANDS", installed)
        self.assertIn('raise RuntimeError(f"installed custom command is missing: {name}")', installed)
        self.assertIn('"smoke": os.environ.get("NAS_INSTALLED_FUZZ_SMOKE") == "1"', installed)
        self.assertIn("pkgs.python3", vm_common)

    def test_vm_executes_the_canonical_guest_fixture_without_rewriting(self) -> None:
        vm_common = VM_COMMON.read_text(encoding="utf-8")
        self.assertIn("guestTestSource = builtins.readFile ../vm/guest-test.sh;", vm_common)
        self.assertNotIn("guestTestRaw", vm_common)
        self.assertNotIn("builtins.replaceStrings", vm_common)

    def test_persistent_controls_are_additive_to_existing_ci_modes(self) -> None:
        qemu = QEMU.read_text(encoding="utf-8")
        self.assertIn("static) run_static", qemu)
        self.assertIn("native) run_native", qemu)
        self.assertIn("installer) run_installer", qemu)
        self.assertIn("all) run_static; run_native; run_installer", qemu)
        self.assertNotIn("nix develop .#test", qemu)

    def test_reset_and_clean_refuse_unmanaged_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp) / "cache"
            cache.mkdir()
            env = {**os.environ, "NAS_QEMU_CACHE_DIR": str(cache)}
            reset = subprocess.run(
                ["bash", str(QEMU), "persistent-reset"],
                cwd=ROOT,
                env={**env, "NAS_QEMU_STATE_DIR": str(pathlib.Path(tmp) / "outside")},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(reset.returncode, 0)
            self.assertIn("state path must be below", reset.stderr)
            clean = subprocess.run(
                ["bash", str(QEMU), "clean"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(clean.returncode, 0)
            self.assertTrue(cache.exists())
            self.assertIn("unrecognized QEMU cache", clean.stderr)

    def test_refused_disposable_run_does_not_stop_the_live_persistent_vm(self) -> None:
        payload = b"payload\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cache = root / "cache"
            state = cache / "state"
            state.mkdir(parents=True)
            (cache / ".nas-qemu-cache").write_text("nixos-nas-qemu-cache-v1\n", encoding="utf-8")
            source = root / "source"
            source.mkdir()
            (source / "payload.txt").write_bytes(payload)
            (source / "MANIFEST.sha256").write_text(
                f"{hashlib.sha256(payload).hexdigest()}  payload.txt\n", encoding="utf-8"
            )
            bin_dir = root / "bin"
            bin_dir.mkdir()
            # The pidfile guard identifies a live VM by /proc/<pid>/exe, so the
            # stand-in process must be a real ELF executable with that basename.
            # Copying sys.executable is not sufficient on NixOS (it is a wrapper
            # that re-execs a store path), and copying a coreutils binary does
            # not work either (coreutils is a multicall binary that dispatches on
            # argv[0]). Bash is a plain ELF and accepts -c, so it stays alive.
            fake_qemu = bin_dir / "qemu-system-x86_64"
            bash_bin = shutil.which("bash")
            assert bash_bin is not None, "host tool unavailable: bash"
            shutil.copyfile(bash_bin, fake_qemu)
            fake_qemu.chmod(0o755)
            for tool in ("curl", "realpath", "readlink", "qemu-img", "expect", "bsdtar", "ssh", "ssh-keygen", "tar"):
                if shutil.which(tool) is None:
                    stub = bin_dir / tool
                    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    stub.chmod(0o755)
            pidfile = state / "qemu.pid"
            # A simple `bash -c 'sleep 120'` would exec sleep in place, so the
            # process image would no longer be our qemu-named binary. A loop that
            # spawns sleep would also leave an orphaned child behind when the
            # test terminates bash, which the unit runner reports as a leaked
            # descendant. A blocking builtin `read` keeps bash as the only
            # process and needs no children.
            vm = subprocess.Popen([str(fake_qemu), "-c", "read -r -t 600 _ </dev/zero"])
            try:
                pidfile.write_text(f"{vm.pid}\n", encoding="utf-8")
                # BASH_XTRACEFD keeps the trace separate from the refusal message.
                env = {
                    **os.environ,
                    "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                    "NAS_QEMU_CACHE_DIR": str(cache),
                    "NAS_QEMU_STATE_DIR": str(state),
                    "NAS_QEMU_SOURCE_ROOT": str(source),
                    "NAS_QEMU_OUTER_TIMEOUT_ACTIVE": "1",
                }
                result = subprocess.run(
                    ["bash", "-x", str(QEMU), "installer"],
                    cwd=ROOT,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=300,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("refusing to start a disposable VM", result.stderr)
                self.assertNotIn("nas_qemu_stop_pidfile", result.stderr)
                self.assertEqual(vm.poll(), None, "refused run stopped the live VM")
                self.assertTrue(pidfile.exists(), "refused run removed the live pidfile")
            finally:
                vm.terminate()
                try:
                    vm.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait(timeout=30)

    def test_source_stage_fails_on_a_manifest_entry_missing_from_the_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "source"
            cache = pathlib.Path(tmp) / "cache"
            state = cache / "state"
            source.mkdir()
            (source / "MANIFEST.sha256").write_text(
                "0000000000000000000000000000000000000000000000000000000000000000  missing.txt\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["bash", str(QEMU), "stage-source"],
                cwd=ROOT,
                env={
                    **os.environ,
                    "NAS_QEMU_SOURCE_ROOT": str(source),
                    "NAS_QEMU_CACHE_DIR": str(cache),
                    "NAS_QEMU_STATE_DIR": str(state),
                },
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("QEMU source path is missing", result.stderr)
            self.assertFalse(list((state).glob(".reviewed-source.*")))

    def test_source_stage_fails_on_a_manifest_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "source"
            source.mkdir()
            (source / "payload.txt").write_text("actual\n", encoding="utf-8")
            (source / "MANIFEST.sha256").write_text(
                "0" * 64 + "  payload.txt\n",
                encoding="utf-8",
            )
            result = self._stage(source, pathlib.Path(tmp) / "cache")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest digest mismatch", result.stderr)

    def test_source_stage_does_not_skip_a_missing_ignored_manifest_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "source"
            cache = pathlib.Path(tmp) / "cache"
            source.mkdir()
            (source / "MANIFEST.sha256").write_text(
                "0000000000000000000000000000000000000000000000000000000000000000  node_modules/missing.js\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["bash", str(QEMU), "stage-source"],
                cwd=ROOT,
                env={
                    **os.environ,
                    "NAS_QEMU_SOURCE_ROOT": str(source),
                    "NAS_QEMU_CACHE_DIR": str(cache),
                    "NAS_QEMU_STATE_DIR": str(cache / "state"),
                },
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("QEMU source path is missing", result.stderr)

    def test_source_stage_rejects_traversal_and_incomplete_archives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            traversal = root / "traversal"
            traversal.mkdir()
            (traversal / "MANIFEST.sha256").write_text("0" * 64 + "  ../outside.txt\n", encoding="utf-8")
            result = self._stage(traversal, root / "traversal-cache")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid QEMU source path", result.stderr)

            incomplete = root / "incomplete"
            incomplete.mkdir()
            result = self._stage(incomplete, root / "incomplete-cache")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires MANIFEST.sha256", result.stderr)

    def test_source_stage_rejects_broken_symlinks_and_special_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            broken = root / "broken"
            broken.mkdir()
            (broken / "MANIFEST.sha256").write_text("0" * 64 + "  broken\n", encoding="utf-8")
            (broken / "broken").symlink_to("missing-target")
            result = self._stage(broken, root / "broken-cache")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("contains a symlink", result.stderr)

            special = root / "special"
            special.mkdir()
            (special / "MANIFEST.sha256").write_text("0" * 64 + "  fifo\n", encoding="utf-8")
            os.mkfifo(special / "fifo")
            result = self._stage(special, root / "special-cache")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("non-regular object", result.stderr)

    def test_source_stage_includes_untracked_worktree_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "source"
            cache = pathlib.Path(tmp) / "cache"
            source.mkdir()
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.name", "VM test"], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.email", "vm-test@example.invalid"], check=True)
            (source / "tracked.txt").write_text("tracked\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(source), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(source), "commit", "-qm", "tracked"], check=True)
            (source / "untracked.txt").write_text("untracked\n", encoding="utf-8")
            result = self._stage(source, cache)
            self.assertEqual(result.returncode, 0, result.stderr)
            staged = cache / "state" / "reviewed-source"
            self.assertEqual((staged / "tracked.txt").read_text(encoding="utf-8"), "tracked\n")
            self.assertEqual((staged / "untracked.txt").read_text(encoding="utf-8"), "untracked\n")


if __name__ == "__main__":
    unittest.main()


class QemuSourceStagingTests(unittest.TestCase):
    """The source stager must ignore a nix build link but reject real symlinks."""

    def stager(self, root: pathlib.Path, stage: pathlib.Path):
        text = QEMU.read_text(encoding="utf-8")
        script = text.split("<<'PYSTAGE'", 1)[1].split("\nPYSTAGE\n", 1)[0]
        fixture_dir = pathlib.Path(tempfile.mkdtemp(prefix="nas-stage-fixture-"))
        self.addCleanup(shutil.rmtree, fixture_dir, True)
        python = fixture_dir / "stage.py"
        python.write_text(script, encoding="utf-8")
        return subprocess.run(
            ["python3", str(python), str(root), str(stage)],
            text=True,
            capture_output=True,
            check=False,
        )

    def fixture(self, root: pathlib.Path) -> None:
        payload = root / "payload.txt"
        payload.write_text("payload\n", encoding="utf-8")
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        (root / "MANIFEST.sha256").write_text(f"{digest}  payload.txt\n", encoding="utf-8")
        (root / "result").symlink_to("/nix/store/not-a-real-system")

    def test_toplevel_nix_result_link_is_ignored(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw) / "root"
            stage = pathlib.Path(raw) / "stage"
            root.mkdir()
            stage.mkdir()
            self.fixture(root)
            result = self.stager(root, stage)
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            self.assertEqual("payload\n", (stage / "payload.txt").read_text(encoding="utf-8"))
            self.assertFalse((stage / "result").exists())

    def test_other_source_symlinks_are_still_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw) / "root"
            stage = pathlib.Path(raw) / "stage"
            root.mkdir()
            stage.mkdir()
            self.fixture(root)
            (root / "payload-link").symlink_to(root / "payload.txt")
            result = self.stager(root, stage)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("QEMU source contains a symlink", result.stderr)
