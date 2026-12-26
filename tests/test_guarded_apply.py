from __future__ import annotations

import pathlib
import fcntl
import json
import os
import re
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests import v2_guard_native as guarded  # noqa: E402


def _idle_systemctl(root: pathlib.Path, log: pathlib.Path) -> pathlib.Path:
    ctl = root / "systemctl"
    ctl.write_text(
        "#!/bin/sh\nset -eu\n"
        f'printf "%s\\n" "$*" >> {log}\n'
        'if [ "$1" = "is-active" ]; then exit 3; fi\n'
        'if [ "$1" = "is-failed" ]; then exit 1; fi\n'
        'if [ "$1" = "show" ]; then printf "LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nResult=\\n"; exit 0; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    ctl.chmod(ctl.stat().st_mode | stat.S_IXUSR)
    return ctl


def _systemd_run(root: pathlib.Path, log: pathlib.Path) -> pathlib.Path:
    run = root / "systemd-run"
    run.write_text(
        f'#!/bin/sh\nset -eu\nprintf "systemd-run:%s\\n" "$*" >> {log}\nexit 0\n',
        encoding="utf-8",
    )
    run.chmod(run.stat().st_mode | stat.S_IXUSR)
    return run


class GuardedApplyTests(unittest.TestCase):
    def test_immediate_recovery_reaches_guard_with_missing_or_invalid_budget(self) -> None:
        source = (ROOT / "modules/nas/config/managed-services-transactions.nix").read_text()
        match = re.search(
            r'pkgs\.writeShellScript\s+"nas-v2-rollback-with-guard"\s*\'\'(.*?)^\s*\'\';',
            source,
            re.DOTALL | re.MULTILINE,
        )
        if match is None:
            self.fail("production rollback handler script was not found")
        for content, expected in (
            (None, 600),
            ("", 600),
            ('{"transactionSeconds":', 600),
            ('{"transactionSeconds":"bad"}', 600),
            ('{"transactionSeconds":1800}', 1830),
        ):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                marker = root / "current"
                marker.write_text("old-guard")
                packet = root / "budget.json"
                if content is not None:
                    packet.write_text(content)
                captured = root / "argv.json"
                observer = root / "guard.py"
                observer.write_text(
                    f"#!{sys.executable}\n"
                    f"import json,pathlib,sys;pathlib.Path({str(captured)!r}).write_text(json.dumps(sys.argv[1:]))"
                )
                observer.chmod(0o700)
                script = match.group(1).replace("''${", "$" + "{")
                values = {
                    "${lib.escapeShellArg guardCurrentFile}": shlex.quote(str(marker)),
                    "${lib.escapeShellArg budgetFile}": shlex.quote(str(packet)),
                    "${lib.escapeShellArg guardStateDir}": shlex.quote(str(root)),
                    "${lib.escapeShellArg newerEditFile}": shlex.quote(str(root / "newer-edit")),
                    '${lib.escapeShellArg "${pkgs.systemd}/bin/systemctl"}': "/systemctl",
                    "${nasInternal.nasV2}/bin/nas-v2 guard": shlex.quote(str(observer)),
                    "${pkgs.systemd}/bin/systemctl show": "state() { echo activating; }; state",
                    "${pkgs.systemd}/bin/systemctl is-active": "false",
                    "${rollbackToApplied}": "/rollback",
                    "${clearGuardCurrent}": "true",
                }
                for package, tool in (
                    ("coreutils", "cat"),
                    ("coreutils", "touch"),
                    ("util-linux", "flock"),
                    ("jq", "jq"),
                ):
                    values[f"${{pkgs.{package}}}/bin/{tool}"] = shlex.quote(shutil.which(tool) or tool)
                for key, value in values.items():
                    script = script.replace(key, value)
                self.assertNotRegex(script, r"\$\{(?!MONITOR_INVOCATION_ID)")
                subprocess.run(["bash", "-c", script], check=True, timeout=5)
                arguments = json.loads(captured.read_text())
                self.assertEqual(arguments[arguments.index("--rollback-timeout") + 1], str(expected))
                self.assertIn("fired", arguments)
                self.assertIn("--recovery-hook", arguments)
                self.assertTrue((root / "newer-edit").exists())
                # A later apply has armed its own guard before this hook runs.
                captured.unlink()
                late = {**os.environ, "MONITOR_INVOCATION_ID": "a" * 32}
                subprocess.run(["bash", "-c", script], check=True, timeout=5, env=late)
                self.assertFalse(captured.exists())
                marker.write_text("nas-v2-apply-rollback-" + "a" * 12)
                subprocess.run(["bash", "-c", script], check=True, timeout=5, env=late)
                self.assertTrue(captured.exists())

    def test_only_the_recovery_hook_claims_without_an_armed_record(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            unit = "nas-test-rollback"
            state_dir = root / "state"
            record = state_dir / f"{unit}.json"
            log = root / "log"
            timer = root / "timer.json"
            idle = _idle_systemctl(root, log)
            runner = root / "systemd-run"
            runner.write_text(
                f"#!{sys.executable}\n"
                f"import json,pathlib,sys;pathlib.Path({str(timer)!r}).write_text(json.dumps(sys.argv[1:]))"
            )
            runner.chmod(0o700)
            rollback = self.executable(root / "rollback", f"grep -q 'rollbackTimeoutSeconds.*1830' {record}\n")
            guarded.arm(
                [str(rollback)],
                timeout_seconds=1800,
                unit=unit,
                systemd_run=str(runner),
                systemctl=str(idle),
                state_dir=state_dir,
            )
            argv = json.loads(timer.read_text())
            timer_command = argv[argv.index("--") + 1 :]
            record.unlink()
            with self.assertRaisesRegex(guarded.GuardedApplyError, "not armed"):
                guarded.invoke(timer_command[2:])
            self.assertFalse(record.exists())
            hooked = timer_command[2:]
            hooked.insert(hooked.index("fired") + 1, "--recovery-hook")
            result = guarded.invoke(hooked)
            self.assertEqual(result["state"], guarded.COMPLETED)
            self.assertEqual(json.loads(record.read_text())["rollbackTimeoutSeconds"], 1830)

    def test_recovery_supervision_covers_the_armed_transaction_budget(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "state"
            unit = "nas-test-rollback"
            record = state_dir / f"{unit}.json"
            idle = _idle_systemctl(root, root / "log")
            runner = _systemd_run(root, root / "log")
            rollback = self.executable(root / "rollback", f"grep -q 'rollbackTimeoutSeconds.*1830' {record}\n")
            guarded.arm(
                [str(rollback)],
                timeout_seconds=1800,
                unit=unit,
                systemd_run=str(runner),
                systemctl=str(idle),
                state_dir=state_dir,
            )
            result = guarded.fired([str(rollback)], unit=unit, state_dir=state_dir)
            self.assertEqual(result["state"], guarded.COMPLETED)

    def test_old_recovery_cannot_remove_a_newer_guard_marker(self) -> None:
        source = (ROOT / "modules/nas/config/managed-services-transactions.nix").read_text()
        match = re.search(
            r"pkgs\.writeShellScript\s+\"nas-v2-clear-current-guard\"\s*''(.*?)^\s*'';",
            source,
            re.DOTALL | re.MULTILINE,
        )
        if match is None:
            self.fail("production guard-marker cleanup script was not found")
        script = match.group(1)
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            marker = root / "current"
            marker.write_text("old-guard")
            script = script.replace("${lib.escapeShellArg guardCurrentFile}", shlex.quote(str(marker)))
            flock = shlex.quote(shutil.which("flock") or "flock")
            observer = self.executable(
                root / "observed-flock",
                f"if {flock} -xn 9; then exit 77; fi\nprintf 'contended\\n'\nexec {flock} -x 9\n",
            )
            script = script.replace("${pkgs.util-linux}/bin/flock", shlex.quote(str(observer)))
            for tool in ("cat", "rm"):
                script = script.replace(f"${{pkgs.coreutils}}/bin/{tool}", shlex.quote(shutil.which(tool) or tool))
            with pathlib.Path(str(marker) + ".lock").open("w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with subprocess.Popen(
                    ["bash", "-c", script, "clear-guard", "old-guard"], stdout=subprocess.PIPE, text=True
                ) as cleanup:
                    try:
                        assert cleanup.stdout
                        self.assertTrue(
                            select.select([cleanup.stdout], [], [], 5)[0], "cleanup never attempted the lock"
                        )
                        self.assertEqual(cleanup.stdout.readline(), "contended\n")
                        self.assertIsNone(cleanup.poll())
                        marker.write_text("new-guard")
                    finally:
                        fcntl.flock(lock, fcntl.LOCK_UN)
                    self.assertEqual(cleanup.wait(timeout=5), 0)
            self.assertEqual(marker.read_text(), "new-guard")
            script = script.replace(shlex.quote(str(observer)), flock)
            self.assertNotIn("${", script)
            subprocess.run(["bash", "-c", script, "clear-guard", "new-guard"], check=True, timeout=5)
            self.assertFalse(marker.exists())

    def executable(self, path: pathlib.Path, body: str) -> pathlib.Path:
        path.write_text("#!/bin/sh\nset -eu\n" + body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_nix_failure_handler_invocation_parses_unit_as_global_option(self) -> None:
        source = (ROOT / "modules/nas/config/managed-services-transactions.nix").read_text(encoding="utf-8")
        handler = source.split('pkgs.writeShellScript "nas-v2-rollback-with-guard"', 1)[1].split("guardUnitShell", 1)[0]
        match = re.search(
            r"nas-v2 guard\s+\\\n(?P<arguments>.*?)\s+--\s+\$\{rollbackToApplied\}",
            handler,
            re.DOTALL,
        )
        if match is None:
            self.fail("rollback handler must invoke nas-v2 guard")
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            rendered = match.group("arguments").replace("\\\n", " ")
            rendered = rendered.replace("${lib.escapeShellArg guardStateDir}", shlex.quote(str(root)))
            rendered = rendered.replace(
                '${lib.escapeShellArg "${pkgs.systemd}/bin/systemctl"}', "/run/current-system/sw/bin/systemctl"
            )
            rendered = rendered.replace('"$guard_unit"', "nas-test-rollback").replace('"$recovery_timeout"', "1830")
            result = guarded.invoke(shlex.split(rendered) + ["--", "/bin/true"])
            self.assertEqual(result["state"], guarded.COMPLETED)
            record = json.loads((root / "nas-test-rollback.json").read_text())
            self.assertEqual(record["rollbackTimeoutSeconds"], 1830)

    def test_arm_uses_real_systemd_run_with_transient_timer(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            log = root / "log"
            state_dir = root / "guard-state"
            systemctl = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)

            result = guarded.arm(
                ["/nix/store/rollback", "--restore"],
                timeout_seconds=45,
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(systemctl),
                state_dir=str(state_dir),
            )

            self.assertTrue(result["armed"])
            self.assertEqual(result["state"], "armed")
            text = log.read_text(encoding="utf-8")
            self.assertIn("--unit=nas-test-rollback --on-active=45s", text)
            self.assertIn("--timer-property=AccuracySec=1s", text)
            self.assertIn("fired", text)
            self.assertIn("/nix/store/rollback --restore", text)
            self.assertNotIn("systemctl:run ", text)
            status = guarded.status(unit="nas-test-rollback", systemctl=str(systemctl), state_dir=str(state_dir))
            self.assertEqual(status["state"], "armed")

    def test_never_fired_cancellation_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            log = root / "log"
            state_dir = root / "guard-state"
            systemctl = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            guarded.arm(
                ["/nix/store/rollback"],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(systemctl),
                state_dir=str(state_dir),
            )
            result = guarded.cancel(unit="nas-test-rollback", systemctl=str(systemctl), state_dir=str(state_dir))
            self.assertFalse(result["armed"])
            self.assertEqual(result["state"], "cancelled")
            text = log.read_text(encoding="utf-8")
            self.assertIn("stop nas-test-rollback.timer", text)
            self.assertNotIn("reset-failed", text)

    def test_cancel_without_durable_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            log = root / "log"
            state_dir = root / "guard-state"
            systemctl = _idle_systemctl(root, log)
            with self.assertRaisesRegex(guarded.GuardedApplyError, "no durable guard state"):
                guarded.cancel(unit="nas-test-rollback", systemctl=str(systemctl), state_dir=str(state_dir))

    def test_cancel_refuses_active_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            log = root / "log"
            state_dir = root / "guard-state"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            guarded.arm(
                ["/nix/store/rollback"],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            active = self.executable(
                root / "systemctl-active",
                f'printf "%s\\n" "$*" >> {log}\nif [ "$1" = "is-active" ]; then exit 0; fi\n'
                'if [ "$1" = "is-failed" ]; then exit 1; fi\n'
                'if [ "$1" = "show" ]; then printf "LoadState=loaded\\nActiveState=activating\\nSubState=start\\nResult=\\n"; exit 0; fi\n'
                "exit 0\n",
            )
            with self.assertRaisesRegex(guarded.GuardedApplyError, "already (started|claimed|running)"):
                guarded.cancel(unit="nas-test-rollback", systemctl=str(active), state_dir=str(state_dir))
            status = guarded.status(unit="nas-test-rollback", systemctl=str(active), state_dir=str(state_dir))
            self.assertEqual(status["state"], "armed")

    def test_cancel_refuses_failed_rollback_and_preserves_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "guard-state"
            log = root / "log"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            rollback = self.executable(root / "rollback-fail", "exit 3\n")
            guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            outcome = guarded.fired(
                [str(rollback)],
                unit="nas-test-rollback",
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            self.assertEqual(outcome["state"], "failed")
            failed_ctl = self.executable(
                root / "systemctl-failed",
                f'printf "%s\\n" "$*" >> {log}\nif [ "$1" = "is-active" ]; then exit 3; fi\n'
                'if [ "$1" = "is-failed" ]; then exit 0; fi\n'
                'if [ "$1" = "show" ]; then printf "LoadState=loaded\\nActiveState=failed\\nSubState=failed\\nResult=exit-code\\n"; exit 0; fi\n'
                "exit 0\n",
            )
            with self.assertRaisesRegex(guarded.GuardedApplyError, "already failed"):
                guarded.cancel(unit="nas-test-rollback", systemctl=str(failed_ctl), state_dir=str(state_dir))
            text = log.read_text(encoding="utf-8")
            self.assertNotIn("reset-failed", text)
            status = guarded.status(unit="nas-test-rollback", systemctl=str(failed_ctl), state_dir=str(state_dir))
            self.assertEqual(status["state"], "failed")
            self.assertIn("exitCode", status)

    def test_cancel_refuses_completed_and_collected_with_distinct_outcomes(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "guard-state"
            log = root / "log"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            rollback = self.executable(root / "rollback-ok", "exit 0\n")
            guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            outcome = guarded.fired(
                [str(rollback)],
                unit="nas-test-rollback",
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            self.assertEqual(outcome["state"], "completed")
            completed_ctl = self.executable(
                root / "systemctl-done",
                f'printf "%s\\n" "$*" >> {log}\nif [ "$1" = "is-active" ]; then exit 3; fi\n'
                'if [ "$1" = "is-failed" ]; then exit 1; fi\n'
                'if [ "$1" = "show" ]; then printf "LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nResult=success\\n"; exit 0; fi\n'
                "exit 0\n",
            )
            with self.assertRaisesRegex(guarded.GuardedApplyError, "already completed"):
                guarded.cancel(unit="nas-test-rollback", systemctl=str(completed_ctl), state_dir=str(state_dir))
            collected = guarded.collect(unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
            self.assertEqual(collected["state"], "collected")
            with self.assertRaisesRegex(guarded.GuardedApplyError, "already collected"):
                guarded.cancel(unit="nas-test-rollback", systemctl=str(completed_ctl), state_dir=str(state_dir))

    def test_new_arm_never_erases_unresolved_failure(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "guard-state"
            log = root / "log"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            rollback = self.executable(root / "rollback-fail", "exit 3\n")
            guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            guarded.fired([str(rollback)], unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
            with self.assertRaisesRegex(guarded.GuardedApplyError, "unresolved|already failed"):
                guarded.arm(
                    [str(rollback)],
                    unit="nas-test-rollback",
                    systemd_run=str(systemd_run),
                    systemctl=str(idle),
                    state_dir=str(state_dir),
                )
            text = log.read_text(encoding="utf-8")
            self.assertNotIn("reset-failed", text)
            status = guarded.status(unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
            self.assertEqual(status["state"], "failed")
            guarded.collect(unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
            second = guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            self.assertEqual(second["state"], "armed")

    def test_cancel_wins_race_aborts_fired_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "guard-state"
            log = root / "log"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            marker = root / "rollback-ran"
            rollback = self.executable(root / "rollback-marker", f"touch {marker}\nexit 0\n")
            guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            guarded.cancel(unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
            outcome = guarded.fired(
                [str(rollback)],
                unit="nas-test-rollback",
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            self.assertEqual(outcome["state"], "cancelled")
            self.assertFalse(marker.exists())

    def test_fired_wins_race_blocks_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "guard-state"
            log = root / "log"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            rollback = self.executable(root / "rollback-ok", "exit 0\n")
            guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            fired_result = guarded.fired(
                [str(rollback)],
                unit="nas-test-rollback",
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            self.assertEqual(fired_result["state"], "completed")
            done_ctl = self.executable(
                root / "systemctl-done",
                f'printf "%s\\n" "$*" >> {log}\nif [ "$1" = "is-active" ]; then exit 3; fi\n'
                'if [ "$1" = "is-failed" ]; then exit 1; fi\n'
                'if [ "$1" = "show" ]; then printf "LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nResult=success\\n"; exit 0; fi\n'
                "exit 0\n",
            )
            with self.assertRaisesRegex(guarded.GuardedApplyError, "already completed"):
                guarded.cancel(unit="nas-test-rollback", systemctl=str(done_ctl), state_dir=str(state_dir))

    def test_injected_concurrent_race_resolves_to_exactly_one_winner(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            state_dir = root / "guard-state"
            log = root / "log"
            idle = _idle_systemctl(root, log)
            systemd_run = _systemd_run(root, log)
            marker = root / "rollback-ran"
            rollback = self.executable(root / "rollback-slow", f"sleep 0.2\ntouch {marker}\nexit 0\n")
            guarded.arm(
                [str(rollback)],
                unit="nas-test-rollback",
                systemd_run=str(systemd_run),
                systemctl=str(idle),
                state_dir=str(state_dir),
            )
            barrier = threading.Barrier(2)
            results: dict[str, str] = {}

            def do_cancel() -> None:
                barrier.wait(timeout=10)
                try:
                    guarded.cancel(unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
                    results["cancel"] = "ok"
                except Exception as exc:  # noqa: BLE001
                    results["cancel"] = f"error:{exc}"

            def do_fired() -> None:
                barrier.wait(timeout=10)
                try:
                    outcome = guarded.fired(
                        [str(rollback)], unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir)
                    )
                    results["fired"] = outcome["state"]
                except Exception as exc:  # noqa: BLE001
                    results["fired"] = f"error:{exc}"

            first = threading.Thread(target=do_cancel)
            second = threading.Thread(target=do_fired)
            first.start()
            second.start()
            first.join(timeout=30)
            second.join(timeout=30)
            self.assertFalse(first.is_alive())
            self.assertFalse(second.is_alive())
            self.assertIn("cancel", results)
            self.assertIn("fired", results)
            if results["cancel"] == "ok":
                self.assertEqual(results["fired"], "cancelled")
                self.assertFalse(marker.exists())
            else:
                self.assertIn("already", results["cancel"])
                self.assertEqual(results["fired"], "completed")
                self.assertTrue(marker.exists())
            status = guarded.status(unit="nas-test-rollback", systemctl=str(idle), state_dir=str(state_dir))
            self.assertIn(status["state"], ("cancelled", "claimed", "completed", "failed"))
            if results["cancel"] == "ok":
                self.assertEqual(status["state"], "cancelled")
                self.assertFalse(marker.exists())
            else:
                self.assertIn("already", results["cancel"])
                self.assertIn(status["state"], ("completed", "claimed", "failed"))
                self.assertTrue(marker.exists())

    def test_rejects_empty_rollback_command(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            state_dir = pathlib.Path(raw) / "guard-state"
            with self.assertRaisesRegex(guarded.GuardedApplyError, "must not be empty"):
                guarded.arm([], unit="nas-test-rollback", state_dir=str(state_dir))


if __name__ == "__main__":
    unittest.main()
