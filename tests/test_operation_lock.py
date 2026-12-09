from __future__ import annotations

import json
import io
import contextlib
import os
import pathlib
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_operation_lock as locks  # noqa: E402
from tests.go_binaries import binary  # noqa: E402


class OperationLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name) / "operations"
        self.env = mock.patch.dict(os.environ, {"NAS_STATE_ALLOW_UNPRIVILEGED": "1"}, clear=False)
        self.env.start()
        self.root_patch = mock.patch.object(locks, "OPERATION_ROOT", self.root)
        self.root_patch.start()
        os.environ.pop(locks.COORDINATION_TOKEN_ENV, None)

    def tearDown(self) -> None:
        os.environ.pop(locks.COORDINATION_TOKEN_ENV, None)
        self.root_patch.stop()
        self.env.stop()
        self.tmp.cleanup()

    def test_acquire_uses_one_kernel_lock_and_publishes_metadata(self) -> None:
        with locks.acquire_operation("backup", ("storage",)) as operation:
            self.assertEqual(operation.classes, ("storage",))
            self.assertRegex(operation.coordination_token, r"^[0-9a-f]{32}$")
            metadata = json.loads((self.root / locks.LOCK_PATH_NAME).read_text(encoding="utf-8"))
            self.assertEqual(metadata["token"], operation.coordination_token)
            self.assertEqual(metadata["action"], "backup")
            self.assertEqual(metadata["classes"], ["storage"])
            state = locks.operation_state()
            self.assertEqual(state["busyClasses"], ["storage"])
            self.assertEqual(state["reservations"], [])
            self.assertEqual(state["snapshotSemantics"], "advisory-single-kernel-flock")
        self.assertEqual((self.root / locks.LOCK_PATH_NAME).read_text(encoding="utf-8"), "")
        self.assertEqual(locks.operation_state()["busyClasses"], [])

    def test_disjoint_mutation_classes_still_serialize(self) -> None:
        with locks.acquire_operation("backup", ("storage",)):
            token = os.environ.pop(locks.COORDINATION_TOKEN_ENV)
            try:
                with self.assertRaises(locks.OperationBusyError):
                    with locks.acquire_operation("identity", ("identity",)):
                        pass
            finally:
                os.environ[locks.COORDINATION_TOKEN_ENV] = token

    def test_nested_child_validation_uses_live_token_and_class_coverage(self) -> None:
        with locks.acquire_operation("outer", ("identity", "runtime")) as outer:
            token = outer.coordination_token
            locks.validate_coordination_token(token, ("identity",))
            with locks.acquire_operation("nested", ("runtime",)) as nested:
                self.assertEqual(nested.coordination_token, token)
            with self.assertRaisesRegex(locks.OperationBusyError, "does not cover"):
                locks.validate_coordination_token(token, ("storage",))
        with self.assertRaises(locks.OperationBusyError):
            locks.validate_coordination_token(token, ("identity",))

    def test_appliance_class_covers_nested_classes_without_expanding_lock_files(self) -> None:
        with locks.acquire_operation("first-start", ("appliance",)) as operation:
            self.assertEqual(operation.classes, ("appliance",))
            self.assertEqual(locks.operation_state()["busyClasses"], ["appliance"])
            locks.validate_coordination_token(operation.coordination_token, ("storage", "identity"))
        self.assertEqual(sorted(self.root.glob("*.lock")), [self.root / locks.LOCK_PATH_NAME])

    def test_deeply_nested_metadata_is_treated_as_absent_instead_of_crashing(self) -> None:
        depth = 200_000
        payload = "[" * depth + "0" + "]" * depth
        handle = mock.Mock()
        handle.read.return_value = payload
        self.assertIsNone(locks._read_metadata(handle))

    def test_invalid_utf8_metadata_is_treated_as_absent_instead_of_crashing(self) -> None:
        handle = mock.Mock()
        # A text handle raises UnicodeDecodeError for non-UTF-8 lock contents.
        handle.read.side_effect = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        self.assertIsNone(locks._read_metadata(handle))

    def test_reservation_is_only_an_admission_check(self) -> None:
        reservation = locks.reserve_operation("first-start", ("storage",), ttl_seconds=60)
        self.assertEqual(reservation.classes, ("storage",))
        self.assertRegex(reservation.token, r"^[0-9a-f]{32}$")
        self.assertEqual(sorted(self.root.glob("*.lock")), [self.root / locks.LOCK_PATH_NAME])
        locks.cancel_reservation(reservation.token)

    def test_exception_releases_global_lock(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "boom"):
            with locks.acquire_operation("update", ("update", "runtime")):
                raise RuntimeError("boom")
        self.assertEqual(locks.operation_state()["busyClasses"], [])
        with locks.acquire_operation("after", ("storage",)):
            pass

    def test_unknown_class_and_bad_token_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            with locks.acquire_operation("bad", ("not-a-class",)):
                pass
        with self.assertRaisesRegex(locks.OperationBusyError, "malformed"):
            locks.validate_coordination_token("../../bad", ("storage",))
        with self.assertRaises(ValueError):
            locks.cancel_reservation("bad")

    def test_cli_nested_validation_and_command_execution(self) -> None:
        with locks.acquire_operation("outer", ("state",)):
            self.assertEqual(locks.main(["--class", "state", "--validate-current"]), 0)
            with mock.patch("nas_operation_lock.subprocess.run") as run:
                run.return_value.returncode = 7
                result = locks.main(["--action", "nested", "--class", "state", "--", "/bin/false"])
                self.assertEqual(result, 7)
                run.assert_called_once()

    def test_cli_retains_lock_until_terminated_child_exits(self) -> None:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            for before_launch in (True, False):
                with (
                    self.subTest(signum=signum, before_launch=before_launch),
                    mock.patch.object(locks.signal, "signal", return_value=signal.SIG_DFL) as install_handler,
                    mock.patch.object(locks.subprocess, "Popen") as popen,
                ):
                    child = popen.return_value

                    def deliver_signal() -> None:
                        handler = next(
                            call.args[1] for call in install_handler.call_args_list if call.args[0] == signum
                        )
                        handler(signum, None)

                    def launch(*_args: object, **_kwargs: object) -> mock.MagicMock:
                        if before_launch:
                            deliver_signal()
                            child.send_signal.assert_not_called()
                        return child

                    def wait() -> int:
                        self.assertEqual(locks.operation_state()["busyClasses"], ["runtime"])
                        if not before_launch:
                            deliver_signal()
                        child.send_signal.assert_called_once_with(signum)
                        return 128 + signum

                    popen.side_effect = launch
                    child.wait.side_effect = wait
                    result = locks.main(
                        ["--action", "unlock", "--class", "runtime", "--forward-termination", "--", "/bin/false"]
                    )
                    self.assertEqual(result, 128 + signum)
                    install_handler.assert_any_call(signum, signal.SIG_DFL)
                    self.assertEqual((self.root / locks.LOCK_PATH_NAME).read_text(encoding="utf-8"), "")

    def test_cli_contender_fails_without_executing_command(self) -> None:
        with locks.acquire_operation("backup", ("storage",)):
            token = os.environ.pop(locks.COORDINATION_TOKEN_ENV)
            try:
                with mock.patch("nas_operation_lock.subprocess.run") as run, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(locks.main(["--action", "update", "--class", "update", "--", "/bin/true"]), 75)
                    run.assert_not_called()
            finally:
                os.environ[locks.COORDINATION_TOKEN_ENV] = token

    def test_cli_rejects_stale_parent_token_for_validation_and_execution(self) -> None:
        with locks.acquire_operation("parent", ("state",)) as parent:
            token = parent.coordination_token
        with mock.patch.dict(os.environ, {locks.COORDINATION_TOKEN_ENV: token}):
            with mock.patch("nas_operation_lock.subprocess.run") as run, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(locks.main(["--class", "state", "--validate-current"]), 76)
                self.assertEqual(locks.main(["--action", "nested", "--class", "state", "--", "/bin/true"]), 76)
                run.assert_not_called()

    def test_different_live_owner_token_is_rejected(self) -> None:
        with locks.acquire_operation("parent", ("state",)):
            with self.assertRaisesRegex(locks.OperationBusyError, "different operation"):
                locks.validate_coordination_token("0" * 32, ("state",))

    def test_owner_handoff_before_probe_rejects_old_metadata(self) -> None:
        with locks.acquire_operation("parent", ("state",)) as parent:
            original_probe = locks._try_lock

            def handoff(handle, *, blocking):
                writer = self.root / locks.LOCK_PATH_NAME
                writer.write_text(locks._metadata("b" * 32, "new-owner", ("state",)))
                original_probe(handle, blocking=blocking)

            with mock.patch.object(locks, "_try_lock", side_effect=handoff):
                with self.assertRaisesRegex(locks.OperationBusyError, "different operation"):
                    locks.validate_coordination_token(parent.coordination_token, ("state",))

    def test_process_crash_releases_lock_and_invalidates_nested_token(self) -> None:
        self.root.mkdir(mode=0o770)
        environment = {**os.environ, "NAS_OPERATION_ROOT": str(self.root), "PYTHONPATH": str(SERVICES)}
        script = (
            "import sys; import nas_operation_lock as locks\n"
            "with locks.acquire_operation('backup', ('storage',)) as operation:\n"
            " print(operation.coordination_token, flush=True)\n"
            " sys.stdin.read()\n"
        )
        with subprocess.Popen(
            [sys.executable, "-c", script],
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as holder:
            try:
                assert holder.stdout is not None
                self.assertTrue(select.select([holder.stdout], [], [], 10)[0], "lock holder did not become ready")
                token = holder.stdout.readline().strip()
                self.assertRegex(token, r"^[0-9a-f]{32}$")
                with self.assertRaises(locks.OperationBusyError):
                    with locks.acquire_operation("identity", ("identity",)):
                        self.fail("disjoint mutation bypassed the process-owned global lock")
                holder.kill()
                holder.communicate(timeout=10)
                self.assertEqual(locks.operation_state()["busyClasses"], [])
                with self.assertRaises(locks.OperationBusyError):
                    locks.validate_coordination_token(token, ("storage",))
                with locks.acquire_operation("after-crash", ("identity",)):
                    self.assertEqual(locks.operation_state()["busyClasses"], ["identity"])
            finally:
                if holder.poll() is None:
                    holder.kill()
                    holder.communicate(timeout=10)

    def test_sigint_keeps_kernel_lock_held_through_child_cleanup(self) -> None:
        self.check_sigint_keeps_kernel_lock(sys.executable, str(SERVICES / "nas_operation_lock.py"))

    def test_go_sigint_keeps_kernel_lock_held_through_child_cleanup(self) -> None:
        self.check_sigint_keeps_kernel_lock(str(binary("nas-operation-run")))

    def check_sigint_keeps_kernel_lock(self, *runner: str) -> None:
        script = (
            "import os, signal, sys\n"
            "signal.signal(signal.SIGINT, lambda *_: os.write(1, b'interrupted\\n'))\n"
            "os.write(1, b'ready\\n')\n"
            "sys.stdin.read(1)\n"
            "sys.exit(130)\n"
        )
        argv = [
            *runner,
            "--action",
            "create",
            "--class",
            "storage",
            "--forward-termination",
            "--",
            sys.executable,
            "-c",
            script,
        ]
        with subprocess.Popen(
            argv,
            env={**os.environ, "NAS_OPERATION_ROOT": str(self.root)},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as coordinator:
            try:
                assert coordinator.stdout is not None
                self.assertTrue(select.select([coordinator.stdout], [], [], 10)[0], "child did not become ready")
                self.assertEqual(coordinator.stdout.readline().strip(), "ready")
                coordinator.send_signal(signal.SIGINT)
                self.assertTrue(select.select([coordinator.stdout], [], [], 10)[0], "child did not receive SIGINT")
                self.assertEqual(coordinator.stdout.readline().strip(), "interrupted")
                with self.assertRaises(locks.OperationBusyError):
                    with locks.acquire_operation("lock", ("storage",)):
                        self.fail("contender acquired the lock during cleanup")
                coordinator.communicate("x", timeout=10)
                self.assertEqual(coordinator.returncode, 130)
                self.assertEqual(locks.operation_state()["busyClasses"], [])
            finally:
                if coordinator.poll() is None:
                    coordinator.kill()
                    coordinator.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()
