from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_common as common  # noqa: E402
import nas_operation_journal as journal  # noqa: E402
import nas_operation_lock as oplock  # noqa: E402
import nas_syncthing_devices as syncthing  # noqa: E402


class NonV2FunctionalCoverageTests(unittest.TestCase):
    def test_run_command_bounded_and_truncates(self) -> None:
        res = common.run_command([sys.executable, "-c", "print('hello')"], max_output_bytes=10)
        self.assertEqual(0, res.returncode)
        self.assertIn("hello", res.stdout)
        res2 = common.run_command([sys.executable, "-c", "print('a'*100)"], max_output_bytes=5)
        self.assertIn("[output truncated]", res2.stdout)

    def test_run_command_secret_input_redacted_on_failure(self) -> None:
        res = common.run_command([sys.executable, "-c", "import sys; sys.exit(1)"], input_text="secret")
        self.assertEqual("", res.stdout)
        self.assertIn("after receiving protected", res.stderr)

    def test_split_groups_total_and_control_safe(self) -> None:
        self.assertEqual({"a", "b"}, common.split_groups("a,b"))
        self.assertEqual(set(), common.split_groups("a\x00b"))
        self.assertEqual(set(), common.split_groups("a," * 300))

    def test_application_capability_group_strict(self) -> None:
        self.assertEqual("application.demo.access", common.application_capability_group("demo", "access"))
        with self.assertRaises(ValueError):
            common.application_capability_group("Demo", "access")
        with self.assertRaises(ValueError):
            common.application_capability_group("demo", "Bad-Cap")

    def test_account_admin_bypass_and_disabled(self) -> None:
        self.assertTrue(common.application_capability_allowed({common.ADMIN_GROUP}, "demo"))
        self.assertFalse(common.application_capability_allowed({common.DISABLED_GROUP, common.ADMIN_GROUP}, "demo"))
        self.assertFalse(common.application_capability_allowed({common.DISABLED_GROUP}, "demo"))
        self.assertTrue(common.application_capability_allowed({common.ADMIN_GROUP}, "demo"))
        self.assertFalse(common.application_capability_allowed({"application.demo.access"}, "demo", "admin"))
        self.assertTrue(common.application_capability_allowed({"application.demo.admin"}, "demo", "admin"))

    def test_parse_systemd_show_blocks(self) -> None:
        out = "Id=foo.service\nActiveState=active\n\nId=bar.service\nActiveState=inactive\n"
        parsed = common.parse_systemd_show(out)
        self.assertIn("foo.service", parsed)
        self.assertEqual("active", parsed["foo.service"]["ActiveState"])
        self.assertEqual({}, common.parse_systemd_show(""))

    def test_operation_lock_reuses_inherited_coordination_for_nested_work(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            op_root = pathlib.Path(tmp) / "ops"
            op_root.mkdir(mode=0o2770)
            os.chmod(op_root, 0o2770)
            with (
                mock.patch.object(oplock, "OPERATION_ROOT", op_root),
                mock.patch.dict(os.environ, {"NAS_STATE_ALLOW_UNPRIVILEGED": "1"}),
            ):
                with oplock.acquire_operation("outer", ("storage",)) as active:
                    self.assertEqual("outer", active.action)
                    self.assertIn("storage", active.classes)
                    with oplock.acquire_operation("nested", ("storage",), blocking=False) as nested:
                        self.assertIn("storage", nested.classes)

    def test_operation_reservation_is_non_binding_worker_admission_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            op_root = pathlib.Path(tmp) / "ops"
            op_root.mkdir(mode=0o2770)
            os.chmod(op_root, 0o2770)
            with (
                mock.patch.object(oplock, "OPERATION_ROOT", op_root),
                mock.patch.dict(os.environ, {"NAS_STATE_ALLOW_UNPRIVILEGED": "1"}),
            ):
                reservation = oplock.reserve_operation("async", ("network",), ttl_seconds=30)
                self.assertRegex(reservation.token, r"^[0-9a-f]{32}$")
                with oplock.acquire_operation(
                    "worker", ("network",), blocking=False, reservation_token=reservation.token
                ) as active:
                    self.assertIn("network", active.classes)
                oplock.cancel_reservation(reservation.token)
                with oplock.acquire_operation(
                    "worker-again", ("network",), blocking=False, reservation_token=reservation.token
                ) as active:
                    self.assertIn("network", active.classes)

    def test_operation_journal_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "journal.json"
            journal.atomic_write_json(path, {"a": 1})
            self.assertEqual({"a": 1}, json.loads(path.read_text(encoding="utf-8")))
            journal.atomic_write_json(path, {"b": 2})
            self.assertEqual({"b": 2}, json.loads(path.read_text(encoding="utf-8")))

    def test_syncthing_username_validation(self) -> None:
        self.assertEqual("alice", syncthing.validate_username("alice"))
        with self.assertRaises(syncthing.DeviceError):
            syncthing.validate_username("")
        with self.assertRaises(syncthing.DeviceError):
            syncthing.validate_username("bad/name")
        with self.assertRaises(syncthing.DeviceError):
            syncthing.validate_username("a" * 300)

    def test_syncthing_device_id_validation(self) -> None:
        with self.assertRaises(syncthing.DeviceError):
            syncthing.normalize_device({"deviceID": "not-a-device"})


if __name__ == "__main__":
    unittest.main()
