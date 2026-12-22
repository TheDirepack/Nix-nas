from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_reference import nas_v2_apply as v2apply  # noqa: E402
from tests.v2_reference import nas_v2_editor as editor  # noqa: E402


class ManagedServicesV2PlanApplyTests(unittest.TestCase):
    def test_editor_then_apply_preserves_yaml_comments_and_materializes_derived_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            schema = root / "schema.json"
            schema.write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
            platform = root / "platform.json"
            platform.write_text(
                json.dumps({"schemaVersion": 1, "capabilities": {"network-online": True}, "accelerators": {}}),
                encoding="utf-8",
            )
            desired = root / "services.yaml"
            effective = root / "effective.json"
            plan = root / "plan.json"
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=schema,
                platform=platform,
                effective=effective,
                plan=plan,
            )
            text = """# operator comment
schemaVersion: 3
services:
  demo:
    name: Demo
    workload:
      kind: daemon
      activation: persistent
    runtime:
      type: systemd
      unit: demo.service
"""
            editor.replace_document(text, desired_path=desired, schema_path=schema, platform_path=platform)
            with mock.patch.object(v2apply, "_ensure_service_dirs"):
                v2apply.apply(paths)
            self.assertEqual(desired.read_text(encoding="utf-8"), text)
            compiled = json.loads(effective.read_text(encoding="utf-8"))
            self.assertEqual(
                compiled["derived"]["authorization"]["demo"]["capabilities"]["access"],
                "application.demo.access",
            )
            self.assertEqual(json.loads(plan.read_text(encoding="utf-8"))["schemaVersion"], 1)

    def test_invalid_save_leaves_previous_authority_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            schema = root / "schema.json"
            schema.write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
            desired = root / "services.yaml"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=schema,
                platform=None,
                effective=root / "effective.json",
                plan=root / "plan.json",
            )
            before = desired.read_bytes()
            with self.assertRaises(editor.ManagedServicesEditorError):
                editor.replace_document(
                    "schemaVersion: 3\nservices:\n  Bad_ID: {}\n",
                    desired_path=desired,
                    schema_path=schema,
                    platform_path=None,
                )
            self.assertEqual(desired.read_bytes(), before)
            self.assertFalse(paths.effective.exists())
            self.assertFalse(paths.plan.exists())

    def test_editor_then_apply_preserves_existing_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            schema = root / "schema.json"
            schema.write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
            desired = root / "services.yaml"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            desired.chmod(0o600)
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=schema,
                platform=None,
                effective=root / "effective.json",
                plan=root / "plan.json",
            )
            text = "schemaVersion: 3\nservices:\n  demo:\n    name: Demo\n    workload:\n      kind: daemon\n    runtime:\n      type: systemd\n      unit: demo.service\n"
            editor.replace_document(text, desired_path=desired, schema_path=schema, platform_path=None)
            with mock.patch.object(v2apply, "_ensure_service_dirs"):
                v2apply.apply(paths)
            self.assertEqual(oct(desired.stat().st_mode & 0o777), oct(0o600))

    def test_compile_paths_and_apply_hold_authority_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            schema = root / "schema.json"
            schema.write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
            desired = root / "services.yaml"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=schema,
                platform=None,
                effective=root / "effective.json",
                plan=root / "plan.json",
            )
            import unittest.mock as mock

            with mock.patch("tests.v2_reference.nas_v2_apply.authority_lock") as mock_lock:
                mock_lock.return_value.__enter__ = mock.Mock(return_value=None)
                mock_lock.return_value.__exit__ = mock.Mock(return_value=False)
                from contextlib import contextmanager

                @contextmanager
                def fake_lock(_path):
                    mock_lock(_path)
                    yield

                with mock.patch("tests.v2_reference.nas_v2_apply.authority_lock", fake_lock):
                    v2apply.compile_paths(paths)
                    self.assertTrue(mock_lock.called)
                    mock_lock.reset_mock()
                    v2apply.apply(paths)
                    self.assertTrue(mock_lock.called)


if __name__ == "__main__":
    unittest.main()
