from __future__ import annotations

import json
import builtins
import pathlib
import runpy
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_v2_apply as v2apply  # noqa: E402
import nas_v2_plan as v2plan  # noqa: E402
import nas_v2_spec as v2  # noqa: E402
import nas_v2_editor as editor  # noqa: E402


class ManagedServicesV2PlanApplyTests(unittest.TestCase):
    def setUp(self) -> None:
        # Keep legacy apply-worker storage preparation inside the test fixture.
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(v2apply, "_SERVICE_APP_ROOT", root / "apps"))

    def test_apply_import_fails_closed_without_the_authority_lock(self):
        original_import = builtins.__import__

        def without_editor(name, *args, **kwargs):
            if name == "nas_v2_editor":
                raise ImportError("authority lock unavailable")
            return original_import(name, *args, **kwargs)

        with mock.patch.object(builtins, "__import__", side_effect=without_editor):
            with self.assertRaisesRegex(ImportError, "authority lock unavailable"):
                runpy.run_path(str(SERVICES / "nas_v2_apply.py"), run_name="apply_without_lock")

    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = v2.load_schema(SCHEMA)

    def test_plan_contains_only_generic_projection_actions(self):
        document = {
            "schemaVersion": 3,
            "services": {
                "starlight": {
                    "name": "Starlight",
                    "workload": {"kind": "daemon", "activation": "on-demand", "idleSeconds": 600},
                    "runtime": {
                        "type": "exec",
                        "command": ["/run/current-system/sw/bin/starlight", "--serve"],
                    },
                    "readiness": {"probes": [{"type": "tcp", "port": 9000}]},
                    "authorization": {"capabilities": [{"id": "admin", "title": "Administration"}]},
                    "routes": {
                        "web": {
                            "target": {"type": "http", "port": 9000},
                            "exposure": {"type": "path", "paths": ["/starlight/"]},
                            "auth": {"mode": "identity", "capability": "access"},
                            "portal": {"visible": True, "category": "Applications"},
                        }
                    },
                }
            },
        }
        effective = v2.compile_document(document, self.schema)
        plan = v2plan.build_plan(effective)

        self.assertEqual(plan["runtime"][0]["runtimeType"], "exec")
        self.assertIn(
            "application.starlight.access",
            {action["canonicalName"] for action in plan["authentik"]},
        )
        self.assertEqual(plan["caddy"][0]["requiredCapability"], "application.starlight.access")
        self.assertTrue(plan["caddy"][0]["onDemandWake"])
        self.assertEqual(plan["systemd"][0]["action"], "socket-activation")
        self.assertFalse(any("user" in json.dumps(action).lower() for action in plan["authentik"]))
        self.assertFalse(any(action.get("action") == "assign-capability" for action in plan["authentik"]))

    def test_job_schedules_lower_to_systemd_plan(self):
        document = {
            "schemaVersion": 3,
            "services": {
                "verify": {
                    "name": "Verify",
                    "workload": {
                        "kind": "job",
                        "schedules": [
                            {"calendar": "daily", "randomizedDelaySeconds": 900},
                            {"intervalSeconds": 3600},
                        ],
                    },
                    "runtime": {"type": "systemd", "unit": "verify.service"},
                }
            },
        }
        plan = v2plan.build_plan(v2.compile_document(document, self.schema))
        timers = [action for action in plan["systemd"] if action["action"] == "timer"]
        self.assertEqual(len(timers), 2)
        self.assertEqual(timers[0]["schedule"]["randomizedDelaySeconds"], 900)
        self.assertTrue(timers[1]["schedule"]["persistent"])

    def test_oci_session_runtime_metadata_propagates_to_plan(self) -> None:
        document = {
            "schemaVersion": 3,
            "services": {
                "workspace": {
                    "name": "Workspace",
                    "workload": {"kind": "session"},
                    "runtime": {"type": "oci", "image": "example.invalid/workspace:1"},
                }
            },
        }

        plan = v2plan.build_plan(v2.compile_document(document, self.schema))

        self.assertEqual(
            plan["runtime"],
            [
                {
                    "action": "ensure-runtime",
                    "service": "workspace",
                    "runtimeType": "oci",
                    "ownerUnit": "nas-v2-workspace.service",
                    "enabled": True,
                    "managed": True,
                    "workloadKind": "session",
                    "activation": None,
                }
            ],
        )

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

    def test_apply_writes_plan_with_changed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            schema = root / "schema.json"
            schema.write_text(SCHEMA.read_text(encoding="utf-8"), encoding="utf-8")
            desired = root / "services.yaml"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            effective = root / "effective.json"
            plan_path = root / "plan.json"
            paths = v2apply.ApplyPaths(
                desired=desired,
                schema=schema,
                platform=None,
                effective=effective,
                plan=plan_path,
            )
            result = v2apply.apply(paths)
            self.assertIn("changedFiles", result)
            on_disk = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk.get("changedFiles"), result["changedFiles"])
            self.assertEqual(result["changedFiles"], sorted(map(str, (effective, plan_path))))

            for expected in ([str(plan_path)], [], []):
                with self.subTest(expected=expected):
                    result = v2apply.apply(paths)
                    self.assertEqual(result["changedFiles"], expected)
                    self.assertEqual(json.loads(plan_path.read_text(encoding="utf-8")), result)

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

            with mock.patch("nas_v2_apply.authority_lock") as mock_lock:
                mock_lock.return_value.__enter__ = mock.Mock(return_value=None)
                mock_lock.return_value.__exit__ = mock.Mock(return_value=False)
                from contextlib import contextmanager

                @contextmanager
                def fake_lock(_path):
                    mock_lock(_path)
                    yield

                with mock.patch("nas_v2_apply.authority_lock", fake_lock):
                    v2apply.compile_paths(paths)
                    self.assertTrue(mock_lock.called)
                    mock_lock.reset_mock()
                    v2apply.apply(paths)
                    self.assertTrue(mock_lock.called)


if __name__ == "__main__":
    unittest.main()
