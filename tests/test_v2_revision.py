from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_reference import nas_v2_editor as editor  # noqa: E402


def minimal_yaml(name: str = "demo") -> str:
    return f"""schemaVersion: 3
services:
  {name}:
    name: Demo
    workload: {{kind: daemon}}
    runtime: {{type: systemd, unit: demo.service}}
"""


class RevisionTests(unittest.TestCase):
    def test_document_returns_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "services.yaml"
            p.write_text(minimal_yaml(), encoding="utf-8")
            doc = editor.read_document(desired_path=p, schema_path=SCHEMA)
            self.assertIn("revision", doc)
            self.assertEqual(len(doc["revision"]), 64)

    def test_concurrent_stale_save_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "services.yaml"
            p.write_text(minimal_yaml("a"), encoding="utf-8")
            rev1 = editor.read_document(desired_path=p, schema_path=SCHEMA)["revision"]
            # A saves rev2
            yaml2 = minimal_yaml("b")
            editor.replace_document(
                yaml2, desired_path=p, schema_path=SCHEMA, platform_path=None, expected_revision=rev1
            )
            rev2 = editor.read_document(desired_path=p, schema_path=SCHEMA)["revision"]
            self.assertNotEqual(rev1, rev2)
            # B tries to save using stale rev1 -> conflict
            yaml3 = minimal_yaml("c")
            with self.assertRaisesRegex(editor.ManagedServicesEditorError, "revision conflict"):
                editor.replace_document(
                    yaml3, desired_path=p, schema_path=SCHEMA, platform_path=None, expected_revision=rev1
                )
            # ensure rev3 not written
            self.assertEqual(editor.read_document(desired_path=p, schema_path=SCHEMA)["revision"], rev2)

    def test_control_does_not_restore_yaml_after_reconcile_failure(self):
        from tests.test_v2_control import control_call, systemctl_fixture

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            desired = root / "services.yaml"
            source = root / "replacement.yaml"
            desired.write_text(minimal_yaml("a"), encoding="utf-8")
            source.write_text(minimal_yaml("b"), encoding="utf-8")
            revision = editor.read_document(desired_path=desired, schema_path=SCHEMA)["revision"]
            systemctl = systemctl_fixture(root, fail="start")
            failed = control_call(
                desired, root / "effective.json", "replace-document", str(source), revision, systemctl=systemctl
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("fixture failed", failed.stderr)
            self.assertEqual(desired.read_text(encoding="utf-8"), minimal_yaml("b"))


if __name__ == "__main__":
    unittest.main()
