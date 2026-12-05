from __future__ import annotations

import json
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
from tests.v2_reference.nas_v2_compiler import compile_snapshot  # noqa: E402
from tests import v2_reference_spec as v2  # noqa: E402

DOCUMENT = {
    "schemaVersion": 3,
    "services": {
        "demo": {
            "name": "Demo",
            "workload": {"kind": "daemon"},
            "runtime": {"type": "systemd", "unit": "demo.service"},
        }
    },
}
INERT_BLOCKS = (
    {},
    {"remote": {}},
    {"remote": {"provider": "local", "scope": "config-only", "rcloneRemote": ""}},
    {"remote": {"provider": "local", "scope": "config-only", "rcloneRemote": "", "rcloneConfigFile": ""}},
)
REQUESTING_BLOCKS = (
    {"remote": {"provider": "gdrive"}},
    {"remote": {"provider": "local", "scope": "all"}},
    {"remote": {"rcloneRemote": "s3:bucket/nas"}},
    {"remote": {"rcloneConfigFile": "/run/secrets/rclone.conf"}},
    {"remote": {"provider": "local", "unknown": True}},
    {"remote": "gdrive"},
    {"other": {}},
    "gdrive",
)


class RetiredBackupRemoteTests(unittest.TestCase):
    def test_schema_no_longer_offers_a_backup_destination(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.assertNotIn("backup", schema["properties"])
        effective = compile_snapshot(json.dumps(DOCUMENT).encode(), schema_path=SCHEMA, platform_path=None)
        self.assertNotIn("backup", effective)

    def test_native_compiler_rejects_retired_backup_blocks(self) -> None:
        for block in (*INERT_BLOCKS, *REQUESTING_BLOCKS):
            with self.subTest(block=block):
                data = json.dumps({**DOCUMENT, "backup": block}).encode()
                with self.assertRaises(v2.ManagedServicesV2Error) as raised:
                    compile_snapshot(data, schema_path=SCHEMA, platform_path=None)
                self.assertEqual(raised.exception.code, "schema-validation")
                self.assertIn("backup", str(raised.exception))

    def write(self, root: pathlib.Path, backup_yaml: str) -> pathlib.Path:
        path = root / "services.yaml"
        path.write_text(
            "schemaVersion: 3\n"
            f"{backup_yaml}"
            "services:\n"
            "  demo:\n"
            "    name: Demo\n"
            "    workload: {kind: daemon}\n"
            "    runtime: {type: systemd, unit: demo.service}\n",
            encoding="utf-8",
        )
        return path

    def test_gui_can_read_and_remove_the_retired_block(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            desired = self.write(pathlib.Path(raw), "backup:\n  remote: {provider: local, scope: config-only}\n")
            before = desired.read_bytes()
            document = editor.read_document(desired_path=desired, schema_path=SCHEMA)["document"]
            self.assertIn("backup", document)
            with self.assertRaisesRegex(editor.ManagedServicesEditorError, "backup"):
                editor.set_service_mode("demo", "off", desired_path=desired, schema_path=SCHEMA, platform_path=None)
            self.assertEqual(before, desired.read_bytes())
            del document["backup"]
            editor.replace_document_value(document, desired_path=desired, schema_path=SCHEMA, platform_path=None)
            self.assertNotIn("backup", desired.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
