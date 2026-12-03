from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from typing import Any

from tests.go_binaries import binary, v2_snapshot

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_reference.nas_v2_compiler import compile_snapshot  # noqa: E402
from tests.v2_reference_spec import ManagedServicesV2Error, compile_document, load_schema, parse_yaml  # noqa: E402


class V2CliTests(unittest.TestCase):
    def write_spec(self, root: pathlib.Path) -> pathlib.Path:
        path = root / "services.yaml"
        path.write_text(
            """schemaVersion: 3
services:
  demo:
    name: Demo
    workload: {kind: daemon}
    runtime: {type: systemd, unit: demo.service}
""",
            encoding="utf-8",
        )
        return path

    def invoke(self, argv: list[str]) -> tuple[int, str, str]:
        result = subprocess.run(
            [str(binary("nas-v2")), *argv],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        return result.returncode, result.stdout, result.stderr

    def test_validate_effective_and_plan_are_offline(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            for command in ("validate", "effective", "plan"):
                with self.subTest(command=command):
                    status, output, error = self.invoke(
                        [command, "--spec", str(spec), "--schema", str(SCHEMA), "--no-platform"]
                    )
                    self.assertEqual(status, 0, error)
                    self.assertEqual(error, "")
                    value = json.loads(output)
                    if command == "validate":
                        self.assertEqual(value, {"ok": True, "schemaVersion": 3})
                    elif command == "effective":
                        self.assertEqual(value["services"]["demo"]["runtime"]["unit"], "demo.service")
                    else:
                        self.assertEqual(value["runtime"][0]["service"], "demo")

    def test_go_compiler_paths_match_on_reference_documents(self) -> None:
        examples = ROOT / "spec/managed-services/examples"
        schema = load_schema(SCHEMA)
        for document in sorted(examples.glob("*.yaml")):
            raw = document.read_bytes()
            snapshot = v2_snapshot(raw)
            provenance = {"desiredSha256": hashlib.sha256(raw).hexdigest()}
            self.assertEqual(snapshot["effective"].pop("provenance"), provenance)
            self.assertEqual(snapshot["plan"].pop("provenance"), provenance)
            effective = compile_document(parse_yaml(document), schema)
            for command in ("validate", "effective", "plan"):
                with self.subTest(document=document.name, command=command):
                    args = [command, "--spec", str(document), "--schema", str(SCHEMA), "--no-platform"]
                    candidate = subprocess.run(
                        [binary("nas-v2"), *args], capture_output=True, text=True, check=False, timeout=10
                    )
                    self.assertEqual(candidate.returncode, 0, candidate.stderr)
                    expected = (
                        {"ok": True, "schemaVersion": 3}
                        if command == "validate"
                        else snapshot["plan"]
                        if command == "plan"
                        else effective
                    )
                    actual = json.loads(candidate.stdout)
                    if command in {"effective", "plan"}:
                        route_list = ("derived", "routes") if command == "effective" else ("caddy",)
                        for result in (expected, actual):
                            entries: Any = result
                            for key in route_list:
                                entries = entries[key]
                            assert isinstance(entries, list)
                            entries.sort(key=lambda entry: (entry["service"], entry["route"]))
                    self.assertEqual(actual, expected)
                    if command == "effective":
                        snapshot_routes = snapshot["effective"]["derived"]["routes"]
                        snapshot_routes.sort(key=lambda entry: (entry["service"], entry["route"]))
                        self.assertEqual(snapshot["effective"], actual)

    def test_editor_snapshot_validates_yaml_12_without_runtime_inventory(self) -> None:
        data = b"%YAML 1.2\n---\nschemaVersion: 3\nservices: {}\n"
        validated = compile_snapshot(data, schema_path=SCHEMA, platform_path=None)
        self.assertEqual(validated["schemaVersion"], 3)
        self.assertEqual(validated["services"], {})

    def test_snapshot_reports_unavailable_binary_and_preserves_parser_diagnostic(self) -> None:
        data = b"schemaVersion: 3\nservices: [\n"
        with self.assertRaises(ManagedServicesV2Error) as raised:
            compile_snapshot(data, schema_path=SCHEMA, platform_path=None)
        self.assertEqual(raised.exception.code, "yaml-parse")
        with mock.patch.dict(os.environ, {"NAS_V2_GO_BIN": ""}):
            with self.assertRaisesRegex(ManagedServicesV2Error, "compiler binary is unavailable"):
                compile_snapshot(data, schema_path=SCHEMA, platform_path=None)

    def test_invalid_input_returns_machine_readable_error_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = root / "bad.yaml"
            spec.write_text("schemaVersion: 3\nservices: [\n", encoding="utf-8")
            output = root / "output.json"
            status, stdout, stderr = self.invoke(
                ["effective", "--spec", str(spec), "--schema", str(SCHEMA), "--no-platform", "--output", str(output)]
            )
            self.assertEqual(status, 2)
            self.assertEqual(stdout, "")
            self.assertEqual(json.loads(stderr)["ok"], False)
            self.assertFalse(output.exists())

    def test_go_compiler_rejects_a_different_schema(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            schema = root / "different.json"
            schema.write_text("{}", encoding="utf-8")
            status, stdout, stderr = self.invoke(
                ["effective", "--spec", str(spec), "--schema", str(schema), "--no-platform"]
            )
            self.assertEqual(status, 2)
            self.assertEqual(stdout, "")
            self.assertIn("differs from the installed schema", json.loads(stderr)["error"]["message"])


if __name__ == "__main__":
    unittest.main()
