from __future__ import annotations

import contextlib
import io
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

from tests.v2_reference import nas_v2_cli as cli  # noqa: E402
from tests.v2_reference.nas_v2_compiler import compile_snapshot  # noqa: E402
from tests.v2_reference_spec import ManagedServicesV2Error, compile_document, load_schema, parse_yaml  # noqa: E402


class V2CliTests(unittest.TestCase):
    def test_installed_program_name_is_stable(self) -> None:
        self.assertEqual(cli._parser().prog, "nas-v2")

    def test_default_spec_matches_reconciler_authority_precedence(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "NAS_V2_SPEC": "/legacy/services.yaml",
                "NAS_V2_DESIRED": "/authoritative/services.yaml",
            },
        ):
            self.assertEqual(cli._path_defaults()[0], pathlib.Path("/authoritative/services.yaml"))
            self.assertEqual(
                cli._parser().parse_args(["apply"]).spec,
                pathlib.Path("/authoritative/services.yaml"),
            )
        with mock.patch.dict(os.environ, {"NAS_V2_SPEC": "/legacy/services.yaml"}, clear=True):
            self.assertEqual(cli._path_defaults()[0], pathlib.Path("/legacy/services.yaml"))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli._path_defaults()[0], pathlib.Path("/var/lib/nas-control/services.yaml"))

    def test_conflicting_platform_flags_are_rejected(self) -> None:
        for command in ("validate", "effective", "plan", "apply"):
            with self.subTest(command=command):
                with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                    with self.assertRaises(SystemExit) as exit_status:
                        cli.main([command, "--platform", "/tmp/platform.json", "--no-platform"])
                self.assertEqual(exit_status.exception.code, 2)
                self.assertIn("not allowed with argument", stderr.getvalue())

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
        if argv[0] != "apply":
            result = subprocess.run(
                [str(binary("nas-v2")), *argv],
                env={**os.environ, "NAS_V2_GO_BIN": str(binary("nas-v2"))},
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            return result.returncode, result.stdout, result.stderr
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = cli.main(argv)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_help_does_not_import_compiler_modules(self) -> None:
        with mock.patch.dict(sys.modules, {"nas_v2_apply": None, "nas_v2_compiler": None}, clear=False):
            with self.assertRaises(SystemExit) as raised:
                cli.main(["--help"])
        self.assertEqual(raised.exception.code, 0)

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

    def test_apply_delegates_to_normal_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            with mock.patch.object(cli, "_path_defaults", return_value=(spec, SCHEMA, None)):
                with mock.patch("tests.v2_reference.nas_v2_entry.main", return_value=0) as entry:
                    status, output, error = self.invoke(
                        ["apply", "--spec", str(spec), "--schema", str(SCHEMA), "--no-platform"]
                    )
            self.assertEqual(status, 0)
            self.assertEqual(error, "")
            self.assertTrue(json.loads(output)["ok"])
            self.assertEqual(entry.call_count, 1)

    def test_apply_compile_failure_uses_reconciler_error_contract_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = root / "bad.yaml"
            output = root / "effective.json"
            for document in ("schemaVersion: 3\nservices: [\n", "schemaVersion: 3\nservices: []\n"):
                with self.subTest(document=document):
                    spec.write_text(document, encoding="utf-8")
                    with (
                        mock.patch.dict(os.environ, {}, clear=True),
                        mock.patch.object(cli.os, "execv", side_effect=AssertionError("apply must not precompile")),
                    ):
                        original_env = dict(os.environ)
                        original_argv = sys.argv
                        status, stdout, stderr = self.invoke(
                            [
                                "apply",
                                "--spec",
                                str(spec),
                                "--schema",
                                str(SCHEMA),
                                "--no-platform",
                                "--output",
                                str(output),
                            ]
                        )
                        self.assertEqual(dict(os.environ), original_env)
                        self.assertIs(sys.argv, original_argv)
                    self.assertEqual(status, 1)
                    self.assertEqual(stdout, "")
                    self.assertTrue(stderr.startswith("V2 reconcile failed: "), stderr)
                    self.assertFalse(output.exists())

    def test_apply_does_not_compile_twice_or_mutate_process_state(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            saved_argv = sys.argv
            original_env = os.environ.copy()
            with (
                mock.patch.object(cli.os, "execv", side_effect=AssertionError("apply must not precompile")),
                mock.patch("tests.v2_reference.nas_v2_entry.main", return_value=0) as entry,
            ):
                status, _out, err = self.invoke(
                    ["apply", "--spec", str(spec), "--schema", str(SCHEMA), "--no-platform"]
                )
            self.assertEqual(status, 0, err)
            entry.assert_called_once()
            self.assertIs(sys.argv, saved_argv)
            self.assertEqual(os.environ, original_env)

    def test_apply_end_to_end_uses_explicit_options_without_inherited_platform(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            output_path = root / "effective.json"
            inherited = {
                "NAS_V2_PLATFORM": str(root / "inherited-platform.json"),
                "NAS_V2_HISTORY_REPOSITORY": str(root / "inherited-history"),
                "NAS_V2_DESIRED": str(root / "inherited-services.yaml"),
            }
            with (
                mock.patch.dict(os.environ, inherited),
                mock.patch("tests.v2_reference.nas_v2_entry._apply_once", return_value={}) as apply_once,
            ):
                original_env = dict(os.environ)
                original_argv = sys.argv
                status, stdout, stderr = self.invoke(
                    [
                        "apply",
                        "--spec",
                        str(spec),
                        "--schema",
                        str(SCHEMA),
                        "--no-platform",
                        "--output",
                        str(output_path),
                        "--git-bin",
                        "git-from-cli",
                    ]
                )
                self.assertEqual(dict(os.environ), original_env)
                self.assertIs(sys.argv, original_argv)
            self.assertEqual(status, 0, stderr)
            self.assertEqual(json.loads(stdout)["ok"], True)
            apply_once.assert_called_once()
            paths = apply_once.call_args.kwargs["paths"]
            self.assertEqual(paths.desired, spec)
            self.assertEqual(paths.schema, SCHEMA)
            self.assertEqual(paths.effective, output_path)
            self.assertEqual(paths.git_bin, "git-from-cli")
            self.assertIsNone(paths.platform)
            self.assertIsNone(paths.history_repository)

    def test_apply_forwards_explicit_history_and_platform_paths(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            platform = root / "platform.json"
            platform.write_text("{}\n", encoding="utf-8")
            history = root / "revisions"
            with mock.patch("tests.v2_reference.nas_v2_entry.main", return_value=0) as entry:
                status, _out, err = self.invoke(
                    [
                        "apply",
                        "--spec",
                        str(spec),
                        "--schema",
                        str(SCHEMA),
                        "--platform",
                        str(platform),
                        "--history-repository",
                        str(history),
                    ]
                )
            self.assertEqual(status, 0, err)
            options = entry.call_args.kwargs["overrides"]
            self.assertEqual(options["NAS_V2_PLATFORM"], str(platform))
            self.assertEqual(options["NAS_V2_HISTORY_REPOSITORY"], str(history))

    def test_failed_entry_does_not_claim_apply_succeeded(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            with mock.patch("tests.v2_reference.nas_v2_entry.main", return_value=1) as entry:
                status, output, error = self.invoke(
                    ["apply", "--spec", str(spec), "--schema", str(SCHEMA), "--no-platform"]
                )
            self.assertEqual(status, 1, error)
            self.assertEqual(output, "")
            entry.assert_called_once()

    def test_entrypoint_exception_is_json_and_does_not_change_process_state(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            original_argv = sys.argv
            with (
                mock.patch.dict(os.environ, {"NAS_V2_DESIRED": str(root / "inherited.yaml")}),
                mock.patch("tests.v2_reference.nas_v2_entry.main", side_effect=RuntimeError("simulated entry failure")),
            ):
                environment = dict(os.environ)
                status, output, error = self.invoke(
                    ["apply", "--spec", str(spec), "--schema", str(SCHEMA), "--no-platform"]
                )
                self.assertEqual(dict(os.environ), environment)
                self.assertIs(sys.argv, original_argv)
            self.assertEqual(status, 2)
            self.assertEqual(output, "")
            message = json.loads(error)
            self.assertEqual(message["error"]["type"], "RuntimeError")
            self.assertIn("simulated entry failure", message["error"]["message"])

    def test_apply_rejects_missing_explicit_platform_without_calling_entry(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            spec = self.write_spec(root)
            with mock.patch("tests.v2_reference.nas_v2_entry.main") as entry:
                status, out, err = self.invoke(
                    [
                        "apply",
                        "--spec",
                        str(spec),
                        "--schema",
                        str(SCHEMA),
                        "--platform",
                        str(root / "missing.json"),
                    ]
                )
            self.assertEqual(status, 2)
            self.assertEqual(out, "")
            self.assertIn("platform capability inventory does not exist", err)
            entry.assert_not_called()


if __name__ == "__main__":
    unittest.main()
