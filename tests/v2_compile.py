"""Compile V2 documents with the Go compiler the appliance ships."""

from __future__ import annotations

import functools
import json
import pathlib
import subprocess
import tempfile
from typing import Any

from ruamel.yaml import YAML

from tests.go_binaries import binary
from tests.v2_reference.nas_v2_compiler import ManagedServicesV2Error

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/managed-services-v3.schema.json"
INSTALLED_APP_ROOT = "/var/lib/nas-control/apps"
# Projection tests patch this to a temporary directory. The compiler only knows
# the installed root, so documents are translated on the way in and out.
APP_ROOT = pathlib.PurePosixPath(INSTALLED_APP_ROOT)


def load_schema(path: pathlib.Path = SCHEMA) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_yaml_text(text: str) -> dict[str, Any]:
    """Load trusted fixture YAML; compile_yaml checks the compiler's own parser."""
    return YAML(typ="safe").load(text)


def parse_yaml(path: pathlib.Path) -> dict[str, Any]:
    return parse_yaml_text(path.read_text(encoding="utf-8"))


@functools.cache
def _pinned_schema() -> dict[str, Any]:
    return load_schema()


def _compile(source: list[str], raw: bytes | None, platform: list[str]) -> dict[str, Any]:
    result = subprocess.run(
        [binary("nas-v2"), "effective", *source, "--schema", str(SCHEMA), *platform],
        input=raw,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode == 0:
        return json.loads(result.stdout)
    error = json.loads(result.stderr)["error"]
    raise ManagedServicesV2Error(error["message"], path=error.get("path", "$"), code=error.get("code", "invalid-spec"))


def compile_yaml(source: str | bytes | pathlib.Path) -> dict[str, Any]:
    """Compile raw YAML, one file, or a directory of application files."""
    if isinstance(source, pathlib.Path):
        return _compile(["--spec", str(source)], None, ["--no-platform"])
    return _compile(["--spec", ""], source.encode() if isinstance(source, str) else source, ["--no-platform"])


def compile_document(
    document: dict[str, Any],
    schema: dict[str, Any] | None = None,
    *,
    platform_capabilities: set[str] | None = None,
) -> dict[str, Any]:
    if schema is not None and schema != _pinned_schema():
        raise AssertionError("the compiler accepts only the installed schema")
    text = json.dumps(document).replace(str(APP_ROOT), INSTALLED_APP_ROOT)
    if platform_capabilities is None:
        effective = _compile(["--spec", ""], text.encode(), ["--no-platform"])
    else:
        inventory = {"schemaVersion": 1, "capabilities": dict.fromkeys(sorted(platform_capabilities), True)}
        with tempfile.NamedTemporaryFile("w", suffix=".json") as platform:
            json.dump(inventory, platform)
            platform.flush()
            effective = _compile(["--spec", ""], text.encode(), ["--platform", platform.name])
    return json.loads(json.dumps(effective).replace(INSTALLED_APP_ROOT, str(APP_ROOT)))
