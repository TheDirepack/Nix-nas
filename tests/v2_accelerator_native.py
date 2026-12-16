"""Compile desired accelerator requests with a test platform inventory."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from tests.go_binaries import binary


class AcceleratorCompileError(RuntimeError):
    pass


def compile_with_platform(services: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "platform.json"
        path.write_text(json.dumps(inventory), encoding="utf-8")
        result = subprocess.run(
            [
                binary("nas-v2"),
                "compile-snapshot",
                "--schema",
                str(root / "schemas/managed-services-v3.schema.json"),
                "--platform",
                str(path),
            ],
            input=json.dumps({"schemaVersion": 3, "services": services}),
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
    if result.returncode:
        raise AcceleratorCompileError(result.stderr)
    return json.loads(result.stdout)["effective"]
