"""Invoke the installed Compose projections for cross-process fixtures."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
from typing import Any

from tests.go_binaries import binary


class ComposeProjectionError(RuntimeError):
    pass


def compose_request(
    command: str,
    effective: dict[str, Any],
    service_id: str,
    app_root: Path,
    *options: str,
) -> dict[str, Any]:
    completed = subprocess.run(
        [binary("nas-v2"), command, "--service", service_id, "--app-root", str(app_root), *options],
        input=json.dumps(effective),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if completed.returncode:
        raise ComposeProjectionError(completed.stderr.strip())
    return json.loads(completed.stdout)


def render_compose(
    effective: dict[str, Any],
    service_id: str,
    service: dict[str, Any],
    app_root: Path,
) -> tuple[Path, dict[str, Any]]:
    state = {**effective, "services": {**effective.get("services", {}), service_id: service}}
    projected = compose_request("compose-project", state, service_id, app_root)
    return Path(projected["source"]), json.loads(base64.b64decode(projected["override"], validate=True))
