#!/usr/bin/env python3
"""Bridge the systemd projection to the Go libvirt projector and native validator."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
from typing import Any


class LibvirtProjectionError(RuntimeError):
    """Raised when VM policy cannot be represented safely by libvirt."""


APP_ROOT = pathlib.Path("/var/lib/nas-control/apps")


def render_domain_xml(
    effective: dict[str, Any],
    service_id: str,
    service: dict[str, Any],
) -> tuple[pathlib.Path, str, bytes]:
    state = {"services": {service_id: service}, "storageResources": effective.get("storageResources", {})}
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise LibvirtProjectionError("V2 libvirt projector binary is unavailable")
    try:
        completed = subprocess.run(
            [runner, "vm-project", "--service", service_id, "--app-root", str(APP_ROOT)],
            input=json.dumps(state),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LibvirtProjectionError(f"unable to launch the V2 libvirt projector: {error}") from error
    if completed.returncode != 0:
        raise LibvirtProjectionError(completed.stderr.strip() or "V2 libvirt projection failed")
    try:
        result = json.loads(completed.stdout)
        return pathlib.Path(result["source"]), result["domain"], base64.b64decode(result["xml"], validate=True)
    except (TypeError, KeyError, ValueError) as error:
        raise LibvirtProjectionError("V2 libvirt projector returned an invalid result") from error


__all__ = ["LibvirtProjectionError", "render_domain_xml"]
