"""Invoke the native systemd attachment projector."""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any


class SystemdAttachmentError(RuntimeError):
    """Raised when an attachment cannot be represented safely by systemd."""


def attachment_lines(effective: dict[str, Any], service: dict[str, Any]) -> list[str]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise SystemdAttachmentError("V2 systemd attachment projector binary is unavailable")
    if not (service.get("storage") or service.get("credentials") or service.get("resources", {}).get("accelerators")):
        return []
    state = {
        "storageResources": effective.get("storageResources", {}),
        "credentials": effective.get("credentials", {}),
        "service": {
            key: service[key] for key in ("runtime", "sandbox", "storage", "credentials", "resources") if key in service
        },
    }
    try:
        result = subprocess.run(
            [runner, "systemd-attachments"],
            input=json.dumps(state),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemdAttachmentError(f"unable to launch V2 attachment projection: {error}") from error
    if result.returncode:
        raise SystemdAttachmentError(result.stderr.strip() or "V2 attachment projection failed")
    return json.loads(result.stdout)
