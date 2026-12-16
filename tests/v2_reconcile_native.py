"""Invoke the installed V2 systemd reconciler with isolated fixture paths."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
from typing import Any

from tests.go_binaries import binary


class SystemdReconcileError(RuntimeError):
    """The native reconciler rejected a manifest or failed to apply it."""


def reconcile(
    *,
    manifest_path: pathlib.Path,
    projection_root: pathlib.Path,
    systemd_runtime_dir: pathlib.Path,
    quadlet_runtime_dir: pathlib.Path,
    state_path: pathlib.Path,
    systemctl: str,
) -> dict[str, Any]:
    result = subprocess.run(
        [
            str(binary("nas-v2")),
            "systemd-reconcile",
            "--manifest",
            str(manifest_path),
            "--projection-root",
            str(projection_root),
            "--systemd-runtime-dir",
            str(systemd_runtime_dir),
            "--quadlet-runtime-dir",
            str(quadlet_runtime_dir),
            "--state",
            str(state_path),
            "--systemctl",
            shutil.which(systemctl) or systemctl,
        ],
        capture_output=True,
        text=True,
        timeout=40,
        check=False,
    )
    if result.returncode:
        raise SystemdReconcileError(result.stderr.strip())
    return json.loads(result.stdout)
