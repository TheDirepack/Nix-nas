#!/usr/bin/env python3
"""Render Managed Services V2 Quadlet/OCI projections."""

from __future__ import annotations

import os
import base64
import json
import pathlib
import subprocess
from typing import Any


class QuadletProjectionError(RuntimeError):
    """Container runtime cannot be represented faithfully."""


APP_ROOT = pathlib.Path("/var/lib/nas-control/apps")


def render_quadlet(
    effective: dict[str, Any],
    service_id: str,
    service: dict[str, Any],
    *,
    unit_lines: list[str],
    service_lines: list[str],
) -> bytes:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise QuadletProjectionError("V2 Quadlet projector binary is unavailable")
    state = {
        "storageResources": effective.get("storageResources", {}),
        "credentials": effective.get("credentials", {}),
        "networkProfiles": effective.get("networkProfiles", {}),
        "services": {service_id: service},
        "unitLines": unit_lines,
        "serviceLines": service_lines,
    }
    try:
        result = subprocess.run(
            [runner, "quadlet-project", "--service", service_id, "--app-root", str(APP_ROOT)],
            input=json.dumps(state).encode(),
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise QuadletProjectionError(f"unable to launch the V2 Quadlet projector: {error}") from error
    if result.returncode:
        raise QuadletProjectionError(result.stderr.decode(errors="replace").strip() or "V2 Quadlet projection failed")
    return result.stdout


def validate_staged_projection(files: dict[pathlib.Path, bytes], args: list[str]) -> None:
    staged = {
        str(path): base64.b64encode(content).decode("ascii")
        for path, content in files.items()
        if path.suffix
        in {
            ".service",
            ".timer",
            ".target",
            ".socket",
            ".path",
            ".container",
            ".volume",
            ".network",
            ".pod",
            ".kube",
            ".image",
            ".build",
        }
        or (path.parent.name == "vm" and path.suffix == ".xml")
    }
    if not staged:
        return
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise QuadletProjectionError("V2 systemd validator binary is unavailable")
    domains = sum(pathlib.Path(path).suffix == ".xml" for path in staged)
    try:
        result = subprocess.run(
            [runner, "systemd-validate", *args],
            input=json.dumps(staged),
            capture_output=True,
            text=True,
            timeout=65 + domains * 32,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QuadletProjectionError(f"unable to launch the V2 systemd validator: {exc}") from exc
    if result.returncode:
        raise QuadletProjectionError(result.stderr.strip() or "V2 systemd validation failed")


def validate_quadlets(files: dict[pathlib.Path, bytes], *, generator_bin: str) -> None:
    validate_staged_projection(files, ["--quadlet-only", "--quadlet", generator_bin])


__all__ = ["QuadletProjectionError", "render_quadlet", "validate_quadlets"]
