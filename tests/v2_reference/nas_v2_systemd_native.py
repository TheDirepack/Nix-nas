#!/usr/bin/env python3
"""Native systemd projection for Managed Services V2.

systemd owns lifecycle and activation.  Python project environments are owned
by uv.  This module only lowers desired state into declarative unit files and
runtime descriptors for adapters that genuinely need structured argv.
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
from typing import Any

from .nas_v2_quadlet import QuadletProjectionError, validate_staged_projection
from .nas_v2_systemd_attachments import SystemdAttachmentError, attachment_lines


class SystemdProjectionError(RuntimeError):
    """Raised when a V2 service cannot be lowered to systemd."""


APP_ROOT = pathlib.Path("/var/lib/nas-control/apps")


def generate_projection(
    effective: dict[str, Any],
    *,
    output_dir: pathlib.Path,
    systemctl_bin: str,
    uv_bin: str,
    podman_bin: str = "podman",
    compose_provider_bin: str = "podman-compose",
    virsh_bin: str = "virsh",
) -> tuple[dict[pathlib.Path, bytes], dict[str, Any]]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise SystemdProjectionError("V2 systemd projector binary is unavailable")
    try:
        result = subprocess.run(
            [
                runner,
                "systemd-project",
                "--output-dir",
                str(output_dir),
                "--app-root",
                str(APP_ROOT),
                "--runner",
                runner,
                "--systemctl",
                systemctl_bin,
                "--uv",
                uv_bin,
                "--virsh",
                virsh_bin,
                "--podman",
                podman_bin,
                "--compose-provider",
                compose_provider_bin,
                "--podlet",
                os.environ.get("NAS_V2_PODLET_BIN", "podlet"),
            ],
            input=json.dumps(effective),
            capture_output=True,
            text=True,
            timeout=30
            + 245 * sum(service["runtime"]["type"] == "compose" for service in effective["services"].values()),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemdProjectionError(f"unable to launch the V2 systemd projector: {error}") from error
    if result.returncode:
        raise SystemdProjectionError(result.stderr.strip() or "V2 systemd projection failed")
    projected = json.loads(result.stdout)
    files = {
        pathlib.Path(path): base64.b64decode(content, validate=True) for path, content in projected["files"].items()
    }
    manifest = projected["manifest"]
    files[output_dir / "manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return files, manifest


def validate_projection(
    files: dict[pathlib.Path, bytes],
    *,
    systemd_analyze_bin: str,
    quadlet_generator_bin: str | None = None,
    virt_xml_validate_bin: str | None = None,
) -> None:
    args = ["--analyzer", systemd_analyze_bin]
    if quadlet_generator_bin is not None:
        args.extend(("--quadlet", quadlet_generator_bin))
    if virt_xml_validate_bin is not None:
        args.extend(("--libvirt", virt_xml_validate_bin))
    try:
        validate_staged_projection(files, args)
    except QuadletProjectionError as exc:
        raise SystemdProjectionError(str(exc)) from exc


__all__ = [
    "APP_ROOT",
    "SystemdAttachmentError",
    "SystemdProjectionError",
    "attachment_lines",
    "generate_projection",
    "validate_projection",
]
