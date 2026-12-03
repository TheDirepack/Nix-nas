#!/usr/bin/env python3
"""Combine native session and systemd projections into one generation manifest."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
from typing import Any

from .nas_v2_systemd_native import generate_projection as generate_base_projection


class SessionProjectionError(RuntimeError):
    """Raised when a session definition cannot be represented safely."""


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _project_sessions(effective: dict[str, Any], systemctl_bin: str, podman_bin: str) -> list[dict[str, Any]]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise SessionProjectionError("V2 session projector binary is unavailable")
    try:
        result = subprocess.run(
            [runner, "session-project", "--systemctl", systemctl_bin, "--podman", podman_bin],
            input=json.dumps(effective),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SessionProjectionError(f"unable to launch the V2 session projector: {error}") from error
    if result.returncode:
        raise SessionProjectionError(result.stderr.strip() or "V2 session projection failed")
    return json.loads(result.stdout)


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
    services = {
        service_id: service
        for service_id, service in effective["services"].items()
        if service["workload"]["kind"] != "session"
    }
    sessions = (
        _project_sessions(effective, systemctl_bin, podman_bin) if len(services) != len(effective["services"]) else []
    )
    files, manifest = generate_base_projection(
        {**effective, "services": services},
        output_dir=output_dir,
        systemctl_bin=systemctl_bin,
        uv_bin=uv_bin,
        podman_bin=podman_bin,
        compose_provider_bin=compose_provider_bin,
        virsh_bin=virsh_bin,
    )
    owned = set(manifest["ownedUnits"])
    stop = set(manifest["stopUnits"])
    for session in sessions:
        target = session["target"]
        owned.add(target)
        if "descriptor" not in session:
            stop.add(target)
            continue
        descriptor_path = output_dir / "descriptors" / f"{session['serviceId']}.session.json"
        target_path = output_dir / "units" / target
        files[descriptor_path] = _json_bytes(session["descriptor"])
        files[target_path] = session["unit"].encode()
        manifest["links"].append({"target": target, "source": str(target_path)})
        manifest["fingerprints"][target] = session["fingerprint"]

    manifest["links"].sort(key=lambda item: item["target"])
    manifest["ownedUnits"] = sorted(owned)
    manifest["stopUnits"] = sorted(stop)
    files[output_dir / "manifest.json"] = _json_bytes(manifest)
    return files, manifest


__all__ = ["SessionProjectionError", "generate_projection"]
