#!/usr/bin/env python3
"""Compile Managed Services V2 network policy for native runtimes.

Host VLAN/VRF topology is reconciled by nmstate, Podman bridge networks are
owned by Quadlet, and firewalld activation is handled by
``nas-v2 firewalld-reconcile``. This module contains only the shared network
policy helpers and direct native firewalld object compiler.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
from typing import Any


class PodmanNetworkProjectionError(RuntimeError):
    pass


class FirewalldProjectionError(RuntimeError):
    pass


def bridge_interface_name(service_id: str) -> str:
    return f"nv2{hashlib.sha256(service_id.encode()).hexdigest()[:11]}"


def _native_network(command: str, effective: dict[str, Any], *args: str) -> Any:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise PodmanNetworkProjectionError("V2 network projector binary is unavailable")
    try:
        result = subprocess.run(
            [runner, command, *args],
            input=json.dumps(effective),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PodmanNetworkProjectionError(f"unable to launch the V2 network projector: {error}") from error
    if result.returncode:
        raise PodmanNetworkProjectionError(result.stderr.strip() or "V2 network projection failed")
    return json.loads(result.stdout)


def requires_firewalld(effective: dict[str, Any]) -> bool:
    return _native_network("firewall-project", effective, "--scope", "required")


def project_podman_networks(effective: dict[str, Any], *, firewalld_enabled: bool = True) -> list[dict[str, Any]]:
    return _native_network("podman-networks", effective, f"--firewalld={str(firewalld_enabled).lower()}")


def _digest(service_id: str) -> str:
    return hashlib.sha256(service_id.encode()).hexdigest()[:12]


def zone_name(service_id: str) -> str:
    return f"nv2z{_digest(service_id)}"


def host_policy_name(service_id: str) -> str:
    return f"nv2h{_digest(service_id)}"


def lan_policy_name(service_id: str) -> str:
    return f"nv2l{_digest(service_id)}"


def world_policy_name(service_id: str) -> str:
    return f"nv2w{_digest(service_id)}"


def route_policy_name(service_id: str) -> str:
    return f"nv2r{_digest(service_id)}"


def listener_policy_name(service_id: str) -> str:
    return f"nv2i{_digest(service_id)}"


# Host-network services share one lan_zone -> HOST policy space, so a per-service
# DROP policy would drop every other service's ports. One aggregate policy keeps
# the union of declared listeners attributable through ``owners`` below.
_HOST_LISTENER_POLICY_ID = ":host-listeners"


def host_listener_policy_name() -> str:
    return listener_policy_name(_HOST_LISTENER_POLICY_ID)


def remote_admin_policy_name() -> str:
    return f"nv2m{_digest('remote-admin')}"


def compile_projection(effective: dict[str, Any], *, lan_zone: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    try:
        manifest = _native_network("firewall-project", effective, "--lan-zone", lan_zone)
    except PodmanNetworkProjectionError as error:
        raise FirewalldProjectionError(str(error)) from error
    objects = {
        f"{'zones' if entry['kind'] == 'zone' else 'policies'}/{entry['name']}": entry for entry in manifest["objects"]
    }
    return objects, manifest


def materialize_projection(
    effective: dict[str, Any], *, output_dir: pathlib.Path, lan_zone: str
) -> list[tuple[pathlib.Path, bytes, int]]:
    _objects, manifest = compile_projection(effective, lan_zone=lan_zone)
    # The native reconciler consumes exactly this projection. No XML files,
    # XML-to-command conversion, or independent firewall rule database.
    return [(output_dir / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(), 0o640)]


__all__ = [
    "FirewalldProjectionError",
    "PodmanNetworkProjectionError",
    "bridge_interface_name",
    "compile_projection",
    "host_listener_policy_name",
    "host_policy_name",
    "lan_policy_name",
    "listener_policy_name",
    "materialize_projection",
    "project_podman_networks",
    "remote_admin_policy_name",
    "requires_firewalld",
    "route_policy_name",
    "world_policy_name",
    "zone_name",
]
