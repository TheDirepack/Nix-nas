#!/usr/bin/env python3
"""Compile Managed Services V2 network policy for native runtimes.

Host VLAN/VRF topology is reconciled by nmstate, Podman bridge networks are
owned by Quadlet, and firewalld activation is handled by
``nas-v2 firewalld-reconcile``. This module contains only the shared network
policy helpers and direct native firewalld object compiler.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any


class PodmanNetworkProjectionError(RuntimeError):
    pass


class FirewalldProjectionError(RuntimeError):
    pass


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


# Host-network services share one lan_zone -> HOST policy space, so a per-service
# DROP policy would drop every other service's ports. One aggregate policy keeps
# the union of declared listeners attributable through ``owners`` below.
_HOST_LISTENER_POLICY_ID = ":host-listeners"


def compile_projection(effective: dict[str, Any], *, lan_zone: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    try:
        manifest = _native_network("firewall-project", effective, "--lan-zone", lan_zone)
    except PodmanNetworkProjectionError as error:
        raise FirewalldProjectionError(str(error)) from error
    objects = {
        f"{'zones' if entry['kind'] == 'zone' else 'policies'}/{entry['name']}": entry for entry in manifest["objects"]
    }
    return objects, manifest


__all__ = ["FirewalldProjectionError", "PodmanNetworkProjectionError", "compile_projection"]
