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
import re
import subprocess
from typing import Any


class PodmanNetworkProjectionError(RuntimeError):
    pass


class FirewalldProjectionError(RuntimeError):
    pass


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def bridge_interface_name(service_id: str) -> str:
    return f"nv2{hashlib.sha256(service_id.encode()).hexdigest()[:11]}"


def podman_network_name(service_id: str, service: dict[str, Any]) -> str:
    if service.get("workload", {}).get("kind") == "session":
        return f"nas-v2-session-{service_id}"
    return f"nas-v2-{service_id}"


def network_policy(effective: dict[str, Any], service: dict[str, Any]) -> dict[str, Any]:
    if "networkProfile" in service:
        profiles = effective.get("networkProfiles", {})
        policy = profiles.get(service["networkProfile"]) if isinstance(profiles, dict) else None
        if not isinstance(policy, dict):
            raise PodmanNetworkProjectionError("compiled network profile is missing")
        return policy
    policy = service.get("network")
    if isinstance(policy, dict):
        return policy
    return {
        "mode": "host",
        "outboundDefault": "allow",
        "lanAccess": False,
        "allowedHostPorts": [],
        "allowedEgress": [],
    }


def vlan_binding(policy: dict[str, Any]) -> dict[str, Any] | None:
    vid = policy.get("vlanId")
    parent = policy.get("vlanParent")
    if vid is None and parent is None:
        return None
    if vid is None or parent is None:
        raise PodmanNetworkProjectionError("network vlanId and vlanParent must be specified together")
    if not isinstance(vid, int) or isinstance(vid, bool) or not 1 <= vid <= 4094:
        raise PodmanNetworkProjectionError("network vlanId must be an integer from 1 through 4094")
    if not isinstance(parent, str) or _INTERFACE_RE.fullmatch(parent) is None:
        raise PodmanNetworkProjectionError("network vlanParent is not a safe interface name")
    digest = hashlib.sha256(f"{parent}\0{vid}".encode()).hexdigest()[:10]
    return {
        "id": vid,
        "parent": parent,
        "key": digest,
        "table": 1_000_000_000 + (int(digest, 16) % 3_000_000_000),
        "vrfInterface": f"nv2vrf{digest[:7]}",
        "vlanInterface": f"nv2vl{digest[:8]}",
        "vrfProfile": f"nas-v2-vrf-{digest}",
        "vlanProfile": f"nas-v2-vlan-{digest}",
        "unit": f"nas-v2-vlan-{digest}.service",
    }


def _has_listeners(service: dict[str, Any]) -> bool:
    listeners = service.get("listeners", {})
    return isinstance(listeners, dict) and bool(listeners)


def _needs_isolated_firewalld(service: dict[str, Any], policy: dict[str, Any]) -> bool:
    return (
        policy.get("outboundDefault", "allow") != "deny"
        or bool(policy.get("lanAccess"))
        or bool(policy.get("allowedHostPorts"))
        or bool(policy.get("allowedEgress"))
        or bool(service.get("routes"))
        or _has_listeners(service)
    )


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


def _isolated_supported(
    service_id: str,
    service: dict[str, Any],
    policy: dict[str, Any],
    *,
    firewalld_enabled: bool,
) -> None:
    runtime = service.get("runtime")
    runtime_type = runtime.get("type") if isinstance(runtime, dict) else None
    vlan_binding(policy)
    if runtime_type not in {"oci", "quadlet", "compose"}:
        raise PodmanNetworkProjectionError(
            f"isolated service {service_id!r} requires a runtime with a stable V2 bridge; "
            f"runtime {runtime_type!r} is not implemented yet"
        )
    if service.get("workload", {}).get("kind") == "session" and runtime_type != "oci":
        raise PodmanNetworkProjectionError(
            f"session service {service_id!r} currently requires direct OCI runtime for per-instance execution"
        )
    if service.get("workload", {}).get("kind") == "session" and (service.get("routes") or service.get("listeners")):
        raise PodmanNetworkProjectionError(
            f"session service {service_id!r} cannot expose fixed routes/listeners because concurrent instances "
            "require per-instance endpoints"
        )
    if _needs_isolated_firewalld(service, policy) and not firewalld_enabled:
        raise PodmanNetworkProjectionError(
            f"isolated service {service_id!r} requires the V2 firewalld policy projection in the same apply transaction"
        )


def quadlet_network_reference(
    effective: dict[str, Any],
    service_id: str,
    service: dict[str, Any],
    *,
    firewalld_enabled: bool = True,
) -> str:
    policy = network_policy(effective, service)
    mode = policy.get("mode", "host")
    vlan = vlan_binding(policy)
    if mode == "none":
        if service.get("listeners") or service.get("routes"):
            raise PodmanNetworkProjectionError(f"service {service_id!r} network=none cannot expose listeners/routes")
        if policy.get("allowedHostPorts") or policy.get("allowedEgress") or policy.get("lanAccess") or vlan is not None:
            raise PodmanNetworkProjectionError(f"service {service_id!r} network=none cannot contain network exceptions")
        return "none"
    if mode == "host":
        if (
            policy.get("outboundDefault", "allow") != "allow"
            or bool(policy.get("lanAccess"))
            or bool(policy.get("allowedHostPorts"))
            or bool(policy.get("allowedEgress"))
            or vlan is not None
        ):
            raise PodmanNetworkProjectionError(
                f"host-network service {service_id!r} restrictions are not safely attributable to one workload"
            )
        return "host"
    if mode != "isolated":
        raise PodmanNetworkProjectionError(f"unsupported network mode {mode!r}")
    _isolated_supported(service_id, service, policy, firewalld_enabled=firewalld_enabled)
    prefix = "nas-v2-snet" if service.get("workload", {}).get("kind") == "session" else "nas-v2-net"
    return f"{prefix}-{service_id}.network"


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
    "network_policy",
    "podman_network_name",
    "quadlet_network_reference",
    "remote_admin_policy_name",
    "requires_firewalld",
    "route_policy_name",
    "vlan_binding",
    "world_policy_name",
    "zone_name",
]
