#!/usr/bin/env python3
"""Project V2-owned Podman bridge networks as Quadlet files.

Host VLAN/VRF topology is intentionally absent from this adapter: nmstate owns
that native state before systemd/Quadlet reconciliation begins. This module
only emits the Podman ``.network`` resources needed by managed containers.
"""

from __future__ import annotations

import pathlib
from typing import Any

from .nas_v2_network import PodmanNetworkProjectionError, project_podman_networks


def augment_projection(
    effective: dict[str, Any],
    *,
    output_dir: pathlib.Path,
    files: dict[pathlib.Path, bytes],
    manifest: dict[str, Any],
    firewalld_enabled: bool = True,
) -> None:
    """Add only Podman/Quadlet network resources to a systemd projection."""
    quadlet_links = manifest.get("quadletLinks")
    if not isinstance(quadlet_links, list):
        raise PodmanNetworkProjectionError("systemd projection manifest is missing quadletLinks")
    known = {item.get("target") for item in quadlet_links if isinstance(item, dict)}
    projected = project_podman_networks(effective, firewalld_enabled=firewalld_enabled)
    for entry in projected:
        reference = entry["reference"]
        if reference in known:
            raise PodmanNetworkProjectionError(f"duplicate Quadlet network target {reference!r}")
        source = output_dir / "quadlet" / reference
        files[source] = entry["source"].encode()
        quadlet_links.append({"target": reference, "source": str(source)})
        known.add(reference)

    quadlet_links.sort(key=lambda item: item["target"])


__all__ = ["augment_projection"]
