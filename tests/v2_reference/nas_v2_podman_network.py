#!/usr/bin/env python3
"""Project V2-owned Podman bridge networks as Quadlet files.

Host VLAN/VRF topology is intentionally absent from this adapter: nmstate owns
that native state before systemd/Quadlet reconciliation begins. This module
only emits the Podman ``.network`` resources needed by managed containers.
"""

from __future__ import annotations

import pathlib
from typing import Any

from .nas_v2_network import PodmanNetworkProjectionError, _native_network


def _attach_compose_dependency(
    *,
    service_id: str,
    owner: str,
    dependency: str,
    files: dict[pathlib.Path, bytes],
    manifest: dict[str, Any],
) -> None:
    links = manifest.get("links")
    if not isinstance(links, list):
        raise PodmanNetworkProjectionError("systemd projection manifest is missing links")
    source = next(
        (
            pathlib.Path(item["source"])
            for item in links
            if isinstance(item, dict) and item.get("target") == owner and isinstance(item.get("source"), str)
        ),
        None,
    )
    if source is None or source not in files:
        raise PodmanNetworkProjectionError(
            f"isolated Compose service {service_id!r} is missing its generated systemd owner source"
        )
    files[source] += f"\n[Unit]\nRequires={dependency}\nAfter={dependency}\n".encode()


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
    projected = _native_network("podman-networks", effective, f"--firewalld={str(firewalld_enabled).lower()}")
    for entry in projected:
        reference = entry["reference"]
        if reference in known:
            raise PodmanNetworkProjectionError(f"duplicate Quadlet network target {reference!r}")
        source = output_dir / "quadlet" / reference
        files[source] = entry["source"].encode()
        quadlet_links.append({"target": reference, "source": str(source)})
        known.add(reference)
        if dependency := entry.get("dependency"):
            _attach_compose_dependency(
                service_id=reference.removeprefix("nas-v2-net-").removesuffix(".network"),
                owner=entry["owner"],
                dependency=dependency,
                files=files,
                manifest=manifest,
            )

    quadlet_links.sort(key=lambda item: item["target"])


__all__ = ["augment_projection"]
