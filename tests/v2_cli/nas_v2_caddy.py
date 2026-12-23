#!/usr/bin/env python3
"""Caddy projection for Managed Services V2 — bridge to the Go renderer and native validator."""

from __future__ import annotations

import json
import importlib.resources
import os
import shutil
import subprocess
from typing import Any

ADMIN_GROUP = os.environ.get("NAS_IDENTITY_ADMIN_GROUP", "nas_admin")

_POLICY = importlib.resources.files("nas_policy")
IDENTITY_HEADERS = tuple(json.loads(_POLICY.joinpath("identity-headers.json").read_text()))
TRUSTED_IDENTITY_HEADERS = frozenset(IDENTITY_HEADERS)


class CaddyProjectionError(RuntimeError):
    """Raised when a V2 route cannot be represented safely in Caddy."""


def generate_caddyfile(
    effective: dict[str, Any],
    *,
    authentik_upstream: str = "127.0.0.1:1022",
    authentik_path: str = "/identity/",
    lan_host: str = "nas.local",
) -> str:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise CaddyProjectionError("V2 Caddy projector binary is unavailable")
    try:
        with (
            importlib.resources.as_file(_POLICY.joinpath("identity-headers.json")) as registry,
            importlib.resources.as_file(_POLICY.joinpath("proxy-probes.caddy")) as probes,
        ):
            result = subprocess.run(
                [
                    runner,
                    "caddy-project",
                    "--authentik-upstream",
                    authentik_upstream,
                    "--authentik-path",
                    authentik_path,
                    "--lan-host",
                    lan_host,
                    "--admin-group",
                    ADMIN_GROUP,
                    "--identity-headers",
                    str(registry),
                    "--probe-policy",
                    str(probes),
                ],
                input=json.dumps(effective),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CaddyProjectionError(f"unable to launch V2 Caddy projection: {error}") from error
    if result.returncode:
        raise CaddyProjectionError(result.stderr.strip() or "V2 Caddy projection failed")
    return result.stdout


def validate_caddyfile(caddyfile: str, *, caddy_bin: str | None = None, lan_host: str = "nas.local") -> None:
    binary = caddy_bin or shutil.which("caddy")
    if not binary:
        raise CaddyProjectionError("Caddy binary is required for configuration validation")
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise CaddyProjectionError("V2 Caddy validator binary is unavailable")
    try:
        with importlib.resources.as_file(_POLICY.joinpath("proxy-probes.caddy")) as probes:
            result = subprocess.run(
                [runner, "caddy-validate", "--binary", binary, "--lan-host", lan_host, "--probe-policy", str(probes)],
                input=caddyfile,
                capture_output=True,
                text=True,
                timeout=35,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CaddyProjectionError(f"unable to launch V2 Caddy validator: {error}") from error
    if result.returncode:
        raise CaddyProjectionError(result.stderr.strip() or "V2 Caddy validation failed")


class PortalProjectionError(RuntimeError):
    """Raised when portal metadata cannot be projected safely."""


def portal_bytes(effective: dict[str, Any]) -> bytes:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise PortalProjectionError("V2 portal projector binary is unavailable")
    try:
        result = subprocess.run(
            [runner, "portal-project", "--admin-group", ADMIN_GROUP],
            input=json.dumps(effective).encode(),
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PortalProjectionError(f"unable to launch V2 portal projection: {error}") from error
    if result.returncode:
        raise PortalProjectionError(result.stderr.decode().strip() or "V2 portal projection failed")
    return result.stdout


def compile_portal_projection(effective: dict[str, Any]) -> dict[str, Any]:
    return json.loads(portal_bytes(effective))


__all__ = [
    "CaddyProjectionError",
    "generate_caddyfile",
    "validate_caddyfile",
    "PortalProjectionError",
    "compile_portal_projection",
    "portal_bytes",
]
