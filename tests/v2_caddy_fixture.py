"""Effective route fixture for renderer checks that bypass the desired-state compiler."""

from __future__ import annotations

from typing import Any


def caddy_state(
    *,
    service: str = "demo",
    path: str = "/api/",
    target: dict[str, Any] | None = None,
    auth_mode: str = "public",
    proxy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schemaVersion": 3,
        "services": {service: {"enabled": True}},
        "derived": {
            "routes": [
                {
                    "service": service,
                    "route": "web",
                    "authMode": auth_mode,
                    "requiredCapability": f"application.{service}.access" if auth_mode == "identity" else None,
                    "target": target or {"type": "http", "host": "127.0.0.1", "port": 8080},
                    "networks": ["lan"],
                    "exposure": {"type": "path", "paths": [path]},
                    "proxy": proxy or {},
                }
            ]
        },
    }
