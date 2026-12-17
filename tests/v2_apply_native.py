"""Configure isolated fixture paths and invoke the installed V2 reconciler."""

from __future__ import annotations

import os
import pathlib
import subprocess

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]


def apply_configuration(root: pathlib.Path, *, history: bool) -> tuple[dict[str, str], pathlib.Path]:
    runtime = root / "runtime"
    runtime.mkdir()
    desired = root / "services.yaml"
    desired.write_text("schemaVersion: 3\nservices: {}\n")
    platform = root / "platform-capabilities.json"
    platform.write_text('{"schemaVersion": 1, "capabilities": {}}\n')
    policy = ROOT / "services/nas_policy"
    env = {
        **os.environ,
        "NAS_V2_DESIRED": str(desired),
        "NAS_V2_SCHEMA": str(ROOT / "schemas/managed-services-v3.schema.json"),
        "NAS_V2_PLATFORM": str(platform),
        "NAS_V2_APP_ROOT": str(root / "apps"),
        "NAS_V2_EFFECTIVE": str(runtime / "effective.json"),
        "NAS_V2_PLAN": str(runtime / "plan.json"),
        "NAS_V2_CADDY": str(runtime / "caddy-managed.conf"),
        "NAS_V2_PORTAL": str(runtime / "portal.json"),
        "NAS_V2_SYSTEMD": str(runtime / "systemd"),
        "NAS_V2_BACKUP_INVENTORY": str(runtime / "backup-resources.json"),
        "NAS_V2_RESTIC_PATHS": str(runtime / "restic-v2-paths"),
        "NAS_V2_FIREWALLD": str(runtime / "firewalld"),
        "NAS_V2_FIREWALLD_ENABLED": "0",
        "NAS_V2_HISTORY_REPOSITORY": str(root / "history.git") if history else "",
        "NAS_V2_GENERATION_READER_GROUP": "",
        "NAS_V2_APPLY_BUDGET": "",
        "NAS_V2_CADDY_BIN": "/bin/true",
        "NAS_V2_IDENTITY_HEADERS": str(policy / "identity-headers.json"),
        "NAS_V2_PROBE_POLICY": str(policy / "proxy-probes.caddy"),
        "NAS_V2_SYSTEMD_ANALYZE_BIN": "/bin/true",
        "NAS_V2_SYSTEMCTL_BIN": "/bin/true",
        "NAS_V2_VLAN_PARENT": "",
        "NAS_V2_GIT_BIN": "git",
        "NAS_V2_LAN_ZONE": "nas-lan",
    }
    return env, desired


def apply(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([binary("nas-v2"), "apply"], env=env, capture_output=True, text=True, timeout=30, check=False)
