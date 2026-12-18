#!/usr/bin/env python3
"""Compile and render Managed Services V2 for the transactional apply worker."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any

from .nas_v2_backup import compile_backup_projection
from .nas_v2_caddy import generate_caddyfile, portal_bytes, validate_caddyfile
from .nas_v2_compiler import (
    DEFAULT_PLATFORM_PATH,
    DEFAULT_SCHEMA_PATH,
    DEFAULT_SPEC_PATH,
    ManagedServicesV2Error,
    compile_snapshot,
)
from .nas_v2_editor import authority_lock
from .nas_v2_history import record_desired_locked
from .nas_v2_network import PodmanNetworkProjectionError, requires_firewalld
from .nas_v2_network import materialize_projection as materialize_firewalld_projection
from .nas_v2_podman_network import augment_projection as augment_podman_networks
from .nas_v2_systemd_native import SystemdProjectionError
from .nas_v2_systemd_native import generate_projection as generate_systemd_projection
from .nas_v2_systemd_native import validate_projection as validate_systemd_projection

# The reference worker creates real directories, even during a failed apply.
_app_fixture = tempfile.TemporaryDirectory(prefix="nas-v2-apps-")
_SERVICE_APP_ROOT = pathlib.Path(_app_fixture.name)


def verify_budget_revision(raw: bytes) -> None:
    packet = os.environ.get("NAS_V2_APPLY_BUDGET")
    if packet:
        value = json.loads(pathlib.Path(packet).read_text())
        if value.get("desiredSha256") != hashlib.sha256(raw).hexdigest():
            raise ValueError("desired state changed after apply budgeting; retry reconciliation")


@dataclass(frozen=True)
class ApplyPaths:
    desired: pathlib.Path = DEFAULT_SPEC_PATH
    schema: pathlib.Path = DEFAULT_SCHEMA_PATH
    platform: pathlib.Path | None = DEFAULT_PLATFORM_PATH
    effective: pathlib.Path = pathlib.Path("/run/nas-control/effective.json")
    plan: pathlib.Path = pathlib.Path("/run/nas-control/plan.json")
    history_repository: pathlib.Path | None = None
    git_bin: str = "git"
    unpublished_generation: bool = False


@dataclass(frozen=True)
class CaddyProjection:
    output: pathlib.Path
    caddy_bin: str
    authentik_upstream: str = "127.0.0.1:1022"
    authentik_path: str = "/identity/"
    lan_host: str = "nas.local"


@dataclass(frozen=True)
class SystemdProjection:
    output_dir: pathlib.Path
    systemd_analyze_bin: str
    systemctl_bin: str
    uv_bin: str
    quadlet_generator_bin: str | None = None
    podman_bin: str = "podman"
    compose_provider_bin: str = "podman-compose"
    virsh_bin: str = "virsh"
    virt_xml_validate_bin: str | None = None
    vlan_parent: str | None = field(default_factory=lambda: os.environ.get("NAS_V2_VLAN_PARENT"))


@dataclass(frozen=True)
class BackupProjection:
    inventory: pathlib.Path
    restic_paths: pathlib.Path


@dataclass(frozen=True)
class FirewalldProjection:
    output_dir: pathlib.Path
    lan_zone: str


@dataclass(frozen=True)
class PortalProjection:
    output: pathlib.Path


def _add_source_watches(
    effective: dict[str, Any],
    *,
    output_dir: pathlib.Path,
    files: dict[pathlib.Path, bytes],
    manifest: dict[str, Any],
    systemd_analyze_bin: str = "",
) -> None:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise SystemdProjectionError("V2 source watch binary is unavailable")
    try:
        result = subprocess.run(
            [runner, "source-watches", "--app-root", str(_SERVICE_APP_ROOT), "--systemd-analyze", systemd_analyze_bin],
            input=json.dumps({"services": effective["services"]}),
            capture_output=True,
            text=True,
            timeout=35,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemdProjectionError(f"unable to launch V2 source watches: {error}") from error
    if result.returncode:
        raise SystemdProjectionError(result.stderr.strip() or "V2 source watch projection failed")
    try:
        watches = json.loads(result.stdout)
    except ValueError as error:
        raise SystemdProjectionError("V2 source watch projector returned invalid JSON") from error

    links, owned, start = (manifest.get(key) for key in ("links", "ownedUnits", "startUnits"))
    if not isinstance(links, list) or not isinstance(owned, list) or not isinstance(start, list):
        raise SystemdProjectionError("systemd projection manifest is missing lifecycle fields")
    known = {link["target"] for link in links}
    for unit, content in watches.items():
        if unit in known:
            raise SystemdProjectionError(f"duplicate systemd source watch target {unit!r}")
        unit_path = output_dir / "units" / unit
        files[unit_path] = content.encode()
        links.append({"target": unit, "source": str(unit_path)})
        owned.append(unit)
        start.append(unit)

    links.sort(key=lambda link: link["target"])
    owned[:] = sorted(set(owned))
    start[:] = sorted(set(start))


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _bind_platform_vlan_parent(effective: dict[str, Any], vlan_parent: str | None) -> dict[str, Any]:
    """Bind host-owned trunk configuration to active VLAN policies for native projection only."""
    services = effective.get("services")
    profiles = effective.get("networkProfiles")
    if not isinstance(services, dict) or not isinstance(profiles, dict):
        return effective

    direct_services: set[str] = set()
    referenced_profiles: set[str] = set()
    for service_id, service in services.items():
        if not isinstance(service, dict) or not service.get("managed", True) or not service.get("enabled", True):
            continue
        profile_id = service.get("networkProfile")
        if isinstance(profile_id, str):
            policy = profiles.get(profile_id)
            if isinstance(policy, dict) and "vlanId" in policy:
                referenced_profiles.add(profile_id)
            continue
        policy = service.get("network")
        if isinstance(policy, dict) and "vlanId" in policy:
            direct_services.add(service_id)

    if not direct_services and not referenced_profiles:
        return effective
    if not vlan_parent:
        raise SystemdProjectionError(
            "network.vlanId requires host platform configuration nas.networking.applicationVlanParent"
        )

    bound = copy.deepcopy(effective)
    bound_services = bound["services"]
    bound_profiles = bound["networkProfiles"]
    for service_id in direct_services:
        bound_services[service_id]["network"]["vlanParent"] = vlan_parent
    for profile_id in referenced_profiles:
        bound_profiles[profile_id]["vlanParent"] = vlan_parent
    return bound


_V2_OWNED_DIRS = {
    "units",
    "descriptors",
    "networks",
    "policies",
    "zones",
    "quadlet",
    "compose",
    "vm",
}
_V2_STALE_SUFFIXES = (".service", ".timer", ".target", ".path", ".network", ".container", ".json")


def _is_v2_stale_candidate(path: pathlib.Path, root: pathlib.Path) -> bool:
    name = path.name
    if name.startswith("nas-v2-"):
        return True
    if name.endswith(_V2_STALE_SUFFIXES):
        return True
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    if rel.parts and rel.parts[0] in _V2_OWNED_DIRS:
        return True
    for part in rel.parts[:-1]:
        if part in _V2_OWNED_DIRS:
            return True
    return False


def _projection_stale_files(root: pathlib.Path, current: set[pathlib.Path]) -> set[pathlib.Path]:
    """Return stale regular files beneath a fully V2-owned projection root."""
    try:
        entries = list(root.rglob("*"))
    except FileNotFoundError:
        return set()
    stale: set[pathlib.Path] = set()
    for path in entries:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise SystemdProjectionError(f"unexpected non-regular entry in V2 projection root: {path}")
        if path not in current and _is_v2_stale_candidate(path, root):
            stale.add(path)
    return stale


def _run_worker(request: dict[str, Any], lock_fd: int | None) -> None:
    result = subprocess.run(
        ["nas-v2-apply-worker"],
        input=json.dumps(request),
        text=True,
        stderr=subprocess.PIPE,
        check=False,
        pass_fds=() if lock_fd is None else (lock_fd,),
    )
    if result.returncode:
        raise SystemdProjectionError(result.stderr.strip() or f"apply worker exited {result.returncode}")


def _would_change(path: pathlib.Path, data: bytes, mode: int) -> bool:
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise SystemdProjectionError(f"unexpected non-regular projection destination: {path}")
        return stat.S_IMODE(info.st_mode) & 0o777 != mode or path.read_bytes() != data
    except FileNotFoundError:
        return True


def _compile_paths_inner(paths: ApplyPaths) -> tuple[dict[str, Any], dict[str, Any]]:
    with paths.desired.open("rb") as source:
        desired_bytes = source.read((16 << 20) + 1)
    if len(desired_bytes) > 16 << 20:
        raise ManagedServicesV2Error("V2 desired state exceeds 16 MiB", code="yaml-size")
    verify_budget_revision(desired_bytes)
    compiled = compile_snapshot(desired_bytes, schema_path=paths.schema, platform_path=paths.platform, with_plan=True)
    return compiled["effective"], compiled["plan"]


def compile_paths(paths: ApplyPaths) -> tuple[dict[str, Any], dict[str, Any]]:
    with authority_lock(paths.desired):
        return _compile_paths_inner(paths)


def _caddy_bytes(effective: dict[str, Any], projection: CaddyProjection) -> bytes:
    content = generate_caddyfile(
        effective,
        authentik_upstream=projection.authentik_upstream,
        authentik_path=projection.authentik_path,
        lan_host=projection.lan_host,
    )
    validate_caddyfile(content, caddy_bin=projection.caddy_bin, lan_host=projection.lan_host)
    return content.encode("utf-8")


def _systemd_files(
    effective: dict[str, Any],
    projection: SystemdProjection,
    *,
    firewalld_enabled: bool,
) -> list[tuple[pathlib.Path, bytes, int]]:
    projection_effective = _bind_platform_vlan_parent(effective, projection.vlan_parent)
    try:
        generated, manifest = generate_systemd_projection(
            projection_effective,
            output_dir=projection.output_dir,
            systemctl_bin=projection.systemctl_bin,
            uv_bin=projection.uv_bin,
            podman_bin=projection.podman_bin,
            compose_provider_bin=projection.compose_provider_bin,
            virsh_bin=projection.virsh_bin,
        )
        augment_podman_networks(
            projection_effective,
            output_dir=projection.output_dir,
            files=generated,
            manifest=manifest,
            firewalld_enabled=firewalld_enabled,
        )
        _add_source_watches(
            projection_effective,
            output_dir=projection.output_dir,
            files=generated,
            manifest=manifest,
            systemd_analyze_bin=projection.systemd_analyze_bin,
        )
    except PodmanNetworkProjectionError as exc:
        raise SystemdProjectionError(str(exc)) from exc
    generated[projection.output_dir / "manifest.json"] = _json_bytes(manifest)
    validate_systemd_projection(
        generated,
        systemd_analyze_bin=projection.systemd_analyze_bin,
        quadlet_generator_bin=projection.quadlet_generator_bin,
        virt_xml_validate_bin=projection.virt_xml_validate_bin,
    )
    return [(path, content, 0o644) for path, content in generated.items()]


def _backup_files(
    effective: dict[str, Any],
    projection: BackupProjection,
) -> list[tuple[pathlib.Path, bytes, int]]:
    inventory, restic_paths = compile_backup_projection(effective)
    return [
        (projection.inventory, inventory, 0o640),
        (projection.restic_paths, restic_paths, 0o640),
    ]


def _firewalld_files(
    effective: dict[str, Any],
    projection: FirewalldProjection,
) -> list[tuple[pathlib.Path, bytes, int]]:
    return materialize_firewalld_projection(
        effective,
        output_dir=projection.output_dir,
        lan_zone=projection.lan_zone,
    )


def _service_storage_dirs(effective: dict[str, Any]) -> list[pathlib.Path]:
    """Return host paths that must exist for each V2 service's ZFS-backed storage."""
    dirs: list[pathlib.Path] = []
    for service_id, service in effective.get("services", {}).items():
        if not isinstance(service_id, str) or not service_id:
            continue
        dirs.append(_SERVICE_APP_ROOT / service_id)
        runtime = service.get("runtime") if isinstance(service, dict) else None
        if isinstance(runtime, dict) and runtime.get("type") in {"quadlet", "compose", "vm"}:
            source = runtime.get("source")
            if isinstance(source, str) and source:
                try:
                    parent = pathlib.Path(source).parent
                    if str(parent).startswith(str(_SERVICE_APP_ROOT)):
                        dirs.append(parent)
                except Exception:
                    continue
        if isinstance(runtime, dict) and runtime.get("type") == "python":
            deps = runtime.get("dependencies", {})
            req = deps.get("requirementsFile") if isinstance(deps, dict) else None
            if isinstance(req, str) and req.startswith(str(_SERVICE_APP_ROOT)):
                try:
                    dirs.append(pathlib.Path(req).parent)
                except Exception:
                    continue
            entry = runtime.get("entrypoint", {})
            script = entry.get("script") if isinstance(entry, dict) else None
            if isinstance(script, str) and script.startswith(str(_SERVICE_APP_ROOT)):
                try:
                    dirs.append(pathlib.Path(script).parent)
                except Exception:
                    continue
        rt = runtime.get("type") if isinstance(runtime, dict) else None
        if rt in {"oci", "quadlet", "compose"}:
            dirs.append(_SERVICE_APP_ROOT / service_id / "containers")
        if rt == "vm":
            dirs.append(_SERVICE_APP_ROOT / service_id / "vms")
    seen: set[pathlib.Path] = set()
    uniq: list[pathlib.Path] = []
    for directory in dirs:
        if directory not in seen:
            seen.add(directory)
            uniq.append(directory)
    return uniq


def _ensure_service_dirs(effective: dict[str, Any], lock_fd: int | None = None) -> None:
    _run_worker({"storage": [str(path) for path in _service_storage_dirs(effective)]}, lock_fd)


def apply(
    paths: ApplyPaths = ApplyPaths(),
    *,
    caddy: CaddyProjection | None = None,
    systemd: SystemdProjection | None = None,
    backup: BackupProjection | None = None,
    firewalld: FirewalldProjection | None = None,
    portal: PortalProjection | None = None,
) -> dict[str, Any]:
    with authority_lock(paths.desired) as lock_fd:
        if paths.unpublished_generation and paths.history_repository is None:
            raise SystemdProjectionError("unpublished generation requires guarded history authority")
        if os.environ.get("NAS_V2_APPLY_BUDGET"):
            verify_budget_revision(paths.desired.read_bytes())
        desired_revision: str | None = None
        if paths.history_repository is not None:
            history = record_desired_locked(
                authority=paths.desired,
                repository=paths.history_repository,
                git_bin=paths.git_bin,
                lock_fd=lock_fd,
            )
            desired_revision = str(history["head"])

        effective, plan = _compile_paths_inner(paths)
        if desired_revision is not None:
            plan["desiredRevision"] = desired_revision
        _ensure_service_dirs(effective, lock_fd)
        try:
            needs_firewalld = requires_firewalld(effective)
        except PodmanNetworkProjectionError as exc:
            raise SystemdProjectionError(str(exc)) from exc
        if needs_firewalld and firewalld is None:
            raise SystemdProjectionError(
                "desired state requires V2 firewalld policy, but this apply transaction has no firewalld projection"
            )

        files: list[tuple[pathlib.Path, bytes, int]] = [
            (paths.effective, _json_bytes(effective), 0o640),
        ]
        stale: set[pathlib.Path] = set()
        if caddy is not None:
            files.append((caddy.output, _caddy_bytes(effective, caddy), 0o644))
        if portal is not None:
            files.append((portal.output, portal_bytes(effective), 0o644))
        if systemd is not None:
            systemd_files = _systemd_files(effective, systemd, firewalld_enabled=firewalld is not None)
            files.extend(systemd_files)
            current_systemd_paths = {path for path, _content, _mode in systemd_files}
            stale.update(_projection_stale_files(systemd.output_dir, current_systemd_paths))
        if backup is not None:
            files.extend(_backup_files(effective, backup))
        if firewalld is not None:
            files.extend(_firewalld_files(effective, firewalld))

        if paths.unpublished_generation:
            predicted = {path for path, _data, _mode in files} | {paths.plan}
            plan["changedFiles"] = sorted(map(str, predicted))
            plan_bytes = _json_bytes(plan)
        else:
            predicted = {path for path, data, mode in files if _would_change(path, data, mode)}
            predicted.update(path for path in stale if path.exists())
            plan["changedFiles"] = sorted(map(str, predicted))
            plan_bytes = _json_bytes(plan)
            if _would_change(paths.plan, plan_bytes, 0o640):
                predicted.add(paths.plan)
                plan["changedFiles"] = sorted(map(str, predicted))
                with_plan = _json_bytes(plan)
                if _would_change(paths.plan, with_plan, 0o640):
                    plan_bytes = with_plan
                else:
                    # Settle on the plan that omits itself when the other entries match.
                    plan["changedFiles"] = [path for path in plan["changedFiles"] if path != str(paths.plan)]

        files.append((paths.plan, plan_bytes, 0o640))
        _run_worker(
            {
                "bundle": {
                    "files": [
                        {"path": str(path), "data": base64.b64encode(data).decode("ascii"), "mode": mode}
                        for path, data, mode in files
                    ],
                    "remove": sorted(map(str, stale)),
                    "changed": sorted(map(str, predicted)),
                    "unpublished": paths.unpublished_generation,
                }
            },
            lock_fd,
        )
        return plan


__all__ = [
    "ApplyPaths",
    "BackupProjection",
    "CaddyProjection",
    "FirewalldProjection",
    "ManagedServicesV2Error",
    "PortalProjection",
    "SystemdProjection",
    "apply",
    "compile_paths",
]
