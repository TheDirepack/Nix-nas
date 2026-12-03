"""Reference model for operation-order fixtures that still patch Python subprocesses."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
from typing import Any

from tests.v2_reference.nas_v2_backup import (
    BackupProjectionError,
    BackupVerificationError,
    compile_backup_projection,
    verify,
)


class BackupRuntimeError(RuntimeError):
    """Raised when a native backup consistency operation cannot be completed safely."""


def _validate_absolute_path(value: Any) -> pathlib.PurePosixPath | None:
    if not isinstance(value, str) or any(c in value for c in ("\x00", "\r", "\n")):
        return None
    candidate = pathlib.PurePosixPath(value)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    return candidate


def _safe_absolute_path(value: Any, *, label: str) -> str:
    if _validate_absolute_path(value) is None:
        raise BackupProjectionError(f"{label} is not a safe absolute path")
    assert isinstance(value, str)
    return value


BACKUP_STAGING_ROOT = pathlib.Path("/run/nas-control/backup-staging")


def _runtime_safe_absolute_path(value: Any, *, label: str) -> str:
    try:
        return _safe_absolute_path(value, label=label)
    except BackupProjectionError:
        raise BackupRuntimeError(f"{label} is not a safe absolute path") from None


def _validate_staged_artifact_path(resource_id: str, artifact_path: str, artifact_resource: str) -> pathlib.Path:
    candidate = pathlib.Path(artifact_path)
    if BACKUP_STAGING_ROOT.is_symlink():
        raise BackupRuntimeError(f"staging root {BACKUP_STAGING_ROOT} must not be a symlink")
    if candidate.is_symlink():
        raise BackupRuntimeError(f"native-dump artifact path {artifact_path!r} must not be a symlink")
    try:
        resolved = candidate.resolve(strict=False)
        staging_resolved = BACKUP_STAGING_ROOT.resolve(strict=False)
        resolved.relative_to(staging_resolved)
    except ValueError as exc:
        raise BackupRuntimeError(
            f"native-dump artifact path {artifact_path!r} escapes staging root {BACKUP_STAGING_ROOT}"
        ) from exc
    allowed_names = {resource_id, artifact_resource}
    if candidate.name not in allowed_names:
        raise BackupRuntimeError(
            f"native-dump artifact path {artifact_path!r} must be {BACKUP_STAGING_ROOT}/<resource-id> derived from {resource_id!r}"
        )
    try:
        candidate.parent.resolve(strict=False).relative_to(staging_resolved)
        if candidate.parent.resolve(strict=False) != staging_resolved:
            raise BackupRuntimeError(
                f"native-dump artifact path {artifact_path!r} must be directly under staging root {BACKUP_STAGING_ROOT}"
            )
    except ValueError as exc:
        raise BackupRuntimeError(
            f"native-dump artifact path {artifact_path!r} escapes staging root {BACKUP_STAGING_ROOT}"
        ) from exc
    return candidate


def _remove_staged_artifact(artifact_path: str) -> None:
    candidate = pathlib.Path(_runtime_safe_absolute_path(artifact_path, label="native-dump artifact path"))
    if BACKUP_STAGING_ROOT.is_symlink():
        raise BackupRuntimeError(f"staging root {BACKUP_STAGING_ROOT} must not be a symlink")
    try:
        staging_resolved = BACKUP_STAGING_ROOT.resolve(strict=False)
        if candidate.parent.resolve(strict=False) != staging_resolved:
            raise BackupRuntimeError(
                f"native-dump artifact path {artifact_path!r} must be directly under staging root {BACKUP_STAGING_ROOT}"
            )
        # Inspect only the parent: a replaced artifact symlink is unlinked, never followed.
        if not candidate.is_symlink() and candidate.is_dir():
            shutil.rmtree(candidate)
        else:
            candidate.unlink(missing_ok=True)
    except OSError as exc:
        raise BackupRuntimeError(f"unable to clean native-dump artifact {candidate!r}: {exc}") from exc


# ---------------------------------------------------------------------------
# Native-dump resolution
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Backup runtime (prepare / cleanup)
# ---------------------------------------------------------------------------


def _load_json(path: pathlib.Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise BackupRuntimeError(f"{path} must contain a JSON object")
    return value


def _write_atomic(path: pathlib.Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = pathlib.Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        # fsync parent directory to ensure rename durability.
        try:
            d_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(d_fd)
            finally:
                os.close(d_fd)
        except OSError:
            pass
    finally:
        tmp.unlink(missing_ok=True)


def _run(argv: list[str], timeout: int = 60) -> str:
    try:
        result = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise BackupRuntimeError(f"native backup command timed out after {timeout}s: {' '.join(argv)}") from exc
    except OSError as exc:
        raise BackupRuntimeError(f"unable to execute native backup command {' '.join(argv)}: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise BackupRuntimeError(f"native backup command failed: {detail}")
    return result.stdout.strip()


_ABSENCE_MARKERS = ("does not exist", "no such", "not found", "no dataset", "dataset does not exist")


def _zfs_snapshot_exists(zfs_bin: str, reference: str) -> bool:
    try:
        _run([zfs_bin, "list", reference])
    except BackupRuntimeError as exc:
        # An execution failure (e.g. missing binary) says nothing about whether
        # the snapshot exists; re-raise so the prepare failure handler keeps
        # recording the failure and proceeds to the remaining cleanup steps.
        if isinstance(exc.__cause__, OSError):
            raise
        if any(marker in str(exc).lower() for marker in _ABSENCE_MARKERS):
            return False
        raise
    return True


def _persist_runtime_state(state_path: pathlib.Path, snapshots: list[Any], native_dumps: list[Any]) -> None:
    state = {"schemaVersion": 1, "snapshots": list(snapshots), "nativeDumps": list(native_dumps)}
    _write_atomic(state_path, (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o600)


def _native_dump_path(
    resource_id: str,
    resource: dict[str, Any],
    *,
    systemctl_bin: str,
    on_pending: Any = None,
) -> tuple[str, dict[str, str]]:
    native_dump = resource.get("nativeDump")
    if not isinstance(native_dump, dict):
        raise BackupRuntimeError(f"backup resource {resource_id!r} is missing its compiled native-dump job mapping")
    preparation_unit = native_dump.get("preparationUnit")
    preparation_service = native_dump.get("preparationService")
    artifact_resource = native_dump.get("artifactResource")
    artifact_path = native_dump.get("artifactPath")
    if (
        not isinstance(preparation_unit, str)
        or not preparation_unit.endswith(".service")
        or not isinstance(preparation_service, str)
        or not isinstance(artifact_resource, str)
        or not isinstance(artifact_path, str)
        or not pathlib.PurePosixPath(artifact_path).is_absolute()
        or ".." in pathlib.PurePosixPath(artifact_path).parts
    ):
        raise BackupRuntimeError(f"backup resource {resource_id!r} has an invalid compiled native-dump job mapping")
    artifact = _validate_staged_artifact_path(resource_id, artifact_path, artifact_resource)
    try:
        BACKUP_STAGING_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(BACKUP_STAGING_ROOT, 0o700)
    except OSError as exc:
        raise BackupRuntimeError(f"unable to prepare staging root {BACKUP_STAGING_ROOT!r}: {exc}") from exc
    artifact = _validate_staged_artifact_path(resource_id, artifact_path, artifact_resource)
    try:
        artifact.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(artifact, 0o700)
    except OSError as exc:
        raise BackupRuntimeError(f"unable to prepare native-dump artifact directory {artifact_path!r}: {exc}") from exc
    artifact = _validate_staged_artifact_path(resource_id, artifact_path, artifact_resource)
    if not artifact.is_dir():
        raise BackupRuntimeError(f"native-dump artifact resource {artifact_resource!r} must resolve to a directory")
    try:
        mode = artifact.stat().st_mode & 0o777
        if mode != 0o700:
            os.chmod(artifact, 0o700)
            mode = artifact.stat().st_mode & 0o777
            if mode != 0o700:
                raise BackupRuntimeError(
                    f"native-dump artifact directory {artifact_path!r} has unsafe mode {oct(mode)}"
                )
    except OSError as exc:
        raise BackupRuntimeError(
            f"unable to enforce native-dump artifact directory mode {artifact_path!r}: {exc}"
        ) from exc
    try:
        for child in list(artifact.iterdir()):
            try:
                if child.is_symlink() or child.is_file():
                    child.unlink()
                elif child.is_dir():
                    shutil.rmtree(child)
            except OSError as exc:
                raise BackupRuntimeError(f"unable to clean stale native-dump artifact {child!r}: {exc}") from exc
    except OSError as exc:
        raise BackupRuntimeError(f"unable to inspect native-dump artifact directory {artifact_path!r}: {exc}") from exc
    pending: dict[str, str] = {
        "source": resource_id,
        "preparationService": preparation_service,
        "preparationUnit": preparation_unit,
        "artifactResource": artifact_resource,
        "artifactPath": artifact_path,
    }
    if on_pending is not None:
        on_pending(pending)
    # A failed or timed-out preparation unit may still be running. The shared
    # failure path stops it before removing the staged artifact; do not stop it
    # here as well.
    _run([systemctl_bin, "restart", preparation_unit])
    artifact = _validate_staged_artifact_path(resource_id, artifact_path, artifact_resource)
    try:
        produced = any(artifact.iterdir())
    except OSError as exc:
        raise BackupRuntimeError(f"unable to inspect native-dump artifact directory {artifact_path!r}: {exc}") from exc
    if not produced:
        raise BackupRuntimeError(
            f"native-dump preparation job {preparation_service!r} completed without producing data in {artifact_path!r}"
        )
    return artifact_path, dict(pending)


def prepare(
    *,
    inventory_path: pathlib.Path,
    paths_path: pathlib.Path,
    state_path: pathlib.Path,
    zfs_bin: str,
    systemctl_bin: str,
) -> dict[str, Any]:
    inventory = _load_json(inventory_path)
    if inventory.get("schemaVersion") != 1 or not isinstance(inventory.get("resources"), list):
        raise BackupRuntimeError("compiled V2 backup inventory has an unsupported schema")
    if state_path.exists():
        prior_state = _load_json(state_path)
        prior_snapshots = prior_state.get("snapshots")
        prior_native_dumps = prior_state.get("nativeDumps", [])
        if (
            prior_state.get("schemaVersion") != 1
            or not isinstance(prior_snapshots, list)
            or not isinstance(prior_native_dumps, list)
        ):
            raise BackupRuntimeError("V2 backup runtime state has an unsupported schema")
        if prior_snapshots or prior_native_dumps:
            raise BackupRuntimeError("V2 backup cleanup is required before preparing another backup")
    runtime_paths: list[str] = []
    snapshots: list[dict[str, str]] = []
    native_dumps: list[dict[str, str]] = []
    snapshots_by_dataset: dict[str, tuple[str, str]] = {}
    dataset_mountpoints: dict[str, str] = {}

    def _persist_state() -> None:
        _persist_runtime_state(state_path, snapshots, native_dumps)

    def _track_native_pending(pending: dict[str, str]) -> None:
        native_dumps.append(pending)
        _persist_state()

    def _destroy_snapshot_best_effort(reference: str) -> bool:
        try:
            _run([zfs_bin, "destroy", reference])
        except BackupRuntimeError as destroy_exc:
            try:
                if not _zfs_snapshot_exists(zfs_bin, reference):
                    return True
            except BackupRuntimeError as probe_exc:
                raise BackupRuntimeError(
                    f"{reference}: {destroy_exc}; absence probe failed: {probe_exc}"
                ) from destroy_exc
            raise BackupRuntimeError(f"{reference}: {destroy_exc}") from destroy_exc
        return True

    try:
        for resource in inventory["resources"]:
            if not isinstance(resource, dict):
                raise BackupRuntimeError("compiled V2 backup inventory contains an invalid resource")
            resource_id = resource.get("id")
            path = resource.get("path")
            consistency = resource.get("consistency")
            if not isinstance(resource_id, str):
                raise BackupRuntimeError("compiled V2 backup inventory contains an invalid resource id")
            _runtime_safe_absolute_path(path, label=f"backup resource {resource_id!r} path")
            assert isinstance(path, str)
            if consistency in {"filesystem", "none"}:
                runtime_paths.append(path)
                continue
            if consistency == "native-dump":
                artifact_path, prepared = _native_dump_path(
                    resource_id, resource, systemctl_bin=systemctl_bin, on_pending=_track_native_pending
                )
                _runtime_safe_absolute_path(
                    artifact_path, label=f"backup resource {resource_id!r} native-dump artifactPath"
                )
                runtime_paths.append(artifact_path)
                # Pending entry was already persisted before the unit ran; refresh
                # the tracked entry with the post-run result without duplicating it.
                native_dumps[-1] = prepared
                _persist_state()
                continue
            if consistency != "zfs-snapshot":
                raise BackupRuntimeError(f"backup resource {resource_id!r} has unsupported consistency {consistency!r}")
            dataset = resource.get("dataset")
            if not isinstance(dataset, str) or not dataset:
                raise BackupRuntimeError(
                    f"backup resource {resource_id!r} requires dataset for zfs-snapshot consistency"
                )
            mountpoint = dataset_mountpoints.get(dataset)
            if mountpoint is None:
                mountpoint = _run([zfs_bin, "get", "-H", "-o", "value", "mountpoint", dataset])
                dataset_mountpoints[dataset] = mountpoint
            if mountpoint != path:
                raise BackupRuntimeError(
                    f"backup resource {resource_id!r} path {path!r} does not match ZFS dataset {dataset!r} mountpoint {mountpoint!r}"
                )
            current = snapshots_by_dataset.get(dataset)
            if current is None:
                name = f"nas-v2-restic-{time.time_ns()}-{os.getpid()}"
                pending_snapshot = {"dataset": dataset, "name": name}
                snapshots.append(pending_snapshot)
                _persist_state()
                _run([zfs_bin, "snapshot", f"{dataset}@{name}"])
                snapshot_path = str(pathlib.PurePosixPath(path) / ".zfs" / "snapshot" / name)
                snapshots_by_dataset[dataset] = (name, snapshot_path)
            else:
                _, snapshot_path = current
            runtime_paths.append(snapshot_path)
        unique_paths = sorted(set(runtime_paths))
        state = {"schemaVersion": 1, "snapshots": snapshots, "nativeDumps": native_dumps}
        _write_atomic(paths_path, "".join(f"{path}\n" for path in unique_paths).encode("utf-8"), 0o640)
        _write_atomic(state_path, (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o600)
        return {"paths": unique_paths, "snapshots": snapshots, "nativeDumps": native_dumps}
    except Exception as exc:
        failures: list[str] = []
        remaining_snapshots = list(snapshots)
        remaining_dumps = list(native_dumps)
        for snapshot in reversed(list(snapshots)):
            reference = f"{snapshot['dataset']}@{snapshot['name']}"
            try:
                _destroy_snapshot_best_effort(reference)
                remaining_snapshots.remove(snapshot)
                _persist_runtime_state(state_path, remaining_snapshots, remaining_dumps)
            except BackupRuntimeError as destroy_exc:
                failures.append(str(destroy_exc))
        for entry in reversed(list(native_dumps)):
            try:
                _stop_native_dump(entry, systemctl_bin)
                artifact_path = entry.get("artifactPath")
                if isinstance(artifact_path, str):
                    _remove_staged_artifact(artifact_path)
                remaining_dumps.remove(entry)
                _persist_runtime_state(state_path, remaining_snapshots, remaining_dumps)
            except BackupRuntimeError as artifact_exc:
                failures.append(f"artifact {entry.get('artifactPath')!r}: {artifact_exc}")
            except OSError as artifact_exc:  # pragma: no cover
                failures.append(f"artifact {entry.get('artifactPath')!r}: {artifact_exc}")
        paths_path.unlink(missing_ok=True)
        if failures:
            _persist_runtime_state(state_path, remaining_snapshots, remaining_dumps)
            raise BackupRuntimeError(
                f"backup preparation failed ({exc}); failed to clean snapshot(s)/artifact(s): {'; '.join(failures)}"
            ) from exc
        state_path.unlink(missing_ok=True)
        raise


def _stop_native_dump(entry: dict[str, Any], systemctl_bin: str) -> None:
    unit = entry.get("preparationUnit")
    if not isinstance(unit, str) or not unit.endswith(".service"):
        return
    # systemctl start/restart is a waiting client. Its timeout does not imply
    # the systemd unit has stopped writing to the staged backup artifact.
    _run([systemctl_bin, "stop", unit])


def cleanup(
    *, state_path: pathlib.Path, paths_path: pathlib.Path, zfs_bin: str, systemctl_bin: str = "systemctl"
) -> dict[str, Any]:
    if not state_path.exists():
        paths_path.unlink(missing_ok=True)
        return {"destroyed": []}
    state = _load_json(state_path)
    snapshots = state.get("snapshots")
    native_dumps = state.get("nativeDumps", [])
    if state.get("schemaVersion") != 1 or not isinstance(snapshots, list) or not isinstance(native_dumps, list):
        raise BackupRuntimeError("V2 backup runtime state has an unsupported schema")
    destroyed: list[str] = []
    failures: list[str] = []
    outstanding_snapshots: list[Any] = list(snapshots)
    outstanding_dumps: list[Any] = list(native_dumps)
    for snapshot in reversed(list(snapshots)):
        if (
            not isinstance(snapshot, dict)
            or not isinstance(snapshot.get("dataset"), str)
            or not isinstance(snapshot.get("name"), str)
        ):
            failures.append("invalid snapshot state entry")
            continue
        reference = f"{snapshot['dataset']}@{snapshot['name']}"
        try:
            _run([zfs_bin, "destroy", reference])
            destroyed.append(reference)
            outstanding_snapshots.remove(snapshot)
            _persist_runtime_state(state_path, outstanding_snapshots, outstanding_dumps)
        except BackupRuntimeError as exc:
            try:
                if not _zfs_snapshot_exists(zfs_bin, reference):
                    destroyed.append(reference)
                    outstanding_snapshots.remove(snapshot)
                    _persist_runtime_state(state_path, outstanding_snapshots, outstanding_dumps)
                else:
                    failures.append(f"{reference}: {exc}")
            except BackupRuntimeError as probe_exc:
                failures.append(f"{reference}: {exc}; absence probe failed: {probe_exc}")
    # Clean native dump staged artifacts idempotently, rejecting escapes
    for entry in reversed(list(native_dumps)):
        if not isinstance(entry, dict) or not isinstance(entry.get("artifactPath"), str):
            failures.append("invalid native dump state entry")
            continue
        artifact_path = entry["artifactPath"]
        try:
            _stop_native_dump(entry, systemctl_bin)
            _remove_staged_artifact(artifact_path)
            outstanding_dumps.remove(entry)
            _persist_runtime_state(state_path, outstanding_snapshots, outstanding_dumps)
        except BackupRuntimeError as exc:
            failures.append(f"artifact {artifact_path!r}: {exc}")
    if failures:
        _persist_runtime_state(state_path, outstanding_snapshots, outstanding_dumps)
        raise BackupRuntimeError("failed to clean V2 backup snapshot(s)/artifact(s): " + "; ".join(failures))
    state_path.unlink(missing_ok=True)
    paths_path.unlink(missing_ok=True)
    return {"destroyed": destroyed}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prepare or clean Managed Services V2 native backup resources")
    parser.add_argument("command", choices=("prepare", "cleanup"))
    parser.add_argument("--inventory", default="/run/nas-control/backup-resources.json")
    parser.add_argument("--paths", default="/run/nas-control/restic-v2-runtime-paths")
    parser.add_argument("--state", default="/run/nas-control/backup-runtime-state.json")
    parser.add_argument("--zfs", default="zfs")
    parser.add_argument("--systemctl", default="systemctl")
    return parser


def _assert_within_restore_root(path: pathlib.Path, restore_root: pathlib.Path) -> None:
    if not path.resolve().is_relative_to(restore_root.resolve()):
        raise BackupVerificationError(f"restored file {path} escapes verification root {restore_root}")


__all__ = [
    "BackupProjectionError",
    "BackupRuntimeError",
    "BackupVerificationError",
    "compile_backup_projection",
    "prepare",
    "cleanup",
    "verify",
]
