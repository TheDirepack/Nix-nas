"""Call the Go backup projector and restore verifier while Python coordinates apply."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
from typing import Any


class BackupProjectionError(RuntimeError):
    """Raised when a requested backup consistency mode is not safely available."""


class BackupVerificationError(RuntimeError):
    """Raised when restored resource data cannot be verified safely."""


def _project_backup(effective: dict[str, Any], args: list[str]) -> dict[str, Any]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise BackupProjectionError("V2 backup projector binary is unavailable")
    try:
        result = subprocess.run(
            [runner, "backup-project", *args],
            input=json.dumps(effective),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BackupProjectionError(f"unable to launch V2 backup projector: {error}") from error
    if result.returncode:
        raise BackupProjectionError(result.stderr.strip() or "V2 backup projection failed")
    return json.loads(result.stdout)


def compile_backup_projection(effective: dict[str, Any]) -> tuple[bytes, bytes]:
    projected = _project_backup(effective, [])
    inventory = (json.dumps(projected["inventory"], indent=2, sort_keys=True) + "\n").encode()
    return inventory, projected["paths"].encode()


def verify(*, inventory_path: pathlib.Path, restore_root: pathlib.Path, pg_restore_bin: str) -> dict[str, Any]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise BackupVerificationError("V2 backup verifier binary is unavailable")
    try:
        result = subprocess.run(
            [
                runner,
                "backup-verify",
                "--inventory",
                str(inventory_path.absolute()),
                "--restore-root",
                str(restore_root.absolute()),
                "--pg-restore",
                shutil.which(pg_restore_bin) or pg_restore_bin,
                "--sqlite",
                shutil.which("sqlite3") or "sqlite3",
            ],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BackupVerificationError(f"unable to launch V2 backup verifier: {error}") from error
    if result.returncode:
        raise BackupVerificationError(result.stderr.strip() or "V2 backup verification failed")
    return json.loads(result.stdout)
