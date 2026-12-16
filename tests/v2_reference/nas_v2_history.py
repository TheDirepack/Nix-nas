"""Invoke the native Git-backed desired-state history from the V2 coordinator."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
from typing import Any

DEFAULT_AUTHORITY = pathlib.Path("/var/lib/nas-control/services.yaml")
DEFAULT_REPOSITORY = pathlib.Path("/var/lib/nas-control/config-history.git")


class DesiredStateHistoryError(RuntimeError):
    """Raised when desired-state history cannot be updated safely."""


def _native_history(
    action: str,
    *arguments: str,
    authority: pathlib.Path = DEFAULT_AUTHORITY,
    repository: pathlib.Path = DEFAULT_REPOSITORY,
    git_bin: str = "git",
    lock_fd: int | None = None,
) -> dict[str, Any]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise DesiredStateHistoryError("V2 history binary is unavailable")
    args = [
        runner,
        "history",
        action,
        "--authority",
        str(authority),
        "--repository",
        str(repository),
        "--git-bin",
        git_bin,
    ]
    if lock_fd is not None:
        args.extend(("--lock-fd", str(lock_fd)))
    try:
        result = subprocess.run(
            [*args, *arguments],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
            pass_fds=(lock_fd,) if lock_fd is not None else (),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DesiredStateHistoryError(f"unable to launch V2 history: {error}") from error
    if result.returncode:
        raise DesiredStateHistoryError(result.stderr.strip() or "V2 history command failed")
    return json.loads(result.stdout)


def ensure_repository(**paths: Any) -> None:
    _native_history("init", **paths)


def ensure_bootstrap_applied(**paths: Any) -> dict[str, Any]:
    return _native_history("bootstrap", **paths)


def record_desired(*, message: str = "Update Managed Services V2 desired state", **paths: Any) -> dict[str, Any]:
    return _native_history("record", "--message", message, **paths)


def record_desired_locked(*, lock_fd: int, **paths: Any) -> dict[str, Any]:
    return record_desired(lock_fd=lock_fd, **paths)


def mark_applied(*, commit: str | None = None, **paths: Any) -> dict[str, Any]:
    return _native_history("mark-applied", "--commit", commit or "", **paths)


def clear_previous_applied(**paths: Any) -> dict[str, Any]:
    return _native_history("clear-previous-applied", **paths)


def acknowledge_pending(*, commit: str, pending: pathlib.Path, **paths: Any) -> dict[str, Any]:
    return _native_history("ack-pending", "--commit", commit, "--pending", str(pending), **paths)


def restore_applied(*, failed_commit: str | None = None, **paths: Any) -> dict[str, Any]:
    return _native_history("restore-applied", "--failed-commit", failed_commit or "", **paths)


def history_status(**paths: Any) -> dict[str, Any]:
    return _native_history("status", **paths)
