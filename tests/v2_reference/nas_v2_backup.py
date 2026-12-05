"""Call the Go backup projector and restore verifier while Python coordinates apply."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
from typing import Any


class BackupProjectionError(RuntimeError):
    """Raised when a requested backup consistency mode is not safely available."""


class BackupVerificationError(RuntimeError):
    """Raised when restored resource data cannot be verified safely."""


class NativeDumpProjectionError(RuntimeError):
    """Raised when a native-dump graph is ambiguous or unsafe."""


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


def resolve_native_dump(effective: dict[str, Any], source_id: str) -> dict[str, str]:
    try:
        return _project_backup(effective, ["--native-dump", source_id])
    except BackupProjectionError as exc:
        raise NativeDumpProjectionError(str(exc)) from exc


def compile_backup_projection(effective: dict[str, Any]) -> tuple[bytes, bytes]:
    projected = _project_backup(effective, [])
    inventory = (json.dumps(projected["inventory"], indent=2, sort_keys=True) + "\n").encode()
    return inventory, projected["paths"].encode()


def build_verify_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify a restored Managed Services V2 backup by resource")
    parser.add_argument("--inventory", default="/run/nas-control/backup-resources.json")
    parser.add_argument("--restore-root", required=True)
    parser.add_argument("--pg-restore", default="pg_restore")
    return parser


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


def verify_main(argv: list[str] | None = None) -> int:
    parser = build_verify_parser()
    args = parser.parse_args(argv)
    try:
        result = verify(
            inventory_path=pathlib.Path(args.inventory),
            restore_root=pathlib.Path(args.restore_root),
            pg_restore_bin=args.pg_restore,
        )
    except BackupVerificationError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0
