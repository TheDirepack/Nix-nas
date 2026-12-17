"""Run the V2 guard applet against isolated state and native tool fixtures."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
from collections.abc import Sequence
from typing import Any

COMPLETED = "completed"
FAILED = "failed"
CANCELLED = "cancelled"


class GuardedApplyError(RuntimeError):
    """An applet refused an invalid operation or reported a native failure."""


def invoke(argv: Sequence[str]) -> dict[str, Any]:
    result = subprocess.run(
        [os.environ["NAS_V2_GO_BIN"], "guard", *argv],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if result.stdout:
        return json.loads(result.stdout)
    raise GuardedApplyError(result.stderr.strip())


def _common(unit: str, systemctl: str, state_dir: str | pathlib.Path) -> list[str]:
    return ["--unit", unit, "--systemctl", shutil.which(systemctl) or systemctl, "--state-dir", str(state_dir)]


def arm(
    command: Sequence[str],
    *,
    unit: str,
    state_dir: str | pathlib.Path,
    timeout_seconds: int = 60,
    systemd_run: str = "systemd-run",
    systemctl: str = "systemctl",
) -> dict[str, Any]:
    return invoke(
        [
            *_common(unit, systemctl, state_dir),
            "arm",
            "--timeout",
            str(timeout_seconds),
            "--systemd-run",
            shutil.which(systemd_run) or systemd_run,
            "--",
            *command,
        ]
    )


def fired(
    command: Sequence[str],
    *,
    unit: str,
    state_dir: str | pathlib.Path,
    rollback_timeout_seconds: int = 600,
    systemctl: str = "systemctl",
    recovery_hook: bool = False,
) -> dict[str, Any]:
    return invoke(
        [
            *_common(unit, systemctl, state_dir),
            "fired",
            *(["--recovery-hook"] if recovery_hook else []),
            "--rollback-timeout",
            str(rollback_timeout_seconds),
            "--",
            *command,
        ]
    )


def cancel(*, unit: str, systemctl: str, state_dir: str | pathlib.Path) -> dict[str, Any]:
    return invoke([*_common(unit, systemctl, state_dir), "cancel"])


def collect(*, unit: str, systemctl: str, state_dir: str | pathlib.Path) -> dict[str, Any]:
    return invoke([*_common(unit, systemctl, state_dir), "collect"])


def status(*, unit: str, systemctl: str, state_dir: str | pathlib.Path) -> dict[str, Any]:
    return invoke([*_common(unit, systemctl, state_dir), "status"])
