"""Invoke the native compiler on an exact desired-state snapshot."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
from typing import Any

DEFAULT_SPEC_PATH = pathlib.Path(os.environ.get("NAS_V2_SPEC", "/var/lib/nas-control/services.yaml"))
DEFAULT_SCHEMA_PATH = pathlib.Path(os.environ.get("NAS_V2_SCHEMA", "/etc/nas-control/managed-services-v3.schema.json"))
DEFAULT_PLATFORM_PATH = pathlib.Path(
    os.environ.get("NAS_V2_PLATFORM_CAPABILITIES", "/etc/nas-control/platform-capabilities.json")
)
DEFAULT_EFFECTIVE_PATH = pathlib.Path(os.environ.get("NAS_V2_EFFECTIVE", "/run/nas-control/effective.json"))


class ManagedServicesV2Error(RuntimeError):
    """Raised when desired state cannot be safely compiled."""

    def __init__(self, message: str, *, path: str = "$", code: str = "invalid-spec") -> None:
        super().__init__(message)
        self.path = path
        self.code = code

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": str(self)}


def compile_snapshot(
    desired: bytes,
    *,
    schema_path: pathlib.Path,
    platform_path: pathlib.Path | None,
    with_plan: bool = False,
) -> dict[str, Any]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise ManagedServicesV2Error("V2 compiler binary is unavailable")
    args = [runner, "compile-snapshot" if with_plan else "validate-snapshot", "--schema", str(schema_path)]
    args.extend(["--no-platform"] if platform_path is None else ["--platform", str(platform_path)])
    try:
        result = subprocess.run(args, input=desired, capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ManagedServicesV2Error(f"unable to launch the V2 compiler: {error}") from error
    try:
        payload = json.loads(result.stderr if result.returncode else result.stdout)
        if not isinstance(payload, dict):
            raise TypeError("unexpected compiler result type")
        if result.returncode:
            details = payload["error"]
            raise ManagedServicesV2Error(
                details["message"], path=details.get("path", "$"), code=details.get("code", "invalid-spec")
            )
        return payload
    except (TypeError, KeyError, ValueError) as error:
        raise ManagedServicesV2Error("V2 compiler returned an invalid result") from error
