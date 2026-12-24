"""Invoke the native compiler on an exact desired-state snapshot."""

from __future__ import annotations

import os
import pathlib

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
