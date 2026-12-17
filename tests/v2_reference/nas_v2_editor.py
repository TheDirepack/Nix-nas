#!/usr/bin/env python3
"""Small GUI-oriented editor for the sole Managed Services V2 authority.

``services.yaml`` is the only mutable authority.  Git owns history/rollback, so
this module only validates, performs a round-trip YAML edit, and atomically
replaces that one file.  It intentionally does not implement a general YAML
merge/history engine.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pathlib
import subprocess
from contextlib import contextmanager
from typing import Any, Iterator

from .nas_v2_compiler import DEFAULT_EFFECTIVE_PATH, DEFAULT_PLATFORM_PATH, DEFAULT_SCHEMA_PATH, DEFAULT_SPEC_PATH


class ManagedServicesEditorError(RuntimeError):
    """Raised when the desired-state authority cannot be edited safely."""


@contextmanager
def authority_lock(path: pathlib.Path) -> Iterator[int]:
    lock_path = path.with_name(f".{path.name}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        # Closing the last descriptor releases the flock, including when
        # the apply worker inherits it and the reconciler is terminated.
        yield handle.fileno()


_authority_lock = authority_lock


def status(
    *,
    desired_path: pathlib.Path = DEFAULT_SPEC_PATH,
    effective_path: pathlib.Path = DEFAULT_EFFECTIVE_PATH,
    schema_path: pathlib.Path = DEFAULT_SCHEMA_PATH,
) -> dict[str, Any]:
    return _native_editor(
        "status",
        b"",
        desired_path=desired_path,
        schema_path=schema_path,
        platform_path=None,
        effective_path=effective_path,
    )


def read_document(
    *,
    desired_path: pathlib.Path = DEFAULT_SPEC_PATH,
    schema_path: pathlib.Path = DEFAULT_SCHEMA_PATH,
) -> dict[str, Any]:
    return _native_editor("document", b"", desired_path=desired_path, schema_path=schema_path, platform_path=None)


def _current_revision(path: pathlib.Path, expected_revision: str | None) -> str | None:
    """The editor refuses an unversioned replacement of an existing authority."""
    if expected_revision is None and path.is_file():
        return hashlib.sha256(path.read_bytes()).hexdigest()
    return expected_revision


def _native_editor(
    action: str,
    content: bytes,
    *,
    desired_path: pathlib.Path,
    schema_path: pathlib.Path,
    platform_path: pathlib.Path | None,
    expected_revision: str | None = None,
    effective_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise ManagedServicesEditorError("V2 editor binary is unavailable")
    args = [runner, "editor", action, "--authority", str(desired_path), "--schema", str(schema_path)]
    if expected_revision is not None:
        args.extend(("--revision", expected_revision))
    if platform_path is not None:
        args.extend(("--platform", str(platform_path)))
    if effective_path is not None:
        args.extend(("--effective", str(effective_path)))
    try:
        result = subprocess.run(args, input=content, capture_output=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ManagedServicesEditorError(f"unable to launch the V2 editor: {error}") from error
    if result.returncode:
        raise ManagedServicesEditorError(result.stderr.decode().strip() or "V2 desired-state edit failed")
    return json.loads(result.stdout)


def replace_document(
    yaml_text: str,
    *,
    desired_path: pathlib.Path = DEFAULT_SPEC_PATH,
    schema_path: pathlib.Path = DEFAULT_SCHEMA_PATH,
    platform_path: pathlib.Path | None = DEFAULT_PLATFORM_PATH,
    expected_revision: str | None = None,
) -> dict[str, Any]:
    return _native_editor(
        "replace-yaml",
        yaml_text.encode("utf-8"),
        desired_path=desired_path,
        schema_path=schema_path,
        platform_path=platform_path,
        expected_revision=_current_revision(desired_path, expected_revision),
    )


def replace_document_value(
    value: Any,
    *,
    desired_path: pathlib.Path = DEFAULT_SPEC_PATH,
    schema_path: pathlib.Path = DEFAULT_SCHEMA_PATH,
    platform_path: pathlib.Path | None = DEFAULT_PLATFORM_PATH,
    expected_revision: str | None = None,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManagedServicesEditorError("Managed Services V2 JSON document must be an object")
    return _native_editor(
        "replace-json",
        json.dumps(value).encode(),
        desired_path=desired_path,
        schema_path=schema_path,
        platform_path=platform_path,
        expected_revision=_current_revision(desired_path, expected_revision),
    )


def set_service_modes(
    modes: dict[str, str],
    *,
    desired_path: pathlib.Path = DEFAULT_SPEC_PATH,
    schema_path: pathlib.Path = DEFAULT_SCHEMA_PATH,
    platform_path: pathlib.Path | None = DEFAULT_PLATFORM_PATH,
) -> dict[str, Any]:
    return _native_editor(
        "set-modes",
        json.dumps(modes).encode(),
        desired_path=desired_path,
        schema_path=schema_path,
        platform_path=platform_path,
    )


def set_service_mode(
    service_id: str,
    mode: str,
    *,
    desired_path: pathlib.Path = DEFAULT_SPEC_PATH,
    schema_path: pathlib.Path = DEFAULT_SCHEMA_PATH,
    platform_path: pathlib.Path | None = DEFAULT_PLATFORM_PATH,
) -> dict[str, Any]:
    result = set_service_modes(
        {service_id: mode},
        desired_path=desired_path,
        schema_path=schema_path,
        platform_path=platform_path,
    )
    return {
        "ok": True,
        "service": service_id,
        "requestedMode": mode,
        "effectiveMode": result["effectiveModes"][service_id],
        "authority": str(desired_path),
    }


__all__ = [
    "ManagedServicesEditorError",
    "authority_lock",
    "read_document",
    "replace_document",
    "replace_document_value",
    "set_service_mode",
    "set_service_modes",
    "status",
]
