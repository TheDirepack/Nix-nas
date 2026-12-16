"""Invoke the native runtime generation publisher from the V2 coordinator."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
from collections.abc import Mapping
from typing import Any

CADDY_READER_GROUP = "caddy"


class GenerationError(RuntimeError):
    """Raised when a generated runtime tree cannot be published safely."""


def _native_generation(*args: str, packet: dict[str, Any] | None = None) -> Any:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise GenerationError("V2 generation binary is unavailable")
    try:
        result = subprocess.run(
            [runner, "generation", *args],
            input=json.dumps(packet) if packet is not None else None,
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GenerationError(f"unable to launch V2 generation command: {error}") from error
    if result.returncode:
        raise GenerationError(result.stderr.strip() or "V2 generation command failed")
    return json.loads(result.stdout)


def allocate_generation(root: pathlib.Path, revision: str) -> pathlib.Path:
    return pathlib.Path(_native_generation("allocate", "--root", str(root), "--revision", revision))


def publish_generation(
    generation: pathlib.Path,
    *,
    expected_revision: str,
    plan: Mapping[str, Any],
    generation_root: pathlib.Path,
    current_link: pathlib.Path,
    compatibility_paths: Mapping[pathlib.Path, pathlib.PurePosixPath],
    reader_group: str | int | None = None,
) -> pathlib.Path:
    packet = {
        "generation": str(generation),
        "root": str(generation_root),
        "current": str(current_link),
        "expectedRevision": expected_revision,
        "desiredRevision": plan.get("desiredRevision"),
        "readerGroup": str(reader_group) if reader_group is not None else "",
        "compatibility": {str(path): str(target) for path, target in compatibility_paths.items()},
    }
    return pathlib.Path(_native_generation("publish", packet=packet))


def prune_generations(
    generation_root: pathlib.Path,
    *,
    current_link: pathlib.Path,
    retain: int = 3,
) -> list[pathlib.Path]:
    paths = _native_generation(
        "prune", "--root", str(generation_root), "--current", str(current_link), "--retain", str(retain)
    )
    return [pathlib.Path(path) for path in paths]


def discard_generation(path: pathlib.Path, *, current_link: pathlib.Path) -> None:
    _native_generation("discard", "--path", str(path), "--current", str(current_link))
