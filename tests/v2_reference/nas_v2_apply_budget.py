"""Finite deadlines derived from the desired V2 dependency graph."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
from subprocess import TimeoutExpired, run as run_native
from typing import Any


def _native_budget(args: list[str], packet: bytes | None = None) -> dict[str, Any]:
    runner = os.environ.get("NAS_V2_GO_BIN")
    if not runner:
        raise ValueError("V2 apply budget binary is unavailable")
    try:
        result = run_native([runner, "apply-budget", *args], input=packet, capture_output=True, timeout=30, check=False)
    except (OSError, TimeoutExpired) as error:
        raise ValueError(f"unable to launch V2 apply budgeting: {error}") from error
    if result.returncode:
        raise ValueError(result.stderr.decode().strip() or "V2 apply budgeting failed")
    return json.loads(result.stdout)


def document_budget(document: dict[str, Any]) -> dict[str, Any]:
    return state_budget(document, {})


def state_budget(document: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    packet = json.dumps({"document": document, "previous": previous}).encode()
    return _native_budget(["--document-stdin"], packet)


def authority_budget(desired: pathlib.Path, state: pathlib.Path) -> dict[str, Any]:
    return _native_budget(["--desired", str(desired), "--state", str(state)])


def client_timeout() -> int:
    try:
        budget = authority_budget(
            pathlib.Path(
                os.environ.get("NAS_V2_DESIRED", os.environ.get("NAS_V2_SPEC", "/var/lib/nas-control/services.yaml"))
            ),
            pathlib.Path("/run/nas-control/systemd-reconciled.json"),
        )
        return budget["transactionSeconds"] + 30
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError):
        # The canonical worker reports malformed/missing authority. Its budget
        # preparation cannot arm or mutate an invalid transaction.
        return 330


def verify_budget_revision(raw: bytes) -> None:
    packet = os.environ.get("NAS_V2_APPLY_BUDGET")
    if packet:
        value = json.loads(pathlib.Path(packet).read_text())
        if value.get("desiredSha256") != hashlib.sha256(raw).hexdigest():
            raise ValueError("desired state changed after apply budgeting; retry reconciliation")
