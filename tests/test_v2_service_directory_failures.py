from __future__ import annotations

import pathlib
import sys
import subprocess
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_v2_apply as apply_mod  # noqa: E402


class V2ServiceDirectoryFailureTests(unittest.TestCase):
    def test_storage_worker_failure_is_propagated(self) -> None:
        effective = {
            "services": {
                "demo": {
                    "enabled": True,
                    "managed": True,
                    "runtime": {"type": "exec", "command": ["/bin/true"]},
                }
            }
        }
        with mock.patch.object(apply_mod.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(
                [], 1, stderr="unable to prepare service storage directory: read-only filesystem"
            )
            with self.assertRaisesRegex(apply_mod.SystemdProjectionError, "service storage directory"):
                apply_mod._ensure_service_dirs(effective)
