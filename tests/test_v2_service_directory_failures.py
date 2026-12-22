from __future__ import annotations

import json
import os
import pathlib
import sys
import subprocess
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_reference import nas_v2_apply as apply_mod  # noqa: E402


class V2ServiceDirectoryFailureTests(unittest.TestCase):
    def test_apply_worker_command_is_fixed_and_request_uses_stdin(self) -> None:
        request = {"storage": ["/var/lib/nas-control/apps/demo"]}
        with (
            mock.patch.dict(os.environ, {"NAS_V2_APPLY_WORKER_BIN": "/tmp/other-executable"}),
            mock.patch.object(apply_mod.subprocess, "run") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, stderr="")
            apply_mod._run_worker(request, 7)

        args, options = run.call_args
        self.assertEqual(args, (["nas-v2-apply-worker"],))
        self.assertEqual(json.loads(options["input"]), request)
        self.assertEqual(options["pass_fds"], (7,))
        self.assertFalse(options.get("shell", False))

    def test_storage_worker_failure_is_propagated(self) -> None:
        effective = {
            "services": {
                "demo": {
                    "enabled": True,
                    "managed": True,
                    "runtime": {"type": "oci", "image": "example.invalid/demo:1"},
                }
            }
        }
        with mock.patch.object(apply_mod.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(
                [], 1, stderr="unable to prepare service storage directory: read-only filesystem"
            )
            with self.assertRaisesRegex(apply_mod.SystemdProjectionError, "service storage directory"):
                apply_mod._ensure_service_dirs(effective)

    def test_storage_worker_creates_service_directory_in_fixture(self) -> None:
        root = pathlib.Path(apply_mod._app_fixture.name)
        service = "storage-fixture-probe"
        self.assertFalse((root / service).exists())
        apply_mod._ensure_service_dirs({"services": {service: {"runtime": {"type": "oci"}}}})
        self.assertTrue((root / service / "containers").is_dir())
