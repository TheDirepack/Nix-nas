from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
for path in (SERVICES, ROOT / "tests"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import adversarial_payloads as payloads
from tests.go_binaries import binary


class AdversarialInputTests(unittest.TestCase):
    def test_session_instance_ids_reject_hostile_payloads(self) -> None:
        for payload in payloads.PATH_PAYLOADS:
            if "\0" in payload:
                continue
            with self.subTest(payload=repr(payload)):
                result = subprocess.run(
                    [binary("nas-v2"), "session", "cleanup", "--config", "/unused", f"--instance={payload}"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("session instance identifier", result.stderr)

    def test_static_security_sink_scan_passes(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "security-static-scan.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)


class ManagedServicesV2BoundaryTests(unittest.TestCase):
    def test_deleted_request_time_gate_source_is_absent(self) -> None:
        self.assertFalse((SERVICES / "nas_feature_control.py").exists())

    def test_native_activation_contains_no_identity_or_group_authorization_logic(self) -> None:
        self.assertFalse((SERVICES / "nas_v2_wake.py").exists())
        source = (ROOT / "go/cmd/nas-v2/activation.go").read_text(encoding="utf-8")
        self.assertNotIn("Remote-User", source)
        self.assertNotIn("Remote-Groups", source)
        self.assertNotIn("X-authentik", source)
        self.assertNotIn("RequiredCapability", source)

    def test_caddy_owns_request_time_identity_header_sanitization(self) -> None:
        source = (ROOT / "go/cmd/nas-v2/caddy.go").read_text(encoding="utf-8")
        self.assertIn("Remote-User", source)
        self.assertIn("X-Authentik", source)
        self.assertIn("forward_auth", source)
        self.assertIn("RequiredCapability", source)


if __name__ == "__main__":
    unittest.main()
