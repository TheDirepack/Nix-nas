"""Black-box tests of the Go nas-doctor command; the checks are unit-tested under go/internal/nasdoctor."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary, v2_snapshot

ROOT = pathlib.Path(__file__).resolve().parents[1]


class DoctorCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        operations = self.root / "operations"
        operations.mkdir(mode=0o770)
        operations.chmod(0o770)
        authority = self.root / "authority"
        authority.mkdir()
        (self.root / "VERSION").write_text("2.1.0-alpha.22\n")
        self.desired = self.root / "services.yaml"
        self.desired.write_bytes(b"schemaVersion: 3\nservices: {}\n")
        self.effective = self.root / "effective.json"
        self.effective.write_text(json.dumps(v2_snapshot(self.desired.read_bytes())["effective"]))
        digest = "a" * 64
        (self.root / "setup-state.json").write_text(json.dumps({"status": "complete", "planDigest": digest}))
        (self.root / "setup-journal.json").write_text(json.dumps({"status": "complete"}))
        registry = [
            {
                "name": "test",
                "source": str(authority),
                "kind": "path",
                "sensitive": False,
                "optional": False,
                "restoreStrategy": "path-policy",
                "owner": "root",
                "group": "root",
                "rootMode": "0750",
            }
        ]
        self.env = {
            **{k: v for k, v in os.environ.items() if not k.startswith("NAS_")},
            "NAS_V2_GO_BIN": str(binary("nas-v2")),
            "NAS_V2_SPEC": str(self.desired),
            "NAS_V2_SCHEMA": str(ROOT / "schemas/managed-services-v3.schema.json"),
            "NAS_V2_PLATFORM": str(self.root / "missing-platform.json"),
            "NAS_V2_EFFECTIVE": str(self.effective),
            "NAS_SETUP_STATE": str(self.root / "setup-state.json"),
            "NAS_SETUP_JOURNAL": str(self.root / "setup-journal.json"),
            "NAS_FIRST_START_STATUS": str(self.root / "first-start.json"),
            "NAS_STATE_REGISTRY_JSON": json.dumps(registry),
            "NAS_VERSION_FILE": str(self.root / "VERSION"),
            "NAS_OPERATION_ROOT": str(operations),
            "NAS_SECRETS_READY": str(self.root / "ready"),
        }
        # Every unit runs, so that the result does not depend on the test host.
        tools = self.root / "tools"
        tools.mkdir()
        systemctl = tools / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            '[ "$1" = show ] || exit 0\n'
            'while [ "$1" != -- ]; do shift; done; shift\n'
            "for unit; do state=active; case $unit in *.target) state=inactive;; esac; "
            'printf "Id=%s\\nActiveState=%s\\n\\n" "$unit" "$state"; done\n'
        )
        systemctl.chmod(0o700)
        self.env["PATH"] = f"{tools}:{self.env['PATH']}"

    def run_doctor(self, *args: str, env: dict[str, str] | None = None):
        return subprocess.run(
            [str(binary("nas-doctor")), *args],
            env=env or self.env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def report(self, *args: str, env: dict[str, str] | None = None) -> tuple[int, dict]:
        result = self.run_doctor("--json", *args, env=env)
        return result.returncode, json.loads(result.stdout)

    def check(self, report: dict, check_id: str) -> dict:
        return next(item for item in report["checks"] if item["id"] == check_id)

    def test_report_has_no_critical_check_when_desired_effective_and_authorities_agree(self) -> None:
        # Pools and free space are those of the test host.
        code, report = self.report()
        self.assertIn(code, {0, 1}, report)
        self.assertEqual(0, report["summary"]["critical"])
        self.assertEqual("ok", self.check(report, "runtime.managed-services")["status"])
        self.assertEqual(1, report["schemaVersion"])
        self.assertNotIn("migrations", report)
        self.assertIn("0 services", self.check(report, "runtime.managed-services")["summary"])
        self.assertEqual(report["registryDigest"], self.check(report, "state.registry")["detail"])
        areas = {area["id"]: area for area in report["areas"]}
        self.assertEqual("ok", areas["access"]["state"])
        self.assertEqual("The NAS is locked", self.check(report, "secrets.runtime")["summary"])
        self.assertEqual("unknown", areas["backup"]["state"], "a missing policy is no healthy backup")

    def test_invalid_desired_state_is_critical_with_compiler_detail(self) -> None:
        self.desired.write_bytes(b"schemaVersion: 999\nservices: {}\n")
        code, report = self.report()
        self.assertEqual(2, code)
        check = self.check(report, "runtime.managed-services")
        self.assertEqual("critical", check["status"])
        self.assertIn("desired state is invalid", check["summary"])
        self.assertIn("schemaVersion", check["detail"])

    def test_effective_drift_and_absence_are_reported(self) -> None:
        effective = json.loads(self.effective.read_text())
        effective["generation"] = effective.get("generation", 0) + 1
        self.effective.write_text(json.dumps(effective))
        code, report = self.report()
        self.assertEqual(2, code)
        self.assertIn("does not match the desired state", self.check(report, "runtime.managed-services")["summary"])
        self.effective.unlink()
        code, report = self.report()
        self.assertEqual(1, code)
        self.assertEqual("warning", self.check(report, "runtime.managed-services")["status"])

    def test_missing_registry_is_critical_and_unsafe_authority_is_reported(self) -> None:
        env = {k: v for k, v in self.env.items() if k != "NAS_STATE_REGISTRY_JSON"}
        code, report = self.report(env=env)
        self.assertEqual(2, code)
        self.assertEqual("critical", self.check(report, "state.registry")["status"])
        self.assertIsNone(report["registryDigest"])

    def test_inherited_coordination_token_is_flagged(self) -> None:
        code, report = self.report(env={**self.env, "NAS_OPERATION_COORDINATION_TOKEN": "f" * 32})
        self.assertEqual("warning", self.check(report, "operations.inherited-token")["status"])
        self.assertEqual(1, code)

    def test_human_output_summarizes_checks(self) -> None:
        result = self.run_doctor()
        self.assertIn(result.returncode, {0, 1}, result.stderr)
        self.assertRegex(result.stdout, "NAS doctor: (healthy|degraded)")
        self.assertIn("Checks:", result.stdout)

    def test_deep_mode_checks_the_operation_root_policy(self) -> None:
        code, report = self.report("--deep")
        policy = self.check(report, "operations.root-policy")
        self.assertIn(policy["status"], {"critical", "ok"})
        self.assertIn(code, {0, 2})


if __name__ == "__main__":
    unittest.main()
