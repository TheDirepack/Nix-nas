from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))

from tests.v2_reference import nas_v2_apply_budget as budget  # noqa: E402
from tests.v2_apply_native import apply as native_apply, apply_configuration  # noqa: E402


class ApplyBudgetTests(unittest.TestCase):
    def test_budget_publication_preserves_complete_packet_on_write_failure(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired = root / "services.yaml"
            state = root / "state.json"
            desired.write_text('{"schemaVersion":3,"services":{"demo":{}}}')
            target = root / "budget.json"
            command = [
                binary("nas-v2"),
                "apply-budget",
                "--desired",
                str(desired),
                "--state",
                str(state),
                "--output",
                str(target),
            ]
            subprocess.run(command, check=True, capture_output=True, timeout=10)
            old = target.read_bytes()
            state.write_text('{"activationTimeoutSeconds":true}')
            failed = subprocess.run(command, capture_output=True, timeout=10, check=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(target.read_bytes(), old)
            self.assertEqual(list(root.glob(".budget.json.*")), [])

    def test_diamond_dependencies_are_counted_once_and_malformed_services_fail(self):
        document = {
            "services": {
                "a": {"readiness": {"timeoutSeconds": 100}},
                "b": {"dependencies": [{"service": "a"}]},
                "c": {"dependencies": [{"service": "a"}]},
                "d": {
                    "dependencies": [{"service": "b", "condition": "started"}, {"service": "c", "condition": "started"}]
                },
            }
        }
        expected = budget.document_budget(document)
        document["services"]["d"]["dependencies"].append({"service": "a"})
        self.assertEqual(budget.document_budget(document), expected)
        with self.assertRaisesRegex(ValueError, "services must be an object"):
            budget.document_budget({"services": []})

    def test_ordered_gates_and_sequential_owners_fit_the_armed_budget(self):
        document = {
            "services": {
                "a": {"readiness": {"timeoutSeconds": 100}},
                "b": {"readiness": {"timeoutSeconds": 100}, "dependencies": [{"service": "a", "condition": "ready"}]},
                "c": {"dependencies": [{"service": "b", "condition": "ready"}]},
            }
        }
        limits = budget.document_budget(document)
        self.assertGreater(limits["commandSeconds"], 200)
        self.assertGreater(limits["transactionSeconds"], 400)
        document["services"]["c"]["dependencies"][0].pop("condition")
        self.assertEqual(budget.document_budget(document), limits)

    def test_previous_generation_and_callers_share_the_budget(self):
        with tempfile.TemporaryDirectory() as raw:
            desired = pathlib.Path(raw) / "services.yaml"
            state = pathlib.Path(raw) / "state.json"
            desired.write_text('{"schemaVersion":3,"services":{"demo":{}}}')
            initial = budget.authority_budget(desired, state)
            state.write_text(json.dumps({"ownedUnits": ["old.service"], "activationTimeoutSeconds": 900}))
            current = budget.authority_budget(desired, state)
            self.assertGreater(current["transactionSeconds"], initial["transactionSeconds"] + 900)
            self.assertEqual(current["commandSeconds"], 900)
            self.assertEqual(current["desiredSha256"], hashlib.sha256(desired.read_bytes()).hexdigest())
            with mock.patch.object(budget, "authority_budget", return_value=current):
                self.assertEqual(budget.client_timeout(), current["transactionSeconds"] + 30)

    def test_changed_authority_is_rejected_before_compilation(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env, desired = apply_configuration(root, history=False)
            packet = root / "budget.json"
            effective_path = pathlib.Path(env["NAS_V2_EFFECTIVE"])
            env["NAS_V2_APPLY_BUDGET"] = str(packet)
            packet.write_text(json.dumps({"desiredSha256": "0" * 64}))
            result = native_apply(env)
            self.assertEqual(result.returncode, 1)
            self.assertIn("changed after apply budgeting", result.stderr)
            self.assertFalse(effective_path.exists())

            expected = hashlib.sha256(desired.read_bytes()).hexdigest()
            packet.write_text(json.dumps({"desiredSha256": expected}))
            result = native_apply(env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(effective_path.read_text())["provenance"]["desiredSha256"], expected)

    def test_budget_race_preserves_newer_authority_and_history(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env, desired = apply_configuration(root, history=True)
            applied = native_apply(env)
            self.assertEqual(applied.returncode, 0, applied.stderr)
            command = ["git", "--git-dir", env["NAS_V2_HISTORY_REPOSITORY"], "rev-parse", "HEAD"]
            old_head = subprocess.check_output(command, text=True)
            current = (root / "runtime/current").resolve(strict=True)
            packet = root / "budget.json"
            packet.write_text(json.dumps({"desiredSha256": hashlib.sha256(desired.read_bytes()).hexdigest()}))
            newer = '{"schemaVersion":3,"generation":2,"services":{}}'
            desired.write_text(newer)
            failed = native_apply({**env, "NAS_V2_APPLY_BUDGET": str(packet)})
            self.assertEqual(failed.returncode, 1)
            self.assertIn("changed after apply budgeting", failed.stderr)
            self.assertEqual(desired.read_text(), newer)
            self.assertEqual((root / "runtime/current").resolve(strict=True), current)
            self.assertEqual(subprocess.check_output(command, text=True), old_head)

    def test_guard_preparation_cli_emits_revision_bound_finite_budget(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired = root / "services.yaml"
            state = root / "state.json"
            desired.write_text('{"schemaVersion":3,"services":{"demo":{}}}')
            command = [binary("nas-v2"), "apply-budget", "--desired", str(desired), "--state", str(state)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True)
            self.assertEqual(json.loads(result.stdout), budget.authority_budget(desired, state))
            self.assertGreater(json.loads(result.stdout)["transactionSeconds"], 300)
            packet = root / "budget.json"
            written = subprocess.run(
                [*command, "--output", str(packet)], capture_output=True, text=True, timeout=10, check=True
            )
            self.assertEqual(written.stdout, "")
            self.assertEqual(json.loads(packet.read_text()), json.loads(result.stdout))
            state.write_text('{"activationTimeoutSeconds":true}')
            with self.assertRaisesRegex(ValueError, "previous activation budget"):
                budget.authority_budget(desired, state)
            with mock.patch.object(budget, "authority_budget", side_effect=ValueError("invalid authority")):
                self.assertEqual(budget.client_timeout(), 330)
