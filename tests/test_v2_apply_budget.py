from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))

from tests.v2_apply_native import apply as native_apply, apply_configuration  # noqa: E402


class ApplyBudgetTests(unittest.TestCase):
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
