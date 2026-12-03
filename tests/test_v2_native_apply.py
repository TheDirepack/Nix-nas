from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class V2NativeApplyTests(unittest.TestCase):
    def configuration(self, root: pathlib.Path, *, history: bool) -> tuple[dict[str, str], pathlib.Path]:
        runtime = root / "runtime"
        runtime.mkdir()
        desired = root / "services.yaml"
        desired.write_text("schemaVersion: 3\nservices: {}\n")
        policy = ROOT / "services/nas_policy"
        env = {
            **os.environ,
            "NAS_V2_DESIRED": str(desired),
            "NAS_V2_SCHEMA": str(ROOT / "schemas/managed-services-v3.schema.json"),
            "NAS_V2_PLATFORM": "",
            "NAS_V2_APP_ROOT": str(root / "apps"),
            "NAS_V2_EFFECTIVE": str(runtime / "effective.json"),
            "NAS_V2_PLAN": str(runtime / "plan.json"),
            "NAS_V2_CADDY": str(runtime / "caddy-managed.conf"),
            "NAS_V2_PORTAL": str(runtime / "portal.json"),
            "NAS_V2_SYSTEMD": str(runtime / "systemd"),
            "NAS_V2_BACKUP_INVENTORY": str(runtime / "backup-resources.json"),
            "NAS_V2_RESTIC_PATHS": str(runtime / "restic-v2-paths"),
            "NAS_V2_FIREWALLD": str(runtime / "firewalld"),
            "NAS_V2_FIREWALLD_ENABLED": "0",
            "NAS_V2_HISTORY_REPOSITORY": str(root / "history.git") if history else "",
            "NAS_V2_GENERATION_READER_GROUP": "",
            "NAS_V2_APPLY_BUDGET": "",
            "NAS_V2_CADDY_BIN": "/bin/true",
            "NAS_V2_IDENTITY_HEADERS": str(policy / "identity-headers.json"),
            "NAS_V2_PROBE_POLICY": str(policy / "proxy-probes.caddy"),
            "NAS_V2_SYSTEMD_ANALYZE_BIN": "/bin/true",
            "NAS_V2_SYSTEMCTL_BIN": "/bin/true",
        }
        return env, desired

    def apply(self, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [env["NAS_V2_GO_BIN"], "apply"], env=env, capture_output=True, text=True, timeout=30, check=False
        )

    def test_public_entry_publishes_all_outputs_with_exact_revision(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env, desired = self.configuration(root, history=True)
            first = self.apply(env)
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            current = root / "runtime/current"
            generation = current.resolve()
            effective_path = pathlib.Path(env["NAS_V2_EFFECTIVE"])
            effective = json.loads(effective_path.read_text())
            plan = json.loads(pathlib.Path(env["NAS_V2_PLAN"]).read_text())
            self.assertEqual(effective_path.resolve().parent, generation)
            self.assertEqual(effective["provenance"], plan["provenance"])
            self.assertEqual(generation.name, plan["desiredRevision"])
            self.assertEqual(json.loads(pathlib.Path(env["NAS_V2_BACKUP_INVENTORY"]).read_text())["resources"], [])
            self.assertTrue((generation / "systemd/manifest.json").exists())
            self.assertIn("nas_v2_managed_paths", pathlib.Path(env["NAS_V2_CADDY"]).read_text())

            desired.write_text("schemaVersion: 3\nservices: [invalid]\n")
            rejected = self.apply(env)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(current.resolve(), generation)
            self.assertEqual(json.loads(effective_path.read_text()), effective)

    def test_budget_digest_mismatch_fails_before_history_or_publication(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env, desired = self.configuration(root, history=True)
            budget = root / "budget.json"
            result = subprocess.run(
                [
                    env["NAS_V2_GO_BIN"],
                    "apply-budget",
                    "--desired",
                    str(desired),
                    "--state",
                    str(root / "previous.json"),
                    "--output",
                    str(budget),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            env["NAS_V2_APPLY_BUDGET"] = str(budget)
            desired.write_text("# a concurrent desired edit\nschemaVersion: 3\nservices: {}\n")
            rejected = self.apply(env)
            self.assertIn("desired state changed after apply budgeting", rejected.stderr)
            self.assertFalse((root / "history.git").exists())
            self.assertFalse((root / "runtime/current").exists())

    def test_authority_change_during_validation_preserves_current_generation(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env, desired = self.configuration(root, history=True)
            first = self.apply(env)
            self.assertEqual(first.returncode, 0, first.stderr)
            current = root / "runtime/current"
            original = current.resolve()
            desired.write_text("schemaVersion: 3\nservices: {}\n# compile this revision\n")
            validator = root / "fixture-validator"
            validator.write_text(
                '#!/bin/sh\nprintf "\\n# an external writer changed the authority\\n" >> "$NAS_V2_DESIRED"\n'
            )
            validator.chmod(0o700)
            result = self.apply({**env, "NAS_V2_CADDY_BIN": str(validator)})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("desired state changed before generation selection", result.stderr)
            self.assertEqual(current.resolve(), original)
            self.assertEqual(list(original.parent.iterdir()), [original])

    def test_direct_apply_removes_only_owned_stale_systemd_entries(self):
        with tempfile.TemporaryDirectory() as raw:
            env, _ = self.configuration(pathlib.Path(raw), history=False)
            output = pathlib.Path(env["NAS_V2_SYSTEMD"])
            units = output / "units"
            units.mkdir(parents=True)
            stale, note = units / "nas-v2-old.service", output / "operator-notes.txt"
            stale.write_text("[Unit]\n")
            note.write_text("local note\n")
            done = self.apply(env)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertFalse(stale.exists())
            self.assertTrue(note.exists())
            self.assertTrue((output / "manifest.json").exists())
