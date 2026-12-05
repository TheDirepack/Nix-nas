"""Black-box tests of the Go nas-state command; the logic is unit-tested under go/internal/nasstate."""

from __future__ import annotations

import io
import json
import os
import pathlib
import socket
import subprocess
import tarfile
import tempfile
import unittest

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]


def spec(name: str, source: pathlib.Path, *, sensitive: bool = False, optional: bool = False, mode: str = "0640"):
    return {
        "name": name,
        "source": str(source),
        "kind": "path",
        "sensitive": sensitive,
        "optional": optional,
        "restoreStrategy": "path-policy",
        "owner": "root",
        "group": "root",
        "rootMode": mode,
    }


class NasStateCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        self.public = self.root / "public.txt"
        self.secret = self.root / "secret.txt"
        self.public.write_text("one\n")
        self.secret.write_text("secret\n")
        self.secret.chmod(0o600)
        key = self.root / "signing-key"
        key.write_text("ab" * 32 + "\n")
        key.chmod(0o600)
        operations = self.root / "operations"
        operations.mkdir(mode=0o770)
        operations.chmod(0o770)
        self.registry = json.dumps(
            [
                spec("public", self.public),
                spec("secret", self.secret, sensitive=True, mode="0600"),
                spec("optional", self.root / "absent", optional=True, mode="0750"),
            ]
        )
        self.env = {
            **{k: v for k, v in os.environ.items() if not k.startswith("NAS_")},
            "NAS_STATE_ALLOW_UNPRIVILEGED": "1",
            "NAS_STATE_EXPORT_QUIESCE": "0",
            "NAS_STATE_REGISTRY_JSON": self.registry,
            "NAS_STATE_SIGNING_KEY": str(key),
            "NAS_STATE_RUNTIME_ROOT": str(self.root / "runtime"),
            "NAS_STATE_ROLLBACK_ROOT": str(self.root / "rollbacks"),
            "NAS_STATE_RESTORE_JOURNAL": str(self.root / "restore-journal.json"),
            "NAS_OPERATION_ROOT": str(operations),
        }
        self.bundle = self.root / "state.tar.gz"
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        for name, body in (
            ("systemctl", 'case "$1" in is-active) exit 1;; *) exit 0;; esac\n'),
            ("nmcli", "exit 0\n"),
        ):
            script = fake_bin / name
            script.write_text("#!/bin/sh\n" + body)
            script.chmod(0o755)
        self.env["PATH"] = f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}"

    def run_state(self, *args: str, env: dict[str, str] | None = None, runner: tuple[str, ...] = ()):
        return subprocess.run(
            [*runner, str(binary("nas-state")), *args],
            env=env or self.env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def export(self, *args: str) -> dict:
        result = self.run_state("export", str(self.bundle), *args)
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def test_authorities_lists_the_generated_registry(self) -> None:
        result = self.run_state("authorities")
        self.assertEqual(0, result.returncode, result.stderr)
        listed = json.loads(result.stdout)
        self.assertEqual(2, listed["schemaVersion"])
        self.assertRegex(listed["registryDigest"], r"^[0-9a-f]{64}$")
        self.assertEqual(["public", "secret", "optional"], [item["name"] for item in listed["authorities"]])

    def test_direct_execution_cannot_fall_back_to_a_broad_legacy_registry(self) -> None:
        env = {k: v for k, v in self.env.items() if k != "NAS_STATE_REGISTRY_JSON"}
        result = self.run_state("authorities", env=env)
        self.assertEqual(1, result.returncode)
        self.assertIn("registry is required", result.stderr)

    def test_export_validate_and_diff_report_drift_with_exit_codes(self) -> None:
        manifest = self.export("--include-sensitive")
        self.assertTrue(manifest["complete"])
        self.assertEqual(0o600, self.bundle.stat().st_mode & 0o777)
        self.assertEqual(0, self.run_state("validate", str(self.bundle)).returncode)
        clean = self.run_state("diff", str(self.bundle), "--json")
        self.assertEqual(0, clean.returncode, clean.stderr)
        self.assertEqual("match", json.loads(clean.stdout)["result"])
        self.public.write_text("two\n")
        drift = self.run_state("diff", str(self.bundle))
        self.assertEqual(1, drift.returncode)
        self.assertIn("public: drift", drift.stdout)

    def test_partial_bundle_is_indeterminate_and_needs_allow_partial(self) -> None:
        self.assertFalse(self.export()["complete"])
        diff = self.run_state("diff", str(self.bundle), "--json")
        self.assertEqual(2, diff.returncode)
        self.assertTrue(json.loads(diff.stdout)["indeterminate"])
        self.public.write_text("two\n")
        restore = self.run_state("restore", str(self.bundle), "--apply", "--confirm-host", socket.gethostname())
        self.assertEqual(1, restore.returncode)
        self.assertIn("allow-partial", restore.stderr)
        self.assertEqual("two\n", self.public.read_text())

    def test_restore_requires_apply_and_restores_with_a_rollback_bundle(self) -> None:
        self.export("--include-sensitive")
        self.public.write_text("two\n")
        dry = self.run_state("restore", str(self.bundle), "--confirm-host", socket.gethostname())
        self.assertEqual(1, dry.returncode)
        self.assertIn("Restore requires --apply", dry.stderr)
        self.assertEqual("two\n", self.public.read_text())
        result = self.run_state(
            "restore", str(self.bundle), "--apply", "--confirm-host", socket.gethostname(), "--include-sensitive"
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("one\n", self.public.read_text())
        self.assertTrue(pathlib.Path(json.loads(result.stdout)["rollbackBundle"]).is_file())
        rollbacks = json.loads(self.run_state("rollbacks").stdout)
        self.assertEqual(1, len(rollbacks["bundles"]))
        pruned = self.run_state("prune-rollbacks")
        self.assertEqual(0, pruned.returncode, pruned.stderr)

    def test_restore_rejects_a_wrong_host(self) -> None:
        self.export("--include-sensitive")
        result = self.run_state(
            "restore", str(self.bundle), "--apply", "--confirm-host", "not-this-host", "--include-sensitive"
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("hostname", result.stderr)

    def test_tampered_manifest_is_rejected_before_extraction_or_mutation(self) -> None:
        self.export("--include-sensitive")
        tampered = self.root / "tampered.tar.gz"
        with tarfile.open(self.bundle) as source, tarfile.open(tampered, "w:gz") as target:
            for member in source:
                data = None
                if member.isreg():
                    file = source.extractfile(member)
                    assert file is not None
                    with file:
                        data = file.read()
                if member.name == "manifest.json":
                    assert data is not None
                    manifest = json.loads(data)
                    manifest["hostName"] = "elsewhere"
                    data = json.dumps(manifest).encode()
                    member.size = len(data)
                target.addfile(member, io.BytesIO(data) if data is not None else None)
        self.public.write_text("two\n")
        result = self.run_state(
            "restore", str(tampered), "--apply", "--confirm-host", socket.gethostname(), "--include-sensitive"
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("signature verification failed", result.stderr)
        self.assertEqual("two\n", self.public.read_text())

    def test_path_traversal_and_special_members_are_rejected(self) -> None:
        for name, kind in (("../escape", tarfile.REGTYPE), ("payload/link", tarfile.SYMTYPE)):
            with self.subTest(name=name):
                malicious = self.root / "malicious.tar.gz"
                with tarfile.open(malicious, "w:gz") as archive:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.linkname = "/etc/passwd" if kind == tarfile.SYMTYPE else ""
                    data = b"x" if kind == tarfile.REGTYPE else b""
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
                result = self.run_state("validate", str(malicious))
                self.assertEqual(1, result.returncode)
                self.assertFalse((self.root.parent / "escape").exists())

    def test_symlink_authority_cannot_be_exported(self) -> None:
        link = self.root / "link.txt"
        link.symlink_to(self.public)
        env = {**self.env, "NAS_STATE_REGISTRY_JSON": json.dumps([spec("linked", link)])}
        result = self.run_state("export", str(self.bundle), env=env)
        self.assertEqual(1, result.returncode)
        self.assertIn("symlink", result.stderr)

    def test_export_runs_inside_a_parent_operation_with_the_appliance_class(self) -> None:
        runner = (str(binary("nas-operation-run")), "--action", "nested-state-contract", "--class", "appliance", "--")
        result = self.run_state("export", str(self.bundle), runner=runner)
        self.assertEqual(0, result.returncode, result.stderr)
        narrow = (str(binary("nas-operation-run")), "--action", "narrow", "--class", "storage", "--")
        refused = self.run_state("export", str(self.bundle), runner=narrow)
        self.assertEqual(1, refused.returncode)

    def test_forged_coordination_proof_fails_closed(self) -> None:
        env = {**self.env, "NAS_OPERATION_COORDINATION_TOKEN": "0" * 32}
        result = self.run_state("export", str(self.bundle), env=env)
        self.assertEqual(1, result.returncode)
        self.assertFalse(self.bundle.exists())

    def test_unresolved_restore_journal_blocks_new_restores_until_acknowledged(self) -> None:
        self.export("--include-sensitive")
        journal = {
            "schemaVersion": 1,
            "workflow": "state-restore",
            "status": "manual-recovery-required",
            "updatedAt": 1,
            "restoreId": "a" * 24,
        }
        pathlib.Path(self.env["NAS_STATE_RESTORE_JOURNAL"]).write_text(json.dumps(journal))
        blocked = self.run_state(
            "restore", str(self.bundle), "--apply", "--confirm-host", socket.gethostname(), "--include-sensitive"
        )
        self.assertEqual(1, blocked.returncode)
        self.assertIn("Unresolved state restore", blocked.stderr)
        wrong = self.run_state("acknowledge-recovery", "--restore-id", "b" * 24, "--confirm-host", socket.gethostname())
        self.assertEqual(1, wrong.returncode)
        right = self.run_state("acknowledge-recovery", "--restore-id", "a" * 24, "--confirm-host", socket.gethostname())
        self.assertEqual(0, right.returncode, right.stderr)
        self.assertTrue(pathlib.Path(json.loads(right.stdout)["evidence"]).is_file())


if __name__ == "__main__":
    unittest.main()
