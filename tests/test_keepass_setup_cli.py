from __future__ import annotations

import getpass
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary
from tests.keepass_setup_fakes import install_fakes, operations


class KeePassSetupCommandTests(unittest.TestCase):
    password = "correct horse battery staple"

    def invoke(
        self, *args: str, payload: str = "", env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [binary("nas-keepass-setup"), *args],
            input=payload,
            env={**os.environ, **(env or {})},
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_strength_requires_bounded_lines_and_different_passwords(self) -> None:
        self.assertEqual(self.invoke("check-strength", payload=self.password + "\n").returncode, 0)
        self.assertEqual(
            self.invoke("check-strength", payload=self.password + "\na different administrator password\n").returncode,
            0,
        )
        for payload in (
            "",
            "a short one\n",
            "a\tcontrol\n",
            f"{self.password}\n{self.password}\n",
            f"{self.password}\na\nb\n",
        ):
            with self.subTest(payload=repr(payload)):
                result = self.invoke("check-strength", payload=payload)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn(self.password, result.stdout + result.stderr)

    def test_verifier_round_trip_mismatch_and_legacy_emit_no_plaintext(self) -> None:
        payload = f"{self.password}\n1\nalice\ntest account password\n"
        created = self.invoke("verifier", "create", payload=payload)
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(set(json.loads(created.stdout)), {"algorithm", "salt", "digest"})
        verified = self.invoke("verifier", "verify", payload=created.stdout + payload)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        mismatch = self.invoke("verifier", "verify", payload=created.stdout + payload.replace("alice", "bob"))
        self.assertEqual(mismatch.returncode, 3, mismatch.stderr)
        malformed = self.invoke("verifier", "verify", payload="invalid\n" + payload)
        self.assertEqual(malformed.returncode, 3, malformed.stderr)
        legacy = self.invoke("verifier", "legacy", payload=payload)
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        self.assertEqual(set(json.loads(legacy.stdout)), {"alice"})
        for result in (created, verified, mismatch, malformed, legacy):
            self.assertNotIn(self.password, result.stdout + result.stderr)
            self.assertNotIn("test account password", result.stdout + result.stderr)

    def test_verifier_rejects_truncated_or_ambiguous_frames(self) -> None:
        for suffix in ("", "1025\n", "1\n", "1\nalice\n", "0\nextra\n"):
            with self.subTest(suffix=repr(suffix)):
                result = self.invoke("verifier", "create", payload=self.password + "\n" + suffix)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, "")
        self.assertEqual(self.invoke("verifier", "unknown").returncode, 2)

    def test_database_verifies_existing_and_creates_without_exposing_password(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env = install_fakes(root)
            db = root / "NAS.kdbx"
            options = ("--database", str(db), "--owner", getpass.getuser(), "--managed-dataset", "unencrypted")
            db.write_text("original", encoding="utf-8")
            verified = self.invoke("database", "--mode", "verify", *options, payload=self.password + "\n", env=env)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["result"], "existing")
            self.assertEqual(db.read_text(encoding="utf-8"), "original")
            db.unlink()
            missing = self.invoke("database", "--mode", "verify", *options, payload=self.password + "\n", env=env)
            self.assertEqual(missing.returncode, 1, missing.stderr)
            self.assertIn("does not exist", missing.stderr)
            created = self.invoke("database", "--mode", "create", *options, payload=self.password + "\n", env=env)
            self.assertEqual(created.returncode, 0, created.stderr)
            self.assertEqual(json.loads(created.stdout)["result"], "created")
            log = operations(root)
            self.assertIn("--set-password", next(line for line in log if "db-create" in line))
            self.assertIn("db-info", log[-1])
            self.assertFalse([line for line in log if "--pw-stdin" in line or self.password in line])

    def test_database_rejects_symlinks_and_protects_encrypted_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env = install_fakes(root)
            db = root / "NAS.kdbx"
            options = ("database", "--mode", "create", "--database", str(db), "--owner", getpass.getuser())
            db.symlink_to("missing")
            rejected = self.invoke(*options, payload=self.password + "\n", env=env)
            self.assertEqual(rejected.returncode, 1, rejected.stderr)
            self.assertIn("not a regular file", rejected.stderr)
            db.unlink()
            db.write_text("existing", encoding="utf-8")
            for dataset in ("encrypted", "unknown"):
                with self.subTest(dataset=dataset):
                    rejected = self.invoke(
                        *options,
                        "--managed-dataset",
                        dataset,
                        payload=self.password + "\n",
                        env={**env, "FAKE_DB_INFO_FAIL": "1"},
                    )
                    self.assertEqual(rejected.returncode, 1, rejected.stderr)
                    self.assertEqual(db.read_text(encoding="utf-8"), "existing")
                    self.assertFalse(any("db-create" in line for line in operations(root)))
            verified = self.invoke(*options, "--managed-dataset", "encrypted", payload=self.password + "\n", env=env)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["result"], "existing")
            self.assertEqual(db.read_text(encoding="utf-8"), "existing")
            self.assertFalse(any("db-create" in line for line in operations(root)))

    def test_database_preserves_old_file_if_creation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env = {**install_fakes(root), "FAKE_DB_CREATE_FAIL": "1"}
            db = root / "NAS.kdbx"
            db.write_text("recoverable contents", encoding="utf-8")
            result = self.invoke(
                "database",
                "--mode",
                "create",
                "--database",
                str(db),
                "--owner",
                getpass.getuser(),
                "--managed-dataset",
                "unencrypted",
                payload=self.password + "\n",
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("KeePassXC could not create", result.stderr)
            self.assertFalse(db.exists())
            (preserved,) = root.glob("NAS.kdbx.replaced-*")
            self.assertEqual(preserved.read_text(encoding="utf-8"), "recoverable contents")

    def test_database_preserves_old_file_before_key_file_creation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            env = {**install_fakes(root), "FAKE_DB_INFO_FAIL": "1"}
            db = root / "NAS.kdbx"
            db.write_text("recoverable contents", encoding="utf-8")
            key = root / "test-key"
            key.touch()
            result = self.invoke(
                "database",
                "--mode",
                "create",
                "--database",
                str(db),
                "--key-file",
                str(key),
                "--owner",
                getpass.getuser(),
                "--managed-dataset",
                "unencrypted",
                payload=self.password + "\n",
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            (preserved,) = root.glob("NAS.kdbx.replaced-*")
            self.assertEqual(preserved.read_text(encoding="utf-8"), "recoverable contents")
            create = next(line for line in operations(root) if "db-create" in line)
            self.assertIn(f"--set-key-file {key}", create)


if __name__ == "__main__":
    unittest.main()
