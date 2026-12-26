from __future__ import annotations

import hashlib
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any
import json
import shlex

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_cli import nas_v2_history as history  # noqa: E402

APPLIED_REF = "refs/nas/applied"
PREVIOUS_APPLIED_REF = "refs/nas/previous-applied"
DESIRED_REF = "refs/heads/main"


def _read_ref(repository, ref):
    result = subprocess.run(
        ["git", f"--git-dir={repository}", "rev-parse", "--verify", ref],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    return result.stdout.strip() if result.returncode == 0 else None


@unittest.skipUnless(shutil.which("git"), "git is required")
class V2HistoryTests(unittest.TestCase):
    def write_authority(self, root: pathlib.Path, value: str) -> pathlib.Path:
        authority = root / "services.yaml"
        authority.write_text(value, encoding="utf-8")
        return authority

    def test_record_tracks_only_authority_and_mark_applied(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            (root / "unrelated.txt").write_text("must never be tracked\n", encoding="utf-8")
            repository = root / "history.git"

            first = history.record_desired(authority=authority, repository=repository)
            self.assertTrue(first["changed"])
            status = history.history_status(authority=authority, repository=repository)
            self.assertEqual(status["desired"], first["head"])
            self.assertIsNone(status["applied"])

            applied = history.mark_applied(authority=authority, repository=repository)
            self.assertEqual(applied["applied"], first["head"])
            status = history.history_status(authority=authority, repository=repository)
            self.assertTrue(status["inSync"])

            names = subprocess.check_output(
                [
                    "git",
                    f"--git-dir={repository}",
                    f"--work-tree={root}",
                    "ls-tree",
                    "-r",
                    "--name-only",
                    "HEAD",
                ],
                text=True,
            ).splitlines()
            self.assertEqual(names, ["services.yaml"])

    def test_noop_record_reuses_head(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            first = history.record_desired(authority=authority, repository=repository)
            second = history.record_desired(authority=authority, repository=repository)
            self.assertFalse(second["changed"])
            self.assertEqual(second["head"], first["head"])

    def test_bootstrap_baseline_is_parent_of_first_desired_revision(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(
                root,
                "schemaVersion: 3\nservices:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n",
            )
            repository = root / "history.git"

            baseline = history.ensure_bootstrap_applied(authority=authority, repository=repository)
            desired = history.record_desired(authority=authority, repository=repository)

            self.assertTrue(baseline["created"])
            self.assertEqual(
                history.history_status(authority=authority, repository=repository)["applied"], baseline["applied"]
            )
            self.assertNotEqual(desired["head"], baseline["applied"])
            parent = subprocess.check_output(
                ["git", f"--git-dir={repository}", "rev-parse", f"{desired['head']}^"], text=True
            ).strip()
            self.assertEqual(parent, baseline["applied"])

            restored = history.restore_applied(
                authority=authority,
                repository=repository,
                failed_commit=desired["head"],
            )
            self.assertTrue(restored["changed"])
            self.assertEqual(authority.read_text(encoding="utf-8"), "schemaVersion: 3\nservices: {}\n")

    def test_bootstrap_refuses_an_existing_unapplied_history(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            history.record_desired(authority=authority, repository=repository)
            with self.assertRaisesRegex(history.DesiredStateHistoryError, "no applied revision"):
                history.ensure_bootstrap_applied(authority=authority, repository=repository)

    def test_bootstrap_ref_lock_failure_leaves_no_refs_and_can_retry(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            original = "schemaVersion: 3\nservices:\n  demo: {}\n"
            authority = self.write_authority(root, original)
            repository = root / "history.git"
            history.ensure_repository(authority=authority, repository=repository)
            lock = repository / f"{APPLIED_REF}.lock"
            lock.parent.mkdir(parents=True, exist_ok=True)
            lock.touch()

            with self.assertRaises(history.DesiredStateHistoryError):
                history.ensure_bootstrap_applied(authority=authority, repository=repository)
            for ref in (DESIRED_REF, APPLIED_REF):
                self.assertIsNone(_read_ref(repository, ref))
            self.assertEqual(authority.read_text(encoding="utf-8"), original)

            lock.unlink()
            baseline = history.ensure_bootstrap_applied(authority=authority, repository=repository)
            self.assertTrue(baseline["created"])
            for ref in (DESIRED_REF, APPLIED_REF):
                self.assertEqual(_read_ref(repository, ref), baseline["applied"])

    def test_bootstrap_interrupted_transaction_can_retry(self) -> None:
        for committed in (False, True):
            with self.subTest(committed=committed), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                authority = self.write_authority(root, "schemaVersion: 3\nservices:\n  demo: {}\n")
                original = authority.read_bytes()
                repository = root / "history.git"
                real_git = shutil.which("git")
                assert real_git is not None
                wrapper = root / "git-fixture"
                wrapper.write_text(
                    "#!/bin/sh\n"
                    'for arg in "$@"; do\n'
                    '    if [ "$arg" = "update-ref" ]; then\n'
                    + (
                        f'        {shlex.quote(real_git)} "$@"\n'
                        if committed
                        else f"        sed '/^commit$/d' | {shlex.quote(real_git)} \"$@\"\n"
                    )
                    + '        echo "injected interruption" >&2\n        exit 97\n'
                    "    fi\ndone\n"
                    f'exec {shlex.quote(real_git)} "$@"\n'
                )
                wrapper.chmod(0o700)
                with self.assertRaisesRegex(history.DesiredStateHistoryError, "injected interruption"):
                    history.ensure_bootstrap_applied(authority=authority, repository=repository, git_bin=str(wrapper))

                desired = _read_ref(repository, DESIRED_REF)
                applied = _read_ref(repository, APPLIED_REF)
                self.assertEqual(desired, applied)
                self.assertEqual(applied is not None, committed)
                retry = history.ensure_bootstrap_applied(authority=authority, repository=repository)
                self.assertEqual(retry["created"], not committed)
                self.assertEqual(_read_ref(repository, DESIRED_REF), retry["applied"])
                self.assertEqual(_read_ref(repository, APPLIED_REF), retry["applied"])
                self.assertEqual(authority.read_bytes(), original)

    def test_bootstrap_refuses_legacy_partial_baseline_without_changing_it(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            baseline = history.ensure_bootstrap_applied(authority=authority, repository=repository)
            subprocess.run(["git", f"--git-dir={repository}", "update-ref", "-d", APPLIED_REF], check=True)

            with self.assertRaisesRegex(history.DesiredStateHistoryError, "no applied revision"):
                history.ensure_bootstrap_applied(authority=authority, repository=repository)
            self.assertEqual(_read_ref(repository, DESIRED_REF), baseline["applied"])
            self.assertIsNone(_read_ref(repository, APPLIED_REF))

    def test_bootstrap_cli_creates_the_baseline_before_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(
                root,
                "schemaVersion: 3\nservices:\n  demo: {}\n",
            )
            repository = root / "history.git"
            result = subprocess.run(
                [
                    binary("nas-v2"),
                    "history",
                    "bootstrap",
                    "--authority",
                    str(authority),
                    "--repository",
                    str(repository),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            self.assertTrue(json.loads(result.stdout)["created"])
            self.assertIsNotNone(history.history_status(authority=authority, repository=repository)["applied"])

    def test_restore_is_idempotent_when_failure_happens_before_first_desired_record(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            baseline = history.ensure_bootstrap_applied(authority=authority, repository=repository)["applied"]

            restored = history.restore_applied(
                authority=authority,
                repository=repository,
                failed_commit=baseline,
            )

            self.assertFalse(restored["changed"])
            self.assertEqual(restored["restoredFrom"], baseline)
            self.assertEqual(history.history_status(authority=authority, repository=repository)["applied"], baseline)

    def test_rollback_after_mark_applied_uses_the_previous_revision(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            baseline = history.ensure_bootstrap_applied(authority=authority, repository=repository)["applied"]
            authority.write_text(
                "schemaVersion: 3\nservices:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n",
                encoding="utf-8",
            )
            failed = history.record_desired(authority=authority, repository=repository)["head"]
            history.mark_applied(authority=authority, repository=repository, commit=failed)

            restored = history.restore_applied(
                authority=authority,
                repository=repository,
                failed_commit=failed,
            )

            status = history.history_status(authority=authority, repository=repository)
            self.assertTrue(restored["changed"])
            self.assertEqual(restored["restoredFrom"], baseline)
            self.assertEqual(status["applied"], baseline)
            self.assertIsNone(_read_ref(repository, PREVIOUS_APPLIED_REF))
            self.assertEqual(authority.read_text(encoding="utf-8"), "schemaVersion: 3\nservices: {}\n")

    def test_restore_applied_preserves_failed_attempt_in_history(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            original = "# Nix NAS desired state\nschemaVersion: 3\nservices: {}\n"
            authority = self.write_authority(root, original)
            repository = root / "history.git"
            good = history.record_desired(authority=authority, repository=repository)
            history.mark_applied(authority=authority, repository=repository)

            authority.write_text(
                "# Nix NAS desired state\nschemaVersion: 3\nservices:\n  broken: {}\n",
                encoding="utf-8",
            )
            failed = history.record_desired(
                authority=authority,
                repository=repository,
                message="Attempt broken configuration",
            )
            self.assertNotEqual(failed["head"], good["head"])

            restored = history.restore_applied(
                authority=authority,
                repository=repository,
                failed_commit=failed["head"],
            )
            self.assertTrue(restored["changed"])
            self.assertFalse(restored["superseded"])
            self.assertEqual(restored["restoredFrom"], good["head"])
            self.assertEqual(authority.read_text(encoding="utf-8"), original)
            self.assertNotEqual(restored["head"], failed["head"])

            log = subprocess.check_output(
                ["git", f"--git-dir={repository}", "log", "--format=%s", "-3", "HEAD"],
                text=True,
            ).splitlines()
            self.assertEqual(log[0], "Automatic rollback to last applied Managed Services V2 state")
            self.assertIn("Attempt broken configuration", log)

    def test_restore_preserves_exact_authority_bytes_and_mode(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = root / "services.yaml"
            repository = root / "history.git"
            original = b"# operator comment\r\nschemaVersion: 3\r\nservices: {}\r\n"
            authority.write_bytes(original)
            authority.chmod(0o640)
            current = history.record_desired(authority=authority, repository=repository)["head"]
            history.mark_applied(authority=authority, repository=repository, commit=current)
            authority.write_bytes(b"schemaVersion: 3\nservices:\n  attempted: {}\n")
            failed = history.record_desired(authority=authority, repository=repository)["head"]
            history.mark_applied(authority=authority, repository=repository, commit=failed)
            history.mark_applied(authority=authority, repository=repository, commit=failed)

            restored = history.restore_applied(authority=authority, repository=repository, failed_commit=failed)

            self.assertEqual(restored["restoredFrom"], current)
            self.assertEqual(authority.read_bytes(), original)
            self.assertEqual(authority.stat().st_mode & 0o777, 0o640)

    def test_newer_edit_does_not_keep_a_failed_revision_applied(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            paths: dict[str, Any] = {"authority": authority, "repository": root / "history.git"}
            working = history.ensure_bootstrap_applied(**paths)["applied"]
            authority.write_text("schemaVersion: 3\nservices:\n  failed: {}\n", encoding="utf-8")
            failed = history.record_desired(**paths)["head"]
            history.mark_applied(commit=failed, **paths)
            authority.write_text("schemaVersion: 3\nservices:\n  newer: {}\n", encoding="utf-8")

            self.assertTrue(history.restore_applied(failed_commit=failed, **paths)["superseded"])
            self.assertEqual(_read_ref(paths["repository"], APPLIED_REF), working)
            self.assertIsNone(_read_ref(paths["repository"], PREVIOUS_APPLIED_REF))

    def test_restore_does_not_overwrite_newer_uncompiled_edit(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            original = "schemaVersion: 3\nservices: {}\n"
            authority = self.write_authority(root, original)
            repository = root / "history.git"
            history.record_desired(authority=authority, repository=repository)
            history.mark_applied(authority=authority, repository=repository)

            failed_text = "schemaVersion: 3\nservices:\n  failed: {}\n"
            authority.write_text(failed_text, encoding="utf-8")
            failed = history.record_desired(authority=authority, repository=repository)

            newer = "schemaVersion: 3\nservices:\n  newer: {}\n"
            authority.write_text(newer, encoding="utf-8")
            restored = history.restore_applied(
                authority=authority,
                repository=repository,
                failed_commit=failed["head"],
            )
            self.assertTrue(restored["superseded"])
            self.assertFalse(restored["changed"])
            self.assertIsNone(restored["restoredFrom"])
            self.assertEqual(authority.read_text(encoding="utf-8"), newer)

    def test_pending_marker_is_cleared_only_for_current_commit(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            current = history.record_desired(authority=authority, repository=repository)
            pending = root / "reconcile.pending"
            pending.touch()

            acknowledged = history.acknowledge_pending(
                authority=authority,
                repository=repository,
                commit=current["head"],
                pending=pending,
            )
            self.assertTrue(acknowledged["current"])
            self.assertFalse(pending.exists())

            pending.touch()
            authority.write_text("schemaVersion: 3\nservices:\n  newer: {}\n", encoding="utf-8")
            superseded = history.acknowledge_pending(
                authority=authority,
                repository=repository,
                commit=current["head"],
                pending=pending,
            )
            self.assertFalse(superseded["current"])
            self.assertTrue(pending.exists())

            # A changed application source is not part of the revision.
            pending.write_text("source\n")
            latest = history.record_desired(authority=authority, repository=repository)["head"]
            history.acknowledge_pending(authority=authority, repository=repository, commit=latest, pending=pending)
            self.assertTrue(pending.exists())

    def test_retry_only_when_another_apply_can_succeed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            paths: dict[str, Any] = {"authority": authority, "repository": root / "history.git"}
            applied = history.record_desired(**paths)["head"]
            history.mark_applied(**paths)
            # A source or a native tool failed; the desired state is the applied one.
            self.assertFalse(history.restore_applied(failed_commit=applied, **paths)["retry"])
            # An edit that does not compile leaves no revision, only its digest.
            authority.write_text("schemaVersion: 3\nservices: {broken: {}}\n", encoding="utf-8")
            digest = hashlib.sha256(authority.read_bytes()).hexdigest()
            invalid = history.restore_applied(failed_commit=applied, attempted=digest, **paths)
            self.assertEqual((invalid["superseded"], invalid["retry"]), (False, True))
            self.assertNotIn("broken", authority.read_text(encoding="utf-8"))
            self.assertIn("broken", (root / invalid["rejected"][0]).read_text(encoding="utf-8"))
            # A newer edit stays.
            authority.write_text("schemaVersion: 3\nservices: {broken: {}}\n", encoding="utf-8")
            newer = history.restore_applied(failed_commit=applied, attempted="0" * 64, **paths)
            self.assertEqual((newer["superseded"], newer["retry"]), (True, True))
            self.assertIn("broken", authority.read_text(encoding="utf-8"))
            # A failed revision is replaced, and that is worth one more apply.
            failed = history.record_desired(**paths)["head"]
            self.assertTrue(history.restore_applied(failed_commit=failed, **paths)["retry"])
            again = history.history_status(**paths)["desired"]
            self.assertFalse(history.restore_applied(failed_commit=again, **paths)["retry"])
            # The same files are no better after they counted as applied.
            history.mark_applied(commit=again, **paths)
            self.assertFalse(history.restore_applied(failed_commit=again, **paths)["retry"])

    def test_restore_requires_last_applied_revision(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authority = self.write_authority(root, "schemaVersion: 3\nservices: {}\n")
            repository = root / "history.git"
            history.record_desired(authority=authority, repository=repository)
            with self.assertRaisesRegex(history.DesiredStateHistoryError, "no last-applied"):
                history.restore_applied(authority=authority, repository=repository)


@unittest.skipUnless(shutil.which("git"), "git is required")
class V2SplitHistoryTests(unittest.TestCase):
    """History and rollback cover every application file as one revision."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.authority = self.root / "services"

    def write(self, **files: str) -> None:
        self.authority.mkdir(exist_ok=True)
        for path in self.authority.iterdir():
            path.unlink()
        for name, comment in files.items():
            (self.authority / f"{name}.yaml").write_text(f"# {comment}\nschemaVersion: 3\n", encoding="utf-8")

    def content(self) -> dict[str, str]:
        return {path.stem: path.read_text(encoding="utf-8").splitlines()[0] for path in self.authority.glob("*.yaml")}

    def command(self, action: str, *args: str) -> subprocess.CompletedProcess[str]:
        paths = ["--authority", str(self.authority), "--repository", str(self.root / "history.git")]
        return subprocess.run(
            [binary("nas-v2"), "history", *paths, action, *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def run_history(self, action: str, *args: str) -> dict[str, object]:
        result = self.command(action, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_rollback_restores_changed_added_and_removed_files_together(self) -> None:
        self.write(photos="one", music="one")
        self.run_history("record")
        applied = self.run_history("mark-applied")["applied"]
        self.write(photos="two", video="two")
        failed = self.run_history("record")
        self.assertTrue(failed["changed"])
        restored = self.run_history("restore-applied", "--failed-commit", str(failed["head"]))
        self.assertEqual(restored["restoredFrom"], applied)
        self.assertEqual(self.content(), {"photos": "# one", "music": "# one"})
        kept = {
            path.name: path.read_text(encoding="utf-8").splitlines()[0] for path in self.authority.glob("*.rejected")
        }
        self.assertEqual(kept, {"photos.yaml.rejected": "# two", "video.yaml.rejected": "# two"})

    def test_edit_of_any_file_supersedes_a_failed_revision(self) -> None:
        self.write(photos="one", music="one")
        self.run_history("record")
        self.run_history("mark-applied")
        self.write(photos="two", music="one")
        failed = str(self.run_history("record")["head"])
        self.write(photos="two", music="newer")
        self.assertNotEqual(self.command("matches", "--commit", failed).returncode, 0)
        self.assertTrue(self.run_history("restore-applied", "--failed-commit", failed)["superseded"])
        self.assertEqual(self.content(), {"photos": "# two", "music": "# newer"})

    def test_adopted_one_file_authority_keeps_its_history(self) -> None:
        former = self.root / "services.yaml"
        former.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
        repository = self.root / "history.git"
        recorded = history.record_desired(authority=former, repository=repository)
        former.rename(self.authority)
        self.assertFalse(self.run_history("record")["changed"])
        self.assertTrue(self.run_history("matches", "--commit", recorded["head"])["ok"])


if __name__ == "__main__":
    unittest.main()
