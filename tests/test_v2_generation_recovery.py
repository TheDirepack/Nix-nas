from __future__ import annotations

import os
import pathlib
import tempfile
import unittest

from tests.v2_apply_native import apply, apply_configuration
from tests.v2_reference import nas_v2_generation as generation


class PublicationCleanupSeparationTests(unittest.TestCase):
    def initial_generation(self, root: pathlib.Path) -> tuple[dict[str, str], pathlib.Path, pathlib.Path]:
        env, desired = apply_configuration(root, history=True)
        result = apply(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        current = root / "runtime/current"
        return env, desired, current.resolve(strict=True)

    def test_compatibility_link_failure_removes_candidate_and_preserves_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            env, desired, old = self.initial_generation(root)
            current = root / "runtime/current"
            effective = pathlib.Path(env["NAS_V2_EFFECTIVE"])
            original = effective.read_bytes()
            plan = pathlib.Path(env["NAS_V2_PLAN"])
            plan.unlink()
            os.mkfifo(plan)
            desired.write_text("schemaVersion: 3\nservices: {}\n# new revision\n")

            result = apply(env)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("invalid generation link destination", result.stderr)
            self.assertEqual(current.resolve(strict=True), old)
            self.assertEqual(effective.read_bytes(), original)
            self.assertEqual(list(old.parent.iterdir()), [old])

    def test_failed_projection_removes_only_unpublished_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            env, desired, old = self.initial_generation(root)
            current = root / "runtime/current"
            effective = pathlib.Path(env["NAS_V2_EFFECTIVE"])
            before = effective.read_bytes()
            validator = root / "reject-caddy"
            validator.write_text("#!/bin/sh\nprintf 'rejected fixture' >&2\nexit 1\n")
            validator.chmod(0o700)
            desired.write_text("schemaVersion: 3\nservices: {}\n# new revision\n")

            result = apply({**env, "NAS_V2_CADDY_BIN": str(validator)})
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("rejected fixture", result.stderr)
            self.assertEqual(current.resolve(strict=True), old)
            self.assertEqual(effective.read_bytes(), before)
            self.assertEqual(list(old.parent.iterdir()), [old])

    @unittest.skipIf(os.geteuid() == 0, "requires an unprivileged generation owner to simulate prune failure")
    def test_prune_failure_preserves_publication_and_is_retryable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            env, desired, old = self.initial_generation(root)
            current = root / "runtime/current"
            effective = pathlib.Path(env["NAS_V2_EFFECTIVE"])
            retained_before_failure = [old]
            for name in ("middle", "recent"):
                desired.write_text(f"schemaVersion: 3\nservices: {{}}\n# {name}\n")
                result = apply(env)
                self.assertEqual(result.returncode, 0, result.stderr)
                retained_before_failure.append(current.resolve(strict=True))
            self.assertEqual(set(old.parent.iterdir()), set(retained_before_failure))

            os.utime(old, (1, 1))
            old.chmod(0o000)
            try:
                desired.write_text("schemaVersion: 3\nservices: {}\n# last revision\n")
                failed_prune = apply(env)
                self.assertEqual(failed_prune.returncode, 0, failed_prune.stderr)
                self.assertIn("post-publication prune deferred", failed_prune.stderr)
                selected = current.resolve(strict=True)
                self.assertNotIn(selected, retained_before_failure)
                self.assertEqual(effective.resolve().parent, selected)
                projected = effective.read_bytes()
            finally:
                old.chmod(0o700)

            retried = apply(env)
            self.assertEqual(retried.returncode, 0, retried.stderr)
            self.assertNotIn("post-publication prune deferred", retried.stderr)
            self.assertFalse(old.exists())
            self.assertEqual(len(list(old.parent.iterdir())), 3)
            self.assertEqual(effective.read_bytes(), projected)

    def test_discard_never_removes_published_current_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            env, _, selected = self.initial_generation(root)
            current = root / "runtime/current"
            effective = pathlib.Path(env["NAS_V2_EFFECTIVE"])
            before = effective.read_bytes()
            with self.assertRaisesRegex(generation.GenerationError, "current generation"):
                generation.discard_generation(selected, current_link=current)
            self.assertEqual(current.resolve(strict=True), selected)
            self.assertEqual(effective.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
