from __future__ import annotations

import pathlib
import tempfile
import unittest

from tests.test_v2_bootstrap_go import seed_authority, seed_command


class V2BootstrapAuthorityTests(unittest.TestCase):
    def test_seed_rejects_nonregular_authority_entries(self) -> None:
        for fixture in ("directory", "symlink", "invalid YAML"):
            with self.subTest(fixture=fixture), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                desired = root / "services.yaml"
                seed = root / "seed.yaml"
                seed.write_text("schemaVersion: 3\nservices: {}\n")
                marker = root / ".marker"
                marker.touch()
                if fixture == "directory":
                    desired.mkdir()
                elif fixture == "symlink":
                    desired.symlink_to(seed)
                else:
                    desired.write_text("- schemaVersion\n- services\n")
                result = seed_command(desired=desired, seed=seed, marker=marker)
                self.assertEqual(result.returncode, 2)
                self.assertTrue(marker.exists())
                self.assertEqual(seed.read_text(), "schemaVersion: 3\nservices: {}\n")

    def test_operator_with_empty_services_and_generation_owns_authority(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired = root / "services.yaml"
            seed = root / "seed.yaml"
            marker = root / ".marker"
            original = "schemaVersion: 3\ngeneration: 2\nservices: {}\n"
            desired.write_text(original)
            marker.touch()
            result = seed_authority(desired=desired, seed=seed, marker=marker)
            self.assertEqual(result, {"changed": False, "reason": "authority-created-concurrently"})
            self.assertEqual(desired.read_text(), original)
            self.assertFalse(marker.exists())
