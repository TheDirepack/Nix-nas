from __future__ import annotations

import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"

from tests.test_v2_bootstrap import seed_authority, seed_command  # noqa: E402


class V2BootstrapDependencyErrorTests(unittest.TestCase):
    def test_unknown_initial_seed_dependency_fails_without_replacing_authority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            desired = root / "services.yaml"
            seed = root / "seed.yaml"
            marker = root / ".bootstrap"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            marker.touch()
            seed.write_text(
                """schemaVersion: 3
services:
  frontend:
    name: Frontend
    workload: {kind: daemon}
    runtime: {type: systemd, unit: frontend.service}
    dependencies:
      - service: misspelled-backend
        condition: started
""",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(RuntimeError, "misspelled-backend"):
                seed_authority(
                    desired=desired,
                    seed=seed,
                    marker=marker,
                    schema=SCHEMA,
                    platform=None,
                )

            self.assertTrue(marker.exists())
            self.assertEqual(desired.read_text(encoding="utf-8"), "schemaVersion: 3\nservices: {}\n")

    def test_cli_reports_schema_failure_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            desired = root / "services.yaml"
            seed = root / "seed.yaml"
            marker = root / ".bootstrap"
            desired.write_text("schemaVersion: 3\nservices: {}\n", encoding="utf-8")
            marker.touch()
            seed.write_text(
                """schemaVersion: 3
services:
  frontend:
    name: Frontend
    workload: {kind: daemon}
    runtime: {type: systemd, unit: frontend.service}
    dependencies:
      - service: [not, a, string]
        condition: started
""",
                encoding="utf-8",
            )
            result = seed_command(desired=desired, seed=seed, marker=marker, schema=SCHEMA)
            self.assertEqual(result.returncode, 2)
            self.assertIn("nas-v2 seed:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertTrue(marker.exists())
            self.assertEqual(desired.read_text(encoding="utf-8"), "schemaVersion: 3\nservices: {}\n")


if __name__ == "__main__":
    unittest.main()
