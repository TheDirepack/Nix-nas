"""The first start creates the desired-state authority once, and never again."""

from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"


def document(*names: str, extra: str = "") -> str:
    services = "".join(
        f"  {name}:\n    name: {name}\n    workload: {{kind: daemon}}\n"
        f"    runtime: {{type: systemd, unit: {name}.service}}\n"
        for name in names
    )
    return f"schemaVersion: 3\nservices:\n{services}{extra}"


class V2BootstrapTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.control = self.root / "control"
        self.control.mkdir()
        self.desired = self.control / "services"
        self.legacy = self.control / "services.yaml"
        self.seed = self.root / "seed.yaml"

    def start(self) -> subprocess.CompletedProcess[str]:
        paths = {"desired": self.desired, "legacy": self.legacy, "seed": self.seed, "schema": SCHEMA}
        return subprocess.run(
            [binary("nas-v2"), "seed", *(text for name, path in paths.items() for text in (f"--{name}", str(path)))],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def started(self) -> dict[str, object]:
        result = self.start()
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_first_start_gives_each_application_its_own_file(self) -> None:
        self.seed.write_text(document("photos", "music"))
        self.assertEqual(self.started(), {"changed": True, "reason": "initial-seed", "services": 2})
        self.assertEqual(sorted(os.listdir(self.desired)), ["music.yaml", "photos.yaml"])
        self.assertEqual(self.desired.stat().st_mode & 0o777, 0o750)
        for path in self.desired.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(sorted(os.listdir(self.control)), [".services.lock", "services"])

    def test_later_starts_keep_operator_edits_and_removals(self) -> None:
        self.seed.write_text(document("photos", "music"))
        self.started()
        (self.desired / "music.yaml").unlink()
        photos = self.desired / "photos.yaml"
        photos.write_text(photos.read_text().replace("name: photos", "name: Family photos"))
        edited = photos.read_bytes()
        self.seed.write_text(document("photos", "music", "new-built-in"))
        self.assertEqual(self.started(), {"changed": False, "reason": "authority-exists"})
        self.assertEqual(os.listdir(self.desired), ["photos.yaml"])
        self.assertEqual(photos.read_bytes(), edited)

    def test_one_file_authority_is_adopted_byte_for_byte(self) -> None:
        original = "# operator notes\n" + document("custom")
        self.legacy.write_text(original)
        self.seed.write_text(document("built-in"))
        self.assertEqual(self.started(), {"changed": True, "reason": "legacy-authority-adopted"})
        self.assertFalse(self.legacy.exists())
        self.assertEqual(self.desired.read_text(), original)
        self.assertEqual(self.started()["reason"], "authority-exists")

    def test_invalid_seed_creates_nothing_and_can_be_retried(self) -> None:
        dependency = "    dependencies: [{service: %s, condition: started}]\n"
        for name, seed, message in (
            ("schema", document("web", extra=dependency % "[a, b]"), "nas-v2 seed:"),
            ("reference", document("web", extra=dependency % "misspelled-backend"), "misspelled-backend"),
            ("not a mapping", "- schemaVersion\n", "nas-v2 seed:"),
        ):
            with self.subTest(name):
                self.seed.write_text(seed)
                result = self.start()
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)
                self.assertEqual(os.listdir(self.control), [".services.lock"])
        self.seed.write_text(document("web"))
        self.assertEqual(self.started()["reason"], "initial-seed")

    def test_unusual_authority_entries_are_never_replaced(self) -> None:
        self.seed.write_text(document("web"))
        self.desired.symlink_to(self.root / "missing")
        self.assertEqual(self.started()["reason"], "authority-exists")
        self.desired.unlink()
        self.legacy.symlink_to(self.seed)
        result = self.start()
        self.assertEqual(result.returncode, 2)
        self.assertIn("regular file", result.stderr)
        self.assertFalse(self.desired.exists())

    def test_concurrent_first_starts_create_one_complete_authority(self) -> None:
        names = [f"app-{index}" for index in range(12)]
        self.seed.write_text(document(*names))
        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            results = [future.result() for future in [pool.submit(self.started) for _ in range(5)]]
        self.assertEqual(
            sorted(str(result["reason"]) for result in results), ["authority-exists"] * 4 + ["initial-seed"]
        )
        self.assertEqual(sorted(os.listdir(self.desired)), sorted(f"{name}.yaml" for name in names))


if __name__ == "__main__":
    unittest.main()
