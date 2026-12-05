from __future__ import annotations

import pathlib
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
_SPEC = importlib.util.spec_from_file_location(
    "check_architecture_boundary", SCRIPTS / "check-architecture-boundary.py"
)
assert _SPEC is not None and _SPEC.loader is not None
boundary = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(boundary)


class ArchitectureBoundaryTests(unittest.TestCase):
    def test_generic_v2_paths_do_not_name_installed_applications(self) -> None:
        self.assertEqual(boundary.violations(), [])

    def test_scanner_detects_application_names_in_a_generic_path(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            relative = pathlib.Path("go/cmd/nas-v2/systemd_projection.go")
            source = root / relative
            source.parent.mkdir(parents=True)
            source.write_text((ROOT / relative).read_text(encoding="utf-8") + "\n# syncthing\n", encoding="utf-8")
            with patch.object(boundary, "ROOT", root):
                found = boundary.violations((source,))
        self.assertEqual(
            [(path, name) for path, name, _line in found],
            [(pathlib.Path("go/cmd/nas-v2/systemd_projection.go"), "syncthing")],
        )

    def test_scan_fails_when_a_required_generic_path_is_missing(self) -> None:
        missing = ROOT / "services" / "nas_v2_does_not_exist.py"
        self.assertFalse(missing.exists())
        with self.assertRaises(SystemExit) as raised:
            boundary.violations((missing,))
        self.assertIn("missing generic path", str(raised.exception))
        self.assertIn(str(missing), str(raised.exception))

    def test_go_package_inventory_covers_all_production_sources(self) -> None:
        expected = {
            path
            for package in boundary.GENERIC_GO_PACKAGES
            for path in (ROOT / package).glob("*.go")
            if not path.name.endswith("_test.go")
        }
        self.assertEqual({path for path in boundary.GENERIC_PATHS if path.suffix == ".go"}, expected)

    def test_script_fails_when_a_pinned_module_is_absent(self) -> None:
        absent = boundary.REQUIRED_GO_FILES[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            script = root / "scripts" / "check-architecture-boundary.py"
            script.parent.mkdir()
            shutil.copyfile(SCRIPTS / "check-architecture-boundary.py", script)
            for path in boundary.GENERIC_PATHS:
                relative = path.relative_to(ROOT)
                if str(relative) == absent:
                    continue
                copy = root / relative
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(script)],
                cwd=root,
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(absent, result.stderr)


if __name__ == "__main__":
    unittest.main()
