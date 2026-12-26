from __future__ import annotations

import contextlib
import pathlib
import runpy
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
ADAPTER = runpy.run_path(str(ROOT / "scripts/authentik-apply-blueprint.py"))["apply_blueprint"]


class AuthentikBlueprintAdapterTests(unittest.TestCase):
    def test_upstream_importer_failures_never_report_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "blueprint.yaml"
            path.write_text("version: 1", encoding="utf-8")
            for valid, applied in ((True, True), (False, True), (True, False)):
                with self.subTest(valid=valid, applied=applied):
                    factory = mock.Mock()
                    importer = factory.from_string.return_value
                    importer.validate.return_value = (valid, [])
                    importer.apply.return_value = applied
                    tenants = [contextlib.nullcontext()]
                    if valid and applied:
                        ADAPTER(path, tenants, factory)
                    else:
                        with self.assertRaises(RuntimeError):
                            ADAPTER(path, tenants, factory)
                    factory.from_string.assert_called_once_with("version: 1")
                    self.assertEqual(importer.apply.call_count, int(valid))

    def test_no_ready_tenant_and_native_exception_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "blueprint.yaml"
            path.write_text("version: 1", encoding="utf-8")
            factory = mock.Mock()
            with self.assertRaisesRegex(RuntimeError, "No ready"):
                ADAPTER(path, [], factory)
            importer = factory.from_string.return_value
            importer.validate.return_value = (True, [])
            importer.apply.side_effect = RuntimeError("database unavailable")
            with self.assertRaisesRegex(RuntimeError, "database unavailable"):
                ADAPTER(path, [contextlib.nullcontext()], factory)


if __name__ == "__main__":
    unittest.main()
