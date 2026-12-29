from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).parent / "vm/ciphertext.py"


class CiphertextScanTests(unittest.TestCase):
    """The VM tests trust this scan, so it must not miss data."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.folder = self.root / "folder"
        self.folder.mkdir()
        self.record = self.root / "record"
        self.assertEqual(self.run_scan("plant", self.folder, self.record), 0)
        (self.file,) = self.folder.iterdir()
        self.disk = self.root / "disk"

    def run_scan(self, *arguments: object) -> int:
        command = [sys.executable, SCRIPT, *map(str, arguments)]
        return subprocess.run(command, capture_output=True, check=False).returncode

    def test_data_is_found_wherever_it_is(self) -> None:
        content = self.file.read_bytes()
        chunk = 8 << 20
        for offset in (0, chunk - 1016, chunk - 1000, 3 * chunk + 5):
            with self.subTest(offset=offset):
                self.disk.write_bytes(bytes(offset) + content + bytes(chunk))
                self.assertEqual(self.run_scan("scan", "present", self.record, self.disk), 0)
                self.assertEqual(self.run_scan("scan", "absent", self.record, self.disk), 1)

    def test_other_data_and_an_empty_disk_hold_nothing(self) -> None:
        self.disk.write_bytes(bytes(9 << 20) + bytes(byte ^ 0x5A for byte in self.file.read_bytes()))
        self.assertEqual(self.run_scan("scan", "absent", self.record, self.disk), 0)
        self.assertEqual(self.run_scan("scan", "present", self.record, self.disk), 1)

    def test_a_name_or_a_key_alone_is_a_leak(self) -> None:
        key = self.root / "key"
        key.write_text("ab" * 32 + "\n")
        for leak in (self.file.name.encode(), b"ab" * 32, b"\xab" * 32):
            with self.subTest(leak=leak):
                self.disk.write_bytes(b"x" * 5000 + leak + b"x" * 5000)
                self.assertEqual(self.run_scan("scan", "absent", self.record, "--key", key, self.disk), 1)

    def test_a_scan_of_nothing_fails(self) -> None:
        self.assertNotEqual(self.run_scan("scan", "absent", self.record), 0)
        self.assertNotEqual(self.run_scan("scan", "absent", self.record, self.root / "missing"), 0)


if __name__ == "__main__":
    unittest.main()
