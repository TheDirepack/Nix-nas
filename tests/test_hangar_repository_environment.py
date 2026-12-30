"""The loader of the restore check never shows the login of a repository.

packages/hangar/contract.sh runs it with the real hangar-run and Restic in the build.
"""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNNER = """
def repo_url(repo):
    return repo["path"] if repo["kind"] == "local" else repo["kind"] + ":" + repo["url"]
def backend_env(repo):
    return repo.get("env", {})
"""


class RepositoryEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)
        shutil.copy(ROOT / "packages/hangar/repository-environment.py", self.directory / "loader")
        (self.directory / "hangar-run").write_text(RUNNER, encoding="utf-8")

    def load(self, **repository: object) -> subprocess.CompletedProcess[bytes]:
        path = self.directory / "repository.json"
        path.write_text(json.dumps(repository), encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(self.directory / "loader"), str(path)], capture_output=True, check=False
        )

    def environment(self, **repository: object) -> dict[bytes, bytes]:
        result = self.load(**repository)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        return dict(entry.split(b"=", 1) for entry in result.stdout.split(b"\0")[:-1])

    def test_a_login_moves_from_the_address_into_the_fields_of_restic(self) -> None:
        fields = {"RESTIC_REST_USERNAME": "field", "RESTIC_REST_PASSWORD": "field"}
        for url, place, user, password in [
            ("https://me:pa%40ss%2F+1@host:8000/nas@home/", "https://host:8000/nas@home/", b"me", b"pa@ss/+1"),
            ("https://me@[fd00::1]:8000/", "https://[fd00::1]:8000/", b"me", b""),
            ("http://:pass@host", "http://host", b"", b"pass"),
            # Without a login in the address the fields count.
            ("https://host/n%C3%A4s/", "https://host/n%C3%A4s/", b"field", b"field"),
            ("HTTPS://host/my näs/", "HTTPS://host/my näs/", b"field", b"field"),
        ]:
            with self.subTest(url=url):
                self.assertEqual(
                    self.environment(kind="rest", url=url, env=fields),
                    {
                        b"RESTIC_REPOSITORY": b"rest:" + place.encode(),
                        b"RESTIC_REST_USERNAME": user,
                        b"RESTIC_REST_PASSWORD": password,
                    },
                )

    def test_other_places_stay_as_they_are(self) -> None:
        self.assertEqual(
            self.environment(kind="local", path="/mnt/a b://x@y"), {b"RESTIC_REPOSITORY": b"/mnt/a b://x@y"}
        )
        self.assertEqual(self.environment(kind="s3", url="host/bucket"), {b"RESTIC_REPOSITORY": b"s3:host/bucket"})
        # S3 has no login in its address, and Restic ignores one.
        self.assertEqual(
            self.environment(kind="s3", url="https://me:secret@host/bucket"),
            {b"RESTIC_REPOSITORY": b"s3:https://host/bucket"},
        )

    def test_a_malformed_address_is_refused_and_never_shown(self) -> None:
        for kind in ("rest", "s3"):
            for part in ("%zz", "%", "%00", "/x", "?x", "#x", " x", "\n", "\t", "@x", "\\", "ä"):
                with self.subTest(kind=kind, part=part):
                    result = self.load(kind=kind, url=f"https://me:s3cret{part}@host/bucket")
                    self.assertEqual((result.returncode, result.stdout), (1, b""))
                    self.assertIn(b"not a valid URL", result.stderr)
                    self.assertNotIn(b"s3cret", result.stderr)

    def test_the_restore_check_gives_restic_no_repository_on_its_command_line(self) -> None:
        source = (ROOT / "modules/nas/config/backup.nix").read_text(encoding="utf-8")
        script = source.split('name = "nas-backup-restore-verify";', 1)[1].split("\n    '';", 1)[0]
        commands = re.findall(r"\brestic --[^\n]*", script)
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertNotRegex(command, r"\s(-r|--repo)\b|RESTIC_REPOSITORY")
        self.assertNotIn("value -r", script)
        # The loader has to succeed before Restic starts.
        self.assertLess(script.index('wait "$repository_loader"'), script.index(commands[0]))


if __name__ == "__main__":
    unittest.main()
