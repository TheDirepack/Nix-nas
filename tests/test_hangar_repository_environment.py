"""The restore check gives Restic the login of a repository, and shows it to nobody.

packages/hangar/contract.sh runs the loader with the real hangar-run and Restic in the
build, and the tests of Hangar cover how an address is taken apart.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNNER = r"""
import sys
def repo_url(repo):
    if "%zz" in repo["url"]:
        sys.exit("the address of " + repo["id"] + " is not valid")
    return "rest:" + repo["url"]
def backend_env(repo):
    return {"RESTIC_REST_PASSWORD": "a b\udce4"}
"""


class RepositoryEnvironmentTests(unittest.TestCase):
    def load(self, url: str) -> subprocess.CompletedProcess[bytes]:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            shutil.copy(ROOT / "packages/hangar/repository-environment.py", directory / "loader")
            (directory / "hangar-run").write_text(RUNNER, encoding="utf-8")
            repository = directory / "cloud.json"
            repository.write_text('{"kind": "rest", "id": "../x", "url": "%s"}' % url, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(directory / "loader"), str(repository)], capture_output=True, check=False
            )

    def test_every_value_arrives_byte_for_byte(self) -> None:
        result = self.load("https://host/")
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(result.stdout, b"RESTIC_REPOSITORY=rest:https://host/\0RESTIC_REST_PASSWORD=a b\xe4\0")

    def test_an_address_that_hangar_refuses_gives_restic_nothing(self) -> None:
        result = self.load("https://me:s3cret%zz@host/")
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertEqual(result.stderr, b"the address of cloud is not valid\n")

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
