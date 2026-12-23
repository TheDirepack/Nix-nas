"""Which fetched revisions nas-update accepts, with real Git and SSH signatures."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "scripts/update-nas.sh").read_text(encoding="utf-8")
FUNCTIONS = "\n".join(
    [
        "set -Eeuo pipefail",
        SOURCE[SOURCE.index("git_safe() {") : SOURCE.index("\ncleanup_candidate() {")],
    ]
)


class UpdateSignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.repository = self.root / "repository"
        self.environment = {
            "PATH": os.environ["PATH"],
            "HOME": "/var/empty",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        for name in ("trusted", "stranger"):
            self.run_command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / name), cwd=self.root)
        self.signers = self.root / "allowed"
        self.signers.write_text("maintainer@example.org " + (self.root / "trusted.pub").read_text(), encoding="utf-8")
        self.repository.mkdir()
        self.git("init", "-q")

    def run_command(self, *command: str, cwd: pathlib.Path) -> str:
        return subprocess.run(
            command, cwd=cwd, env=self.environment, check=True, capture_output=True, text=True, timeout=30
        ).stdout.strip()

    def git(self, *arguments: str, key: str = "trusted") -> str:
        identity = ("-c", "user.name=t", "-c", "user.email=maintainer@example.org")
        signing = ("-c", "gpg.format=ssh", "-c", f"user.signingKey={self.root / key}")
        return self.run_command("git", *identity, *signing, *arguments, cwd=self.repository)

    def commit(self, *options: str, key: str = "trusted") -> str:
        self.git("commit", "-q", "--allow-empty", "-m", "update", *options, key=key)
        return self.git("rev-parse", "HEAD")

    def accepts(self, commit: str, signers: str | None = None) -> bool:
        script = f'{FUNCTIONS}\nallowed_signers_file=$1\nverify_candidate_signature "$2"'
        file = str(self.signers) if signers is None else signers
        result = subprocess.run(
            ["bash", "-c", script, "bash", file, commit],
            cwd=self.repository,
            env=self.environment,
            capture_output=True,
            timeout=30,
            check=False,
        )
        return result.returncode == 0

    def test_signed_commit(self) -> None:
        self.assertTrue(self.accepts(self.commit("-S")))
        self.assertFalse(self.accepts(self.commit()), "an unsigned descendant of a signed commit")
        self.assertFalse(self.accepts(self.commit("-S", key="stranger")))

    def test_signed_tag(self) -> None:
        commit = self.commit()
        self.git("tag", "light")
        self.git("tag", "-s", "-m", "x", "strange", key="stranger")
        self.assertFalse(self.accepts(commit))
        self.git("tag", "-s", "-m", "x", "v1")
        self.assertTrue(self.accepts(commit))
        self.assertFalse(self.accepts(self.commit()), "a tag on an earlier commit")

    def test_repository_configuration_cannot_name_other_signers(self) -> None:
        commit = self.commit("-S", key="stranger")
        others = self.root / "others"
        others.write_text("maintainer@example.org " + (self.root / "stranger.pub").read_text(), encoding="utf-8")
        self.git("config", "gpg.ssh.allowedSignersFile", str(others))
        self.assertFalse(self.accepts(commit))

    def test_no_signers_accepts_every_revision(self) -> None:
        self.assertTrue(self.accepts(self.commit(), signers=""))

    def test_remote_transport(self) -> None:
        for url, accepted in {
            "https://example.org/nas.git": True,
            "ssh://git@example.org/nas.git": True,
            "git@example.org:nas.git": True,
            "http://example.org/nas.git": False,
            "git://example.org/nas.git": False,
            "ext::sh -c id": False,
        }.items():
            with self.subTest(url=url):
                self.git("remote", "add", "origin", url)
                script = f"{FUNCTIONS}\nrequire_authenticated_remote origin"
                result = subprocess.run(
                    ["bash", "-c", script], cwd=self.repository, env=self.environment, capture_output=True, check=False
                )
                self.assertEqual(result.returncode == 0, accepted)
                self.git("remote", "remove", "origin")


if __name__ == "__main__":
    unittest.main()
