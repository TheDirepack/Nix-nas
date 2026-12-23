from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import socketserver
import threading
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from repo_test_utils import ROOT, text


class ContractTests(unittest.TestCase):
    def test_token_recovery_links_resolve_in_installed_manual(self):
        tools = text("modules/nas/internal/documentation-tools.nix")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            shutil.copytree(ROOT / "docs/src", work / "src")
            recovery = work / "src/reference/project-RECOVERY.md"
            shutil.copyfile(ROOT / "docs/operator/recovery.md", recovery)
            rewrites = [line.strip() for line in tools.splitlines() if line.strip().startswith("sed -i ")]
            subprocess.run(
                ["bash", "-eu", "-c", "\n".join(rewrites)],
                env={**os.environ, "work": str(work)},
                check=True,
            )
            for source, label, heading in (
                (work / "src/admin/authentik.md", "KeePassXC recovery procedure", "## KeePassXC recovery"),
                (recovery, "Authentik service-token recovery procedure", "## Service token"),
            ):
                match = re.search(r"\[" + re.escape(label) + r"\]\(([^)]+)\)", source.read_text())
                assert match is not None
                target, anchor = match.group(1).split("#")
                destination = (source.parent / target).resolve()
                self.assertTrue(destination.is_relative_to(work / "src"))
                self.assertTrue(destination.is_file(), destination)
                self.assertIn(heading, destination.read_text())
                self.assertEqual(anchor, heading.removeprefix("## ").lower().replace(" ", "-"))

    def test_ci_runs_tests_and_pins_actions(self):
        workflow = text(".github/workflows/ci.yml")
        qualification = text("scripts/ci-qualification.sh")
        uses = [
            item
            for source in sorted((ROOT / ".github").rglob("*.yml"))
            for item in re.findall(
                r"^\s*-?\s*uses:\s*([^\s#]+)", source.read_text(encoding="utf-8"), flags=re.MULTILINE
            )
        ]
        self.assertTrue(uses)
        external_uses = [item for item in uses if not item.startswith(("./", "$/"))]
        self.assertTrue(external_uses)
        self.assertTrue(all(re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", item) for item in external_uses))
        self.assertIn("./.github/actions/prepare-vm-handoff", workflow)
        self.assertIn("./.github/actions/setup-nix-ci", workflow)
        self.assertNotIn("web/settings", workflow)
        self.assertNotIn("web/portal/*.js", workflow)
        self.assertIn("./scripts/preflight.sh", qualification)
        self.assertIn("./scripts/run-unit-tests.py", qualification)
        self.assertIn("ruff check services tests scripts", qualification)
        self.assertIn("pyright --project pyproject.toml", qualification)
        self.assertIn("--quiet --jobs 4 --group fast", qualification)
        self.assertIn('select = ["E4", "E7", "E9", "F"]', text("pyproject.toml"))
        self.assertIn('typeCheckingMode = "basic"', text("pyproject.toml"))
        self.assertFalse((ROOT / "ruff.toml").exists())
        self.assertFalse((ROOT / "pyrightconfig.json").exists())

    def test_curl_config_encoder_preserves_unicode_without_control_characters(self):
        script = text("scripts/live-validation.sh")
        prefix = script.split('case "${1:-}" in', 1)[0]
        value = 'Unicode ✓ Ü quote" slash\\ colon:#='
        command = prefix + '\nprintf \'%s\' "$(curl_config_escape "$1")"\n'
        result = subprocess.run(
            ["bash", "-c", command, "bash", value],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Unicode ✓ Ü", result.stdout)
        self.assertIn('\\"', result.stdout)
        self.assertIn("\\\\", result.stdout)

    def test_live_validation_curl_helpers_round_trip_special_credentials(self):
        received: list[str | None] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - stdlib callback name
                received.append(self.headers.get("Authorization"))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args):
                pass

        with socketserver.TCPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                script = text("scripts/live-validation.sh")
                prefix = script.split('case "${1:-}" in', 1)[0]
                url = f"http://127.0.0.1:{server.server_address[1]}/"
                username = 'user " space:#=+_-.,@!$%^&*()[]{}\\tail'
                password = 'pa"ss \\ :#=+_-.,@!$%^&*()[]{}'
                command = prefix + '\ncurl_basic "$1" "$2" --silent --show-error --output /dev/null "$3"\n'
                result = subprocess.run(
                    ["bash", "-c", command, "bash", username, password, url],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                expected_basic = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
                self.assertEqual(received.pop(0), expected_basic)

                unicode_value = "snowman-☃-check-✓"
                command = prefix + '\ncurl_config_escape "$1"\n'
                result = subprocess.run(
                    ["bash", "-c", command, "bash", unicode_value],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout, unicode_value)
            finally:
                server.shutdown()
                thread.join(timeout=5)

    def test_release_packaging_ships_exactly_the_committed_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "repository"
            output = Path(temporary) / "output"

            def git(*arguments: str) -> str:
                identity = ("-c", "user.name=Test", "-c", "user.email=test@example.invalid")
                return subprocess.check_output(["git", *identity, *arguments], cwd=repository, text=True)

            def package() -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["bash", "scripts/package-release.sh", str(output)],
                    cwd=repository,
                    env={
                        **os.environ,
                        "NAS_PREFLIGHT_SKIP_NIX": "1",
                        "NAS_PREFLIGHT_SKIP_TOOLING": "1",
                        "NAS_PREFLIGHT_SKIP_COCKPIT_BUNDLE": "1",
                    },
                    text=True,
                    capture_output=True,
                    timeout=120,
                    check=False,
                )

            repository.mkdir()
            for name in subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT, text=True).split("\0"):
                if name and (ROOT / name).is_file():
                    (repository / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ROOT / name, repository / name)
            git("init", "-q", "-b", "main")
            git("add", "-A")
            git("commit", "-qm", "fixture")

            (repository / "leak.txt").write_text("do-not-publish", encoding="utf-8")
            refused = package()
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("leak.txt", refused.stderr)
            (repository / "leak.txt").unlink()

            (repository / "link").symlink_to("/etc/passwd")
            git("add", "link")
            git("commit", "-qm", "link")
            self.assertIn("only regular files", package().stderr)
            git("rm", "-q", "link")
            git("commit", "-qm", "no link")

            result = package()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            provenance = json.loads(next(output.glob("*.provenance.json")).read_text(encoding="utf-8"))
            self.assertEqual(provenance["gitCommit"], git("rev-parse", "HEAD").strip())
            archive = output / provenance["archive"]
            self.assertEqual(provenance["archiveSha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
            with zipfile.ZipFile(archive) as opened:
                shipped = {name.split("/", 1)[1] for name in opened.namelist() if not name.endswith("/")}
            self.assertEqual(shipped, set(git("ls-files").splitlines()) | {"MANIFEST.sha256"})


if __name__ == "__main__":
    unittest.main()
