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
        setup_action = text(".github/actions/setup-nix-ci/action.yml")
        handoff_action = text(".github/actions/prepare-vm-handoff/action.yml")
        sources = (workflow, setup_action, handoff_action)
        uses = [
            item for source in sources for item in re.findall(r"^\s*-?\s*uses:\s*([^\s#]+)", source, flags=re.MULTILINE)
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

    def test_release_artifact_name_rejects_control_whitespace(self):
        with tempfile.TemporaryDirectory() as temporary:
            for bad in ("Nix\tOS NAS 2.2.5 source", "Nix\nOS NAS 2.2.5 source"):
                with self.subTest(name=repr(bad)):
                    result = subprocess.run(
                        ["bash", "scripts/package-release.sh", "--source-only", "--name", bad, temporary],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("Invalid artifact name", result.stderr)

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

    def test_complete_release_provenance_hashes_the_actual_staged_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary_path = Path(temporary)
            stage = temporary_path / "stage" / "nixos-nas-test"
            (stage / "cockpit" / "dist").mkdir(parents=True)
            (stage / "release-evidence" / "qemu").mkdir(parents=True)
            (stage / "release-evidence" / "installer").mkdir(parents=True)
            fixtures = {
                "cockpit/package-lock.json": b"lock",
                "cockpit/dist/build-meta.json": b"build",
                "release-evidence/qemu/commit.txt": b"qemu-commit",
                "release-evidence/qemu/checks.txt": b"qemu-checks",
                "release-evidence/installer/commit.txt": b"installer-commit",
                "release-evidence/installer/checks.txt": b"installer-checks",
            }
            for relative, content in fixtures.items():
                target = stage / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            status = temporary_path / "preflight.json"
            status.write_text('{"result":"passed","incompleteChecks":[]}\n', encoding="utf-8")
            out = temporary_path / "provenance.json"
            result = subprocess.run(
                [
                    "python3",
                    "scripts/lib/release_provenance.py",
                    "--out",
                    str(out),
                    "--version",
                    "2.2.0-alpha.5",
                    "--artifact-name",
                    "Nix OS NAS 2.2.5 release",
                    "--archive-root",
                    "nixos-nas-test",
                    "--validation",
                    "complete",
                    "--archive-hash",
                    "a" * 64,
                    "--manifest-hash",
                    "b" * 64,
                    "--flake-hash",
                    "c" * 64,
                    "--commit",
                    "d" * 40,
                    "--selection-policy",
                    "git-tracked-clean",
                    "--status",
                    str(status),
                    "--stage-root",
                    str(stage),
                    "--git-tree",
                    "e" * 40,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            provenance = json.loads(out.read_text(encoding="utf-8"))
            self.assertFalse(provenance["sourceOnly"])
            self.assertEqual(
                provenance["cockpitPackageLockSha256"],
                hashlib.sha256(fixtures["cockpit/package-lock.json"]).hexdigest(),
            )
            self.assertEqual(
                provenance["cockpitBuildMetaSha256"],
                hashlib.sha256(fixtures["cockpit/dist/build-meta.json"]).hexdigest(),
            )
            evidence = provenance["evidence"]
            self.assertEqual(
                evidence["qemuCommitSha256"], hashlib.sha256(fixtures["release-evidence/qemu/commit.txt"]).hexdigest()
            )
            self.assertEqual(
                evidence["qemuChecksSha256"], hashlib.sha256(fixtures["release-evidence/qemu/checks.txt"]).hexdigest()
            )
            self.assertEqual(
                evidence["installerCommitSha256"],
                hashlib.sha256(fixtures["release-evidence/installer/commit.txt"]).hexdigest(),
            )
            self.assertEqual(
                evidence["installerChecksSha256"],
                hashlib.sha256(fixtures["release-evidence/installer/checks.txt"]).hexdigest(),
            )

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

                token = 'abc"def \\ :#=token'
                command = prefix + '\ncurl_bearer "$1" --silent --show-error --output /dev/null "$2"\n'
                result = subprocess.run(
                    ["bash", "-c", command, "bash", token, url],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(received.pop(0), f"Bearer {token}")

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

    def test_release_packaging_rejects_ignored_secrets_links_and_fifos(self):
        scenarios = (
            ("ignored secret", lambda root: root / "secrets" / "leak.txt"),
            ("symlink", lambda root: root / "external-link"),
            ("fifo", lambda root: root / "release-input.fifo"),
        )
        for label, target_factory in scenarios:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "source"
                shutil.copytree(
                    ROOT,
                    root,
                    ignore=shutil.ignore_patterns(
                        ".pytest_cache",
                        ".ruff_cache",
                        "__pycache__",
                        ".coverage",
                        ".coverage.*",
                        "coverage.json",
                        "node_modules",
                        "state",
                    ),
                )
                shutil.rmtree(root / ".git", ignore_errors=True)
                if label == "ignored secret":
                    # A non-git tree is authorized by the allowlist shipped inside a
                    # source archive; seed it from the pristine copy so the injected
                    # file is an unreviewed extra against that authority.
                    subprocess.run(
                        [
                            "python3",
                            str(root / "scripts" / "lib" / "manifest.py"),
                            "--root",
                            str(root),
                            "--out",
                            str(root / "MANIFEST.sha256"),
                        ],
                        check=True,
                        capture_output=True,
                    )
                target = target_factory(root)
                if label == "ignored secret":
                    target.parent.mkdir(parents=True)
                    target.write_text("do-not-publish", encoding="utf-8")
                    expected = "unreviewed files"
                elif label == "symlink":
                    outside = Path(temporary) / "outside.txt"
                    outside.write_text("external-data", encoding="utf-8")
                    target.symlink_to(outside)
                    expected = "contains a symlink"
                else:
                    os.mkfifo(target)
                    expected = "contains a non-regular object"
                environment = os.environ.copy()
                environment["NAS_PREFLIGHT_SKIP_TESTS"] = "1"
                result = subprocess.run(
                    ["bash", "scripts/package-release.sh", "--source-only", str(Path(temporary) / "out")],
                    cwd=root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=45,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stdout + result.stderr)

    def test_release_packaging_records_linked_worktree_git_provenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / "repository"
            linked = Path(temporary) / "linked"
            shutil.copytree(
                ROOT,
                repository,
                ignore=shutil.ignore_patterns(
                    ".git",
                    ".pytest_cache",
                    ".ruff_cache",
                    "__pycache__",
                    ".coverage",
                    ".coverage.*",
                    "coverage.json",
                    "node_modules",
                    "state",
                ),
            )
            subprocess.run(["git", "init", "-b", "main"], cwd=repository, check=True, capture_output=True)
            subprocess.run(["git", "add", "."], cwd=repository, check=True, capture_output=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-m",
                    "fixture",
                ],
                cwd=repository,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "worktree", "add", "-b", "linked", str(linked)],
                cwd=repository,
                check=True,
                capture_output=True,
            )
            output = Path(temporary) / "output"
            result = subprocess.run(
                ["bash", "scripts/package-release.sh", "--source-only", str(output)],
                cwd=linked,
                env={
                    **os.environ,
                    "NAS_PREFLIGHT_REQUIRE_COMPLETE": "0",
                    "NAS_PREFLIGHT_SKIP_TESTS": "1",
                    "NAS_PREFLIGHT_SKIP_NIX": "1",
                    "NAS_PREFLIGHT_SKIP_TOOLING": "1",
                    # This fixture verifies linked-worktree provenance, not
                    # a regenerated frontend bundle from a source-only tree.
                    "NAS_PREFLIGHT_SKIP_COCKPIT_BUNDLE": "1",
                },
                text=True,
                capture_output=True,
                timeout=90,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            provenance_files = list(output.glob("*.release/*.provenance.json"))
            self.assertEqual(len(provenance_files), 1)
            provenance = json.loads(provenance_files[0].read_text(encoding="utf-8"))
            self.assertEqual(provenance["fileSelectionPolicy"], "git-tracked-clean")
            self.assertNotEqual(provenance["gitCommit"], "unavailable")


if __name__ == "__main__":
    unittest.main()
