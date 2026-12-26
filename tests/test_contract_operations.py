from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from repo_test_utils import text


class ProxyLimitTests(unittest.TestCase):
    def test_caddy_waits_longer_than_the_setup_api(self) -> None:
        """Otherwise the browser reports a failure while the import of the pool goes on."""
        limit = re.search(r"poolImportSeconds = (\d+)", text("go/internal/cockpitapi/setuphandlers.go"))
        waits = re.findall(r"response_header_timeout (\d+)s", text("modules/nas/internal/setup-api-routes.nix"))
        assert limit and waits
        self.assertGreater(int(waits[-1]), int(limit[1]))


class RuntimeSelectRelinkTests(unittest.TestCase):
    """The boot-side selector must not delete pre-existing service data."""

    def guard(self, root: pathlib.Path):
        applications = text("modules/nas/config/application-services.nix")
        script = applications.split("ExecStart = pkgs.writeShellScript \"nas-control-plane-prepare\" ''", 1)[1].split(
            "\n      '';", 1
        )[0]
        start = script.index("link_root=")
        end = script.index("done", script.index('ln -s "$target/$name"')) + len("done")
        snippet = script[start:end].replace("''${", "${")
        snippet = re.sub(r"\$\{pkgs\.[^}]+\}/bin/", "", snippet)
        return 'set -Eeuo pipefail\ntarget="$LINK_ROOT/target"\nmkdir -p "$target"\n' + snippet + "\n"

    def run_guard(self, root: pathlib.Path):
        bash = shutil.which("bash")
        assert bash is not None, "test tool unavailable: bash"
        return subprocess.run(
            [bash, "--noprofile", "--norc", "-c", self.guard(root)],
            env={**os.environ, "LINK_ROOT": str(root), "NAS_CONTROL_PLANE_LINK_ROOT": str(root)},
            text=True,
            capture_output=True,
            check=False,
        )

    def test_populated_service_directory_is_refused_and_left_intact(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            populated = root / "authentik"
            populated.mkdir()
            (populated / "database.sqlite3").write_text("keep me\n", encoding="utf-8")
            result = self.run_guard(root)
            self.assertEqual(1, result.returncode, result.stdout + result.stderr)
            self.assertIn("Refusing to replace populated service data", result.stderr)
            self.assertEqual("keep me\n", (populated / "database.sqlite3").read_text(encoding="utf-8"))
            self.assertFalse((root / "nas-secrets").is_symlink())

    def test_skel_only_home_directory_is_replaced(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            home = root / "authentik"
            home.mkdir()
            (home / ".bashrc").write_text("# skel\n", encoding="utf-8")
            (home / ".profile").write_text("# skel\n", encoding="utf-8")
            result = self.run_guard(root)
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            self.assertTrue((root / "authentik").is_symlink())

    def test_empty_or_linked_destinations_are_relinked(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "authentik").mkdir()
            (root / "postgresql").symlink_to(root / "old-postgresql")
            result = self.run_guard(root)
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)
            for name in ("authentik", "postgresql", "nas-secrets"):
                destination = root / name
                self.assertTrue(destination.is_symlink(), name)
                self.assertEqual(root / "target" / name, destination.resolve(), name)

    def test_unexpected_regular_file_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "nas-secrets").write_text("unexpected\n", encoding="utf-8")
            result = self.run_guard(root)
            self.assertEqual(1, result.returncode, result.stdout + result.stderr)
            self.assertIn("Refusing to replace unexpected service data", result.stderr)
            self.assertTrue((root / "nas-secrets").is_file())
            self.assertFalse((root / "nas-secrets").is_symlink())


class RuntimeSelectAuthentikModeTests(unittest.TestCase):
    """Run the selector's Authentik tail against temporary paths for both boot modes."""

    def run_selector(self, root: pathlib.Path, *, setup_complete: bool) -> subprocess.CompletedProcess[str]:
        applications = text("modules/nas/config/application-services.nix")
        start = applications.index(
            "        ${pkgs.coreutils}/bin/install -d -m 0750 -o root -g authentik /run/nas-authentik"
        )
        tail = applications[start : applications.index("\n      '';", start)]
        runtime = root / "run"
        target = root / "control-plane"
        substitutions = {
            "${lib.escapeShellArg authentikRuntimeEnvironmentFile}": str(runtime / "environment"),
            "${lib.escapeShellArg authentikRuntimeApiTokenFile}": str(runtime / "api-token"),
            "${lib.escapeShellArg authentikRuntimeOutpostTokenFile}": str(runtime / "outpost-token"),
            "${lib.escapeShellArg authentikUnlockedEnvironmentFile}": str(runtime / "unlocked-environment"),
            "${lib.escapeShellArg authentikApiTokenFile}": str(root / "keepass-tree/api-token"),
            '${lib.escapeShellArg "${secretRoot}/ready"}': str(root / "ready"),
            "/run/nas-authentik": str(runtime),
            "/var/lib/nas-setup/state.json": str(root / "state.json"),
            "${pkgs.coreutils}/bin/chown": "true",
            "${pkgs.coreutils}/bin/install -d -m 0750 -o root -g authentik": "mkdir -p",
        }
        for nix, value in substitutions.items():
            tail = tail.replace(nix, value)
        tail = re.sub(r"\$\{pkgs\.[a-z0-9-]+\}/bin/", "", tail)
        self.assertNotIn("${", tail)
        if setup_complete:
            (root / "state.json").write_text("{}", encoding="utf-8")
        script = (
            "set -euo pipefail\n"
            f"target={target}\n"
            'environment="$target/authentik-credentials/environment"\n'
            'api_token="$target/authentik-credentials/api-token"\n'
            'outpost_token="$target/authentik-credentials/outpost-token"\n' + tail + "\n"
        )
        return subprocess.run(["bash", "-c", script], text=True, capture_output=True, check=False, timeout=30)

    def fixture(self, root: pathlib.Path, *, outpost: bool) -> pathlib.Path:
        authentik = root / "control-plane/authentik-credentials"
        authentik.mkdir(parents=True)
        (authentik / "environment").write_text("AUTHENTIK_SECRET_KEY=" + "a" * 128 + "\n", encoding="utf-8")
        (authentik / "api-token").write_text("superuser-token", encoding="utf-8")
        if outpost:
            (authentik / "outpost-token").write_text("outpost-token", encoding="utf-8")
        return authentik

    def test_first_start_links_the_persistent_bootstrap_files(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authentik = self.fixture(root, outpost=False)
            result = self.run_selector(root, setup_complete=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "run/environment").resolve(), authentik / "environment")
            self.assertEqual((root / "run/api-token").resolve(), authentik / "api-token")

    def test_an_unlocked_appliance_keeps_its_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            self.fixture(root, outpost=True)
            (root / "ready").touch()
            (root / "run").mkdir()
            files = {name: f"{name} from KeePassXC" for name in ("environment", "api-token", "unlocked-environment")}
            for name, content in files.items():
                (root / "run" / name).write_text(content, encoding="utf-8")
            result = self.run_selector(root, setup_complete=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual({path.name: path.read_text(encoding="utf-8") for path in (root / "run").iterdir()}, files)

    def test_locked_boot_uses_a_fresh_key_and_retires_the_superuser_token(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authentik = self.fixture(root, outpost=True)
            (root / "run").mkdir()
            (root / "run/unlocked-environment").symlink_to(root / "stale-keepass-environment")
            keys = set()
            for _boot in range(2):
                result = self.run_selector(root, setup_complete=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                environment = root / "run/environment"
                self.assertFalse(environment.is_symlink())
                self.assertEqual(oct(environment.stat().st_mode & 0o777), "0o640")
                content = environment.read_text(encoding="utf-8")
                self.assertRegex(content, r"^AUTHENTIK_SECRET_KEY=[0-9a-f]{128}\n$")
                self.assertNotIn("BOOTSTRAP", content)
                keys.add(content)
            self.assertEqual(len(keys), 2, "each boot must generate its own key")
            self.assertFalse(
                (root / "run/unlocked-environment").is_symlink(), "a boot never inherits the KeePass overlay"
            )
            self.assertNotIn("a" * 128, keys.pop())
            self.assertFalse((authentik / "api-token").exists())
            self.assertEqual((root / "run/outpost-token").resolve(), authentik / "outpost-token")
            self.assertEqual(os.readlink(root / "run/api-token"), str(root / "keepass-tree/api-token"))

    def test_locked_boot_keeps_the_disk_token_until_activation_writes_the_outpost_token(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authentik = self.fixture(root, outpost=False)
            result = self.run_selector(root, setup_complete=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "run/api-token").resolve(), authentik / "api-token")
            self.assertFalse((root / "run/outpost-token").exists())


if __name__ == "__main__":
    unittest.main()
