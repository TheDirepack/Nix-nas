from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from repo_test_utils import go_setup_sources, keepass_sources, text


class ContractTests(unittest.TestCase):
    def test_managed_services_activation_requires_active_secrets_without_blocking_setup(self) -> None:
        managed = text("modules/nas/config/managed-services.nix")
        reconcile = managed.split("systemd.services.nas-managed-services-reconcile = {", 1)[1].split(
            "systemd.paths.nas-managed-services-reconcile", 1
        )[0]
        self.assertIn("ConditionPathExists = [", reconcile)
        conditions = reconcile.split("ConditionPathExists = [", 1)[1].split("]", 1)[0]
        self.assertIn('"${nasInternal.secretRoot}/ready"', conditions)
        self.assertNotIn("/var/lib/nas-setup/state.json", conditions)

    def test_identity_runtime_stays_boot_side_and_retires_only_bootstrap_credentials(self) -> None:
        applications = text("modules/nas/config/application-services.nix")
        services = text("modules/nas/config/systemd-services.nix")
        setup = go_setup_sources()
        secrets = keepass_sources()
        self.assertIn("nas-bootstrap-runtime-select.service", applications)
        self.assertIn("bootstrapAuthentikDataDir", applications)
        self.assertIn("bootstrapPostgresqlDataDir", applications)
        self.assertIn("/var/lib/nas-control-plane", text("modules/nas/internal/base.nix"))
        self.assertNotIn("operational-runtime-select", applications)
        self.assertNotIn("promote_bootstrap_runtime", setup)
        self.assertIn("firstrunrule.StepIdentityDatabases", setup)
        self.assertIn("regenerateBootIdentityDatabases", setup)
        self.assertIn("retire-bootstrap", setup)
        self.assertIn("retire-authentik-bootstrap-stdin", setup)
        self.assertIn("func (a *App) cmdRetire(", secrets)
        self.assertIn("hasBootToken && api.Secret().Equal(bootToken.Secret())", secrets)
        self.assertIn('ConditionPathExists = "!/var/lib/nas-setup/state.json"', services)

    def test_first_boot_authentik_uses_only_a_random_bootstrap_runtime_environment(self) -> None:
        applications = text("modules/nas/config/application-services.nix")
        base = text("modules/nas/internal/base.nix")
        secrets = keepass_sources()
        services = text("modules/nas/config/systemd-services.nix")
        setup = go_setup_sources()
        self.assertIn("nas-bootstrap-authentik-secrets", applications)
        self.assertIn("openssl rand -hex 64", applications)
        # The bootstrap password must never be embedded from the Nix
        # evaluation, where it would be recoverable from /nix/store. The unit
        # generates it at runtime with openssl and only ever assigns the
        # generated shell variable.
        self.assertNotIn("AUTHENTIK_BOOTSTRAP_PASSWORD=${", applications)
        self.assertNotIn("AUTHENTIK_BOOTSTRAP_PASSWORD=" + "${bootstrapPassword}", applications)
        self.assertIn("AUTHENTIK_BOOTSTRAP_PASSWORD='\"$bootstrap_password", applications)
        self.assertIn("openssl rand -hex 24", applications)
        self.assertIn('authentikRuntimeEnvironmentFile = "/run/nas-authentik/environment";', base)
        self.assertIn('authentikRuntimeApiTokenFile = "/run/nas-authentik/api-token";', base)
        self.assertIn('unitArgs("reset-failed"', secrets)
        self.assertNotIn("EnvironmentFile = [ authentikEnvironmentFile ];", applications)
        self.assertIn("ConditionPathExists = authentikRuntimeEnvironmentFile;", services)
        self.assertNotIn('ConditionPathExists = [ "${secretRoot}/ready" authentikEnvironmentFile ];', services)
        self.assertIn("retireBootstrapRuntime", setup)
        self.assertIn('"/^AUTHENTIK_BOOTSTRAP_/d"', setup)
        blueprint = text("authentik/blueprints/nas-automation.yaml")
        self.assertIn("authentik_core.view_token", blueprint)
        self.assertIn("authentik_outposts.view_outpost", blueprint)

    def test_cockpit_is_isolated_until_authentik_can_authorize_it(self) -> None:
        base = text("modules/nas/internal/base.nix")
        system = text("modules/nas/config/system.nix")
        firewall = text("modules/nas/config/network-firewall.nix")
        caddy = text("modules/nas/config/caddy-bootstrap.nix")
        services = text("modules/nas/config/application-services.nix")
        secrets = keepass_sources()
        self.assertNotIn('protectedServiceUnits = [\n    "cockpit.socket"', base)
        self.assertIn("systemd.sockets.cockpit.enable = false;", system)
        self.assertNotIn("directCockpitRecovery", firewall)
        self.assertIn("nas-management-network-guard.service", caddy)
        console = caddy.split("handle @cockpit {", 1)[1].split("reverse_proxy", 1)[0]
        self.assertIn("${caddyForwardAuth}", console)
        self.assertIn("@missingCockpitAdmin", caddy)
        self.assertIn("respond @missingCockpitAdmin 403", caddy)
        self.assertIn("nas-cockpit-sso", services)
        self.assertIn("--local-session", services)
        self.assertNotIn("settings.bearer", services)
        self.assertNotIn("nas-cockpit-oauth", services)
        self.assertNotIn("--address", services)
        self.assertNotIn("--port", services)
        self.assertIn('ListenStream = "/run/nas-cockpit-sso/ws.sock";', services)
        self.assertIn("AllowUnencrypted = false", services)
        self.assertIn('"activate-stdin":', secrets)

    def test_firewall_defaults_fail_closed_and_vm_interfaces_are_explicit(self) -> None:
        firewall = text("modules/nas/config/network-firewall.nix")
        integration = text("tests/nixos/integration.nix")
        encrypted = text("tests/nixos/encrypted.nix")
        qemu = text("tests/nixos/qemu-installed.nix")
        guest = text("tests/vm/guest-test.sh")
        self.assertIn("DefaultZone=drop", firewall)
        self.assertNotIn("DefaultZone=public", firewall)
        self.assertIn('trustedInterfaces = pkgs.lib.mkForce [ "eth1" ]', integration)
        self.assertIn('trustedInterfaces = lib.mkForce [ "eth1" ]', encrypted)
        self.assertIn('trustedInterfaces = lib.mkForce [ "eth0" ]', qemu)
        self.assertIn("nas-untrusted-test", guest)
        self.assertIn("untrusted namespace reached protected TCP port", guest)

    def test_managed_services_reconciliation_stops_with_protected_storage(self) -> None:
        managed = text("modules/nas/config/managed-services.nix")
        transactions = text("modules/nas/config/managed-services-transactions.nix")
        encrypted_guest = text("tests/vm/encrypted-guest-test.sh")

        reconcile = managed.split("systemd.services.nas-managed-services-reconcile = {", 1)[1].split(
            "systemd.paths.nas-managed-services-reconcile", 1
        )[0]
        base_reconcile_path = managed.split("systemd.paths.nas-managed-services-reconcile = {", 1)[1].split(
            "systemd.services.nas-managed-services-authentik-reconcile", 1
        )[0]
        dirty_path = transactions.split("systemd.paths.nas-managed-services-dirty = {", 1)[1].split(
            "systemd.paths.nas-managed-services-reconcile.pathConfig", 1
        )[0]
        for unit in (reconcile, base_reconcile_path, dirty_path):
            self.assertIn('wantedBy = [ "nas-protected-services.target" ];', unit)
            self.assertIn('partOf = [ "nas-protected-services.target" ];', unit)
            self.assertNotIn('wantedBy = [ "multi-user.target" ];', unit)
        self.assertIn("wait_inactive nas-managed-services-dirty.path", encrypted_guest)
        self.assertIn("wait_inactive nas-managed-services-reconcile.path", encrypted_guest)
        self.assertNotIn("stale handler", encrypted_guest)
        self.assertNotIn("systemctl reset-failed nas-v2-apply-failed.service", encrypted_guest)


if __name__ == "__main__":
    unittest.main()


class RuntimeSelectRelinkTests(unittest.TestCase):
    """The boot-side selector must not delete pre-existing service data."""

    def guard(self, root: pathlib.Path):
        applications = text("modules/nas/config/application-services.nix")
        script = applications.split("ExecStart = pkgs.writeShellScript \"nas-bootstrap-runtime-select\" ''", 1)[
            1
        ].split("\n      '';", 1)[0]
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

    def test_legacy_locked_boot_keeps_the_disk_token_until_activation_migrates(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            authentik = self.fixture(root, outpost=False)
            result = self.run_selector(root, setup_complete=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "run/api-token").resolve(), authentik / "api-token")
            self.assertFalse((root / "run/outpost-token").exists())


class BootstrapAuthentikCredentialMigrationTests(unittest.TestCase):
    """Run the credential migration snippet against an untrusted legacy tree."""

    def migrate(self, target: pathlib.Path) -> subprocess.CompletedProcess[str]:
        applications = text("modules/nas/config/application-services.nix")
        start = applications.index("  migrateBootstrapAuthentikCredentials = ''\n") + len(
            "  migrateBootstrapAuthentikCredentials = ''\n"
        )
        snippet = applications[start : applications.index("\n  '';", start)]
        snippet = snippet.replace("${pkgs.coreutils}/bin/install -d -m 0700 -o root -g root", "mkdir -p")
        snippet = snippet.replace("${pkgs.coreutils}/bin/", "")
        # The fixture is owned by the test user rather than root.
        snippet = snippet.replace('" != 0 ]]', '" != "$(id -u)" ]]')
        self.assertNotIn("${", snippet)
        script = f"set -euo pipefail\ntarget={target}\n{snippet}\n"
        return subprocess.run(["bash", "-c", script], text=True, capture_output=True, check=False, timeout=30)

    def test_regular_files_move_and_planted_entries_are_discarded(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            target = pathlib.Path(raw)
            legacy = target / "authentik"
            legacy.mkdir()
            secret = target / "root-only-secret"
            secret.write_text("ROOT-ONLY\n", encoding="utf-8")
            (legacy / "environment").write_text("AUTHENTIK_SECRET_KEY=x\n", encoding="utf-8")
            (legacy / "api-token").symlink_to(secret)
            (legacy / "outpost-token").mkdir()
            result = self.migrate(target)
            self.assertEqual(result.returncode, 0, result.stderr)
            current = target / "authentik-credentials"
            self.assertEqual((current / "environment").read_text(encoding="utf-8"), "AUTHENTIK_SECRET_KEY=x\n")
            self.assertFalse((current / "api-token").exists() or (current / "api-token").is_symlink())
            self.assertFalse((current / "outpost-token").exists())
            self.assertEqual(secret.read_text(encoding="utf-8"), "ROOT-ONLY\n")
            self.assertIn("Discarding untrusted Authentik credential entry api-token", result.stderr)

    def test_entry_left_by_an_interrupted_run_is_validated_again(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            target = pathlib.Path(raw)
            current = target / "authentik-credentials"
            current.mkdir()
            (current / "outpost-token").symlink_to(target / "elsewhere")
            (current / "api-token").write_text("token", encoding="utf-8")
            result = self.migrate(target)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((current / "outpost-token").is_symlink())
            self.assertEqual((current / "api-token").read_text(encoding="utf-8"), "token")
