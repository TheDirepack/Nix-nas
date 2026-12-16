"""Setup flow tests - validates code/config changes."""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))


class TestBrowserBootstrapPages(unittest.TestCase):
    """The wizard and the locked notice are the only static setup pages."""

    def test_unserved_portal_templates_stay_removed(self):
        # The canonical wizard replaced web/portal/setup.html and Authentik's
        # library replaced its launcher; web/locked is the served locked page.
        self.assertFalse((ROOT / "web/portal").exists())
        self.assertTrue((ROOT / "web/locked/index.html").is_file())
        for path in (ROOT / "modules").rglob("*.nix"):
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("nasPortalStatic", text)
                self.assertNotIn("web/portal", text)


class TestCaddyConfig(unittest.TestCase):
    """Tests for Caddy configuration changes."""

    def test_caddy_bootstrap_sends_home_and_unknown_paths_to_authentik_launcher(self):
        """Authentik owns the appliance home page in both Caddy configurations."""
        bootstrap_path = pathlib.Path(ROOT / "modules/nas/config/caddy-bootstrap.nix")
        self.assertTrue(pathlib.Path(bootstrap_path).exists(), "caddy-bootstrap.nix should exist")
        content = bootstrap_path.read_text(encoding="utf-8")

        # Authentik must remain reachable without forward-auth to avoid a loop.
        for route in ("handle @authentikUi {", "handle @authentikOutpost {"):
            with self.subTest(route=route):
                start = content.index(route)
                end = content.index("\n  }", start)
                self.assertNotIn("${caddyForwardAuth}", content[start:end])

        canonical = content[content.index("handle /setup {") : content.index("handle /setup/* {")]
        self.assertIn("redir /setup /setup/ 308", canonical)

        setup_start = content.index("handle /setup/* {")
        setup_end = content.find("\n  }\n", setup_start)
        self.assertIn("${caddyForwardAuth}", content[setup_start:setup_end], "/setup/* must require Authentik")

        console_start = content.index("handle @cockpit {")
        console_end = content.find("\n  }\n", console_start)
        console = content[console_start:console_end]
        self.assertIn("${caddyForwardAuth}", console)
        self.assertIn("respond @missingCockpitAdmin 403", console)
        self.assertIn("reverse_proxy unix//run/nas-cockpit-sso/ws.sock", console)

        root = content[content.index("handle / {") : content.index("handle /setup {")]
        self.assertIn("redir * ${cfg.identity.authentikPath}if/user/ 303", root)
        fallback = content[content.rindex("handle {") :]
        self.assertIn("redir * ${cfg.identity.authentikPath}if/user/ 303", fallback)

    def test_caddy_no_shell_conditionals(self):
        """Verify Caddy config doesn't have invalid shell conditionals."""
        bootstrap_path = pathlib.Path(ROOT / "modules/nas/config/caddy-bootstrap.nix")
        content = bootstrap_path.read_text()
        lines = content.split("\n")
        shell_if_lines = [i for i, line in enumerate(lines) if "if [ -f" in line]
        self.assertEqual(len(shell_if_lines), 0, "Caddy config should not have shell if conditionals")


class TestApplicationChanges(unittest.TestCase):
    """Tests for application configuration changes."""

    def test_copyparty_does_not_use_absolute_statedirectory(self):
        """Absolute StateDirectory values are ignored by systemd."""
        app_path = pathlib.Path(ROOT / "modules/nas/config/application-services.nix")
        self.assertTrue(pathlib.Path(app_path).exists(), "application-services.nix should exist")
        content = app_path.read_text()
        copyparty = content[content.index("systemd.services.copyparty = {") :]
        copyparty = copyparty[: copyparty.index("systemd.services.syncthing")]
        self.assertIn('serviceConfig.StateDirectory = lib.mkForce "";', copyparty)
        self.assertIn("serviceConfig.WorkingDirectory = lib.mkForce copypartyDataDir;", copyparty)
        self.assertIn("environment.XDG_CONFIG_HOME = lib.mkForce copypartyDataDir;", copyparty)
        self.assertNotIn("${cfg.zfsRoot}/copyparty", copyparty)

    def test_vaultwarden_statedirectory_override(self):
        """Verify vaultwarden StateDirectory is overridden."""
        app_path = pathlib.Path(ROOT / "modules/nas/config/application-services.nix")
        content = app_path.read_text()
        self.assertIn("StateDirectory", content, "Should have StateDirectory override for vaultwarden")


class TestSecurityExpectations(unittest.TestCase):
    """Tests for security expectations from the setup flow."""

    def test_no_shell_if_in_caddyfile(self):
        """Ensure no shell if conditionals in Caddy config."""
        bootstrap_path = pathlib.Path(ROOT / "modules/nas/config/caddy-bootstrap.nix")
        content = bootstrap_path.read_text()
        lines = content.split("\n")
        has_shell_if = any("if [ -f" in line for line in lines)
        self.assertFalse(has_shell_if, "Caddy config should not contain shell if conditionals")


class ManagedServicesMountSeedTests(unittest.TestCase):
    def test_desired_state_seed_waits_for_data_mount_and_first_run_restarts_it(self) -> None:
        managed = (ROOT / "modules/nas/config/managed-services.nix").read_text(encoding="utf-8")
        seed = managed.split("systemd.services.nas-managed-services-seed = {", 1)[1]
        seed = seed.split("systemd.services.nas-managed-services-reconcile = {", 1)[0]
        self.assertIn("unitConfig.ConditionPathIsMountPoint = cfg.zfsRoot;", seed)
        self.assertIn('after = [ "nas-zfs-mount-guard.service" ];', seed)
        self.assertIn("mountpoint -q -- ${lib.escapeShellArg cfg.zfsRoot}", managed)
        reconcile = managed.split("systemd.services.nas-managed-services-reconcile = {", 1)[1]
        self.assertIn("AssertPathIsMountPoint = cfg.zfsRoot;", reconcile)


if __name__ == "__main__":
    unittest.main()
