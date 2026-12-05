from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_setup_config as setup_config  # noqa: E402


class BootstrapAuthentikPasswordTests(unittest.TestCase):
    def test_first_boot_generates_password_outside_the_nix_store(self) -> None:
        application = (ROOT / "modules/nas/config/application-services.nix").read_text()
        services = (ROOT / "modules/nas/internal/secret-tools.nix").read_text()
        self.assertIn("openssl rand -hex 24", application)
        self.assertIn("AUTHENTIK_BOOTSTRAP_PASSWORD=", application)
        self.assertIn('requires = [ "nas-bootstrap-authentik-secrets.service" ]', application)
        self.assertIn("Missing secure first-boot Authentik password", application)
        adoption = (ROOT / "go/internal/nassecrets/commands.go").read_text()
        self.assertIn("{keepass.AuthentikBootstrapPassword, password}", adoption)
        self.assertNotIn("bootstrapPassword", services)

    def test_vm_browser_does_not_reuse_the_linux_bootstrap_password(self) -> None:
        guest = (ROOT / "tests/vm/guest-test.sh").read_text(encoding="utf-8")
        self.assertIn("bootstrap_authentik_password", guest)
        self.assertIn("^AUTHENTIK_BOOTSTRAP_PASSWORD=//p", guest)
        self.assertIn('"$bootstrap_authentik_password" > "$bootstrap_authz_secret_dir/akadmin"', guest)
        self.assertIn('"$bootstrap_authentik_password" >"$wizard_secret_dir/akadmin"', guest)
        self.assertNotIn("'nas-admin-first-boot' > \"$bootstrap_authz_secret_dir/akadmin\"", guest)
        self.assertNotIn("'nas-admin-first-boot' >\"$wizard_secret_dir/akadmin\"", guest)


class SetupConfigTests(unittest.TestCase):
    def base(self) -> dict:
        return {
            "schemaVersion": 2,
            "storage": {"createPool": False},
            "accounts": [
                {
                    "username": "alice",
                    "name": "Alice",
                    "email": "alice@example.test",
                    "groups": ["nas_users"],
                }
            ],
            "services": {"syncthing": "on-demand"},
            "runPreflight": True,
        }

    def test_config_is_v2_native_and_rejects_features(self) -> None:
        value = setup_config.normalize_config(self.base())
        self.assertEqual(value["schemaVersion"], 2)
        self.assertEqual(value["services"], {"syncthing": "on-demand"})
        self.assertNotIn("features", value)
        bad = self.base()
        bad["features"] = {"ai": "always"}
        with self.assertRaisesRegex(setup_config.SetupError, "unknown field"):
            setup_config.normalize_config(bad)

    def test_vm_first_run_fixtures_use_the_current_config_shape(self) -> None:
        for relative in ("tests/vm/guest-test.sh", "tests/vm/encrypted-guest-test.sh"):
            content = (ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn('"features":', content, relative)
            self.assertNotIn('"schemaVersion": 1,\n  "storage"', content, relative)
            self.assertNotIn('{"schemaVersion":1,"storage"', content, relative)
            self.assertNotIn('"groups": ["nas_admin", "nas_allow_', content, relative)
            self.assertNotIn('"groups": ["nas_users", "nas_allow_', content, relative)
            self.assertNotIn("nas_allow_", content, relative)

    def test_account_config_accepts_only_base_identity_roles(self) -> None:
        value = setup_config.normalize_config(self.base())
        self.assertEqual(value["accounts"][0]["groups"], ["nas_users"])
        for group in ("nas_allow_files", "nas_deny_ai", "application.copyparty.files"):
            bad = self.base()
            bad["accounts"][0]["groups"] = [group]
            with self.subTest(group=group), self.assertRaisesRegex(setup_config.SetupError, "non-role group"):
                setup_config.normalize_config(bad)

    def test_disabled_account_collapses_to_disabled_role(self) -> None:
        raw = self.base()["accounts"][0]
        raw["active"] = False
        raw["groups"] = ["nas_users"]
        value = setup_config.normalize_account(raw, 0)
        self.assertEqual(value["groups"], ["nas_disabled"])

    def test_service_modes_are_closed(self) -> None:
        bad = self.base()
        bad["services"] = {"syncthing": "sometimes"}
        with self.assertRaisesRegex(setup_config.SetupError, "always, off, on-demand"):
            setup_config.normalize_config(bad)

    def test_plaintext_account_password_is_rejected(self) -> None:
        bad = self.base()
        bad["accounts"][0]["password"] = "secret"
        with self.assertRaisesRegex(setup_config.SetupError, "plaintext password"):
            setup_config.normalize_config(bad)

    def test_storage_aliases_and_topology_validation_remain_fail_closed(self) -> None:
        bad = self.base()
        bad["storage"] = {"createPool": True, "devices": ["/dev/a", "/dev/a"], "topology": "mirror"}
        with self.assertRaisesRegex(setup_config.SetupError, "Duplicate storage devices"):
            setup_config.normalize_config(bad)
        bad = self.base()
        bad["storage"] = {"createPool": True, "devices": ["/dev/a"], "topology": "raidz1"}
        with self.assertRaisesRegex(setup_config.SetupError, "requires at least 3"):
            setup_config.normalize_config(bad)


if __name__ == "__main__":
    unittest.main()
