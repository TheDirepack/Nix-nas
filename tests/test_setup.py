from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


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


class BootstrapAdmissionWiringTests(unittest.TestCase):
    def test_installer_enrollment_is_checked_before_bootstrap_credentials_are_created(self) -> None:
        application = (ROOT / "modules/nas/config/application-services.nix").read_text()
        service = application.split("config.systemd.services.nas-bootstrap-authentik-secrets =", 1)[1]
        admission = service.index("nas-setup check-bootstrap-admission")
        self.assertLess(service.index("if [[ -e /var/lib/nas-setup/state.json ]]"), admission)
        self.assertLess(admission, service.index("openssl rand -hex 24"))
        installer = (ROOT / "tests/vm/install-system.sh").read_text()
        self.assertIn('bash "$SOURCE/scripts/enroll-installation.sh" "$TARGET"', installer)

    def test_only_privileged_bootstrap_mutations_use_admission_condition(self) -> None:
        services = (ROOT / "modules/nas/config/systemd-services.nix").read_text()
        for unit in ("nas-bootstrap-administrator", "nas-identity-bootstrap"):
            block = services.split(f"    {unit} =", 1)[1].split("\n    };", 1)[0]
            self.assertIn('ExecCondition = "${nasSetup}/bin/nas-setup check-bootstrap-admission";', block)
        for unit in ("nas-first-start", "nas-identity-sync"):
            block = services.split(f"    {unit} =", 1)[1].split("\n    };", 1)[0]
            self.assertNotIn("check-bootstrap-admission", block)


class FirstRunFixtureTests(unittest.TestCase):
    def test_vm_first_run_fixtures_use_the_current_config_shape(self) -> None:
        for relative in ("tests/vm/guest-test.sh", "tests/vm/encrypted-guest-test.sh"):
            content = (ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn('"features":', content, relative)
            self.assertNotIn('"schemaVersion": 1,\n  "storage"', content, relative)
            self.assertNotIn('{"schemaVersion":1,"storage"', content, relative)
            self.assertNotIn('"groups": ["nas_admin", "nas_allow_', content, relative)
            self.assertNotIn('"groups": ["nas_users", "nas_allow_', content, relative)
            self.assertNotIn("nas_allow_", content, relative)


if __name__ == "__main__":
    unittest.main()
