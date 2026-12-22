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


if __name__ == "__main__":
    unittest.main()
