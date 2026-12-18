from __future__ import annotations

import sys
import unittest

from repo_test_utils import ROOT, text

sys.path.insert(0, str(ROOT / "services"))
from tests.v2_reference import nas_v2_caddy as caddy  # noqa: E402


class DeadPathCleanupTests(unittest.TestCase):
    def test_portal_requires_compiled_routes_not_legacy_service_routes(self):
        with self.assertRaisesRegex(caddy.PortalProjectionError, "compiled routes"):
            caddy.compile_portal_projection({"schemaVersion": 3, "services": {}})

    def test_nix_wires_ports_and_has_no_dead_production_dependencies_or_retention(self):
        accounts = text("modules/nas/internal/account-tools.nix")
        self.assertIn("export NAS_SYNCTHING_URL=http://127.0.0.1:${toString syncthingGuiPort}", accounts)
        managed = text("modules/nas/config/managed-services.nix")
        # Cockpit is reached through the permissioned Unix socket; no TCP port
        # is projected into the reconcile unit or the firewall policy.
        self.assertNotIn("NAS_V2_COCKPIT_PORT", managed)
        self.assertNotIn("pyyaml", accounts.lower())
        self.assertNotIn("pyyaml", text("modules/nas/internal/secret-tools.nix").lower())
        self.assertNotIn("rcloneExtraArgs", text("modules/nas/options/operations.nix"))
        storage = text("modules/nas/config/storage-monitoring.nix")
        for field in ("pruneOpts", "runCheck", "checkOpts"):
            self.assertNotIn(field, storage)
        profile = text("modules/nas/config/managed-services-backup-profile.nix")
        self.assertIn('"keep-daily" = 14;', profile)
        self.assertIn('"check-after" = true;', profile)
