from __future__ import annotations

import ast
import os
import subprocess
import sys
import unittest

from repo_test_utils import ROOT, text

sys.path.insert(0, str(ROOT / "services"))
import nas_common as common  # noqa: E402
import nas_setup_config as setup  # noqa: E402
from tests.v2_reference import nas_v2_caddy as caddy  # noqa: E402


class DeadPathCleanupTests(unittest.TestCase):
    def test_portal_requires_compiled_routes_not_legacy_service_routes(self):
        with self.assertRaisesRegex(caddy.PortalProjectionError, "compiled routes"):
            caddy.compile_portal_projection({"schemaVersion": 3, "services": {}})

    def test_storage_aliases_are_rejected_not_silently_normalized(self):
        for key, value in (("device", "/dev/test"), ("wipeDevice", False)):
            with self.subTest(key=key), self.assertRaisesRegex(setup.SetupError, "unknown field"):
                setup.normalize_config({"storage": {key: value}})
        storage = setup.normalize_config({"storage": {}})["storage"]
        self.assertEqual(storage["devices"], [])
        self.assertFalse(storage["wipeDevices"])

    def test_identity_roles_share_one_immutable_registry(self):
        self.assertIs(setup.RESERVED_GROUPS, common.RESERVED_GROUPS)
        self.assertIsInstance(common.RESERVED_GROUPS, frozenset)

    def test_admin_override_reaches_policy_caddy_portal_and_blueprint(self):
        script = """
import nas_common as common
from tests.v2_reference import nas_v2_caddy as caddy
from test_v2_authentik_blueprint import effective, render_blueprint
state = effective()
route = state["derived"]["routes"][0]
route.update(onDemandWake=False, target={"type":"http", "host":"127.0.0.1", "port":8080},
    proxy={"requestHeaders":{}, "removeRequestHeaders":[], "responseHeaders":{},
           "trustedIdentityHeaders":[], "requireHeaders":{}})
assert common.application_capability_allowed({"custom_admin"}, "demo")
assert "custom_admin" in caddy.generate_caddyfile(state)
assert "custom_admin" in caddy.compile_portal_projection(state)["entries"][0]["access"]["groups"]
assert '[name, "custom_admin"]' in render_blueprint(state, public_host="nas.test")[0].decode()
"""
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=20,
            env={
                **os.environ,
                "NAS_IDENTITY_ADMIN_GROUP": "custom_admin",
                "PYTHONPATH": f"{ROOT / 'services'}:{ROOT / 'tests'}",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)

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

    def test_unreferenced_wrappers_are_removed(self):
        removed = {
            "nas_logging.py": {"log_event"},
        }
        for file, names in removed.items():
            definitions = {
                node.name for node in ast.parse(text(f"services/{file}")).body if isinstance(node, ast.FunctionDef)
            }
            self.assertTrue(names.isdisjoint(definitions), file)
