from __future__ import annotations

import hashlib
import pathlib
import sys
import unittest
import http.client
import socket
import subprocess
import tempfile
import time

from tests.caddy_site import caddy_binary, proxy_policy
from tests.v2_caddy_fixture import caddy_state

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_cli import nas_v2_caddy as caddy  # noqa: E402
from tests import v2_compile as v2  # noqa: E402


class ManagedServicesV2CaddyValidationDiscoveryTests(unittest.TestCase):
    def test_validation_suite_is_discoverable_without_caddy(self) -> None:
        binary = caddy_binary()
        self.assertTrue(binary is None or pathlib.Path(binary).is_file())


class ManagedServicesV2RealCaddyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = v2.load_schema(SCHEMA)
        cls.caddy_bin = caddy_binary()
        if cls.caddy_bin is None:
            raise unittest.SkipTest("caddy binary not available")

    def compile(self, services: dict) -> dict:
        return v2.compile_document({"schemaVersion": 3, "services": services}, self.schema)

    def test_hyphenated_capability_grants_are_enforced_by_real_caddy(self):
        assert self.caddy_bin is not None
        listeners = []
        for _ in range(2):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listeners.append(listener)
        port, auth_port = [listener.getsockname()[1] for listener in listeners]
        for listener in listeners:
            listener.close()
        rendered = caddy.generate_caddyfile(
            caddy_state(service="vm-oci-probe", auth_mode="identity"),
            authentik_upstream=f"127.0.0.1:{auth_port}",
        )
        identity = rendered.split("    route {\n", 1)[1].split("      reverse_proxy ", 1)[0]
        with tempfile.TemporaryDirectory() as raw:
            config = pathlib.Path(raw) / "Caddyfile"
            config.write_text(
                "{\n admin off\n}\n"
                + proxy_policy()
                + f"http://127.0.0.1:{auth_port} {{\n"
                + " header X-Authentik-Username baseline\n"
                + ' header X-Authentik-Groups "{http.request.header.X-Test-Groups}"\n respond 200\n}\n'
                + f"http://127.0.0.1:{port} {{\n route {{\n"
                + identity
                + '\n respond "application" 200\n }\n}\n'
            )
            process = subprocess.Popen(
                [self.caddy_bin, "run", "--config", str(config), "--adapter", "caddyfile"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.02)
                for groups, status in (
                    ("nas_user", 403),
                    ("application.vm-oci-probe.access", 200),
                    ("nas_user|application.vm-oci-probe.access", 200),
                    ("application.vm-oci-probe.access-extra", 403),
                    ("nas_user,application.vm-oci-probe.access", 403),
                    ("x, nas_admin", 403),
                    ("nas_admin", 200),
                ):
                    with self.subTest(groups=groups):
                        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                        connection.request(
                            "GET", "/", headers={"X-Test-Groups": groups, "X-Authentik-Groups": "nas_admin"}
                        )
                        response = connection.getresponse()
                        self.assertEqual(response.status, status)
                        expected = (
                            b"application"
                            if status == 200
                            else b"Your account does not have access to this application. Ask a NAS administrator for access."
                        )
                        self.assertEqual(response.read(), expected)
                        connection.close()
            finally:
                process.terminate()
                process.wait(timeout=5)

    def test_empty_projection_is_accepted_by_real_caddy(self):
        effective = self.compile({})
        caddy.validate_caddyfile(caddy.generate_caddyfile(effective), caddy_bin=self.caddy_bin)

    def test_identity_and_public_routes_are_accepted_by_real_caddy(self):
        effective = self.compile(
            {
                "identity-demo": {
                    "name": "Identity Demo",
                    "workload": {"kind": "daemon", "activation": "persistent"},
                    "runtime": {"type": "systemd", "unit": "identity-demo.service"},
                    "authorization": {
                        "capabilities": [{"id": "admin", "title": "Administration"}],
                    },
                    "routes": {
                        "web": {
                            "target": {"type": "http", "port": 8080},
                            "networks": ["lan"],
                            "exposure": {"type": "path", "paths": ["/demo/"]},
                            "auth": {"mode": "identity", "capability": "admin"},
                        }
                    },
                },
                "public-demo": {
                    "name": "Public Demo",
                    "workload": {"kind": "daemon", "activation": "persistent"},
                    "runtime": {"type": "systemd", "unit": "public-demo.service"},
                    "routes": {
                        "web": {
                            "target": {"type": "http", "port": 8090},
                            "networks": ["lan"],
                            "exposure": {"type": "path", "paths": ["/public-demo/"]},
                            "auth": {"mode": "public"},
                        }
                    },
                },
            }
        )
        rendered = caddy.generate_caddyfile(effective)
        self.assertIn("X-Authentik-Groups", rendered)
        self.assertIn("missing_capability", rendered)
        self.assertIn("/public-demo/", rendered)
        caddy.validate_caddyfile(rendered, caddy_bin=self.caddy_bin)

    def test_on_demand_identity_route_with_native_activation_is_accepted_by_real_caddy(self):
        effective = self.compile(
            {
                "on-demand": {
                    "name": "On demand",
                    "workload": {"kind": "daemon", "activation": "on-demand", "idleSeconds": 60},
                    "runtime": {"type": "systemd", "unit": "on-demand.service"},
                    "routes": {
                        "web": {
                            "target": {"type": "http", "port": 8100},
                            "networks": ["lan"],
                            "exposure": {"type": "path", "paths": ["/ondemand/"]},
                            "auth": {"mode": "identity"},
                        }
                    },
                }
            }
        )
        rendered = caddy.generate_caddyfile(effective)
        route_name = "h_" + hashlib.sha256(b"on-demand\0web").hexdigest()
        self.assertIn(f"reverse_proxy unix//run/nas-control/activate/{route_name}.sock", rendered)
        self.assertNotIn("/wake?", rendered)
        caddy.validate_caddyfile(rendered, caddy_bin=self.caddy_bin)

    def test_validate_helper_rejects_invalid_caddyfile(self):
        with self.assertRaises(caddy.CaddyProjectionError):
            caddy.validate_caddyfile("this is not valid caddy syntax {", caddy_bin=self.caddy_bin)


if __name__ == "__main__":
    unittest.main()
