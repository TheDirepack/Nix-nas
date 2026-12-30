from __future__ import annotations

import contextlib
import http.client
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from tests.caddy_site import ADMINISTRATOR_SITE, appliance_site, caddy_binary


class AdministratorGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.caddy = caddy_binary()
        if cls.caddy is None:
            raise unittest.SkipTest("caddy binary not available")

    def setUp(self) -> None:
        assert self.caddy is not None
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        # The real directory and socket of nas-setup-api.service. Caddy cannot
        # open a socket, so a regular file would not show what a matcher does.
        self.setup_api_runtime = root / "nas-setup-api"
        self.setup_api_runtime.mkdir()
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(self.setup_api_runtime / "setup.sock"))
        reservations = self.enterContext(contextlib.ExitStack())
        ports = []
        for _ in range(3):
            listener = reservations.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            ports.append(listener.getsockname()[1])
        self.port, auth_port, backend_port = ports
        site = appliance_site(
            ADMINISTRATOR_SITE, port=self.port, auth_port=auth_port, backend_port=backend_port, root=root
        )
        auth = (
            f"http://127.0.0.1:{auth_port} {{\n route {{\n"
            " @anonymous header X-Test-Anonymous yes\n respond @anonymous 401\n"
            " @media path /identity/media/*\n header @media Content-Security-Policy \"default-src 'none'\"\n"
            ' header +Set-Cookie "authentik_device=device; Path=/identity/"\n'
            ' header +Set-Cookie "authentik_session=session; Path=/identity/; Secure; HttpOnly; SameSite=None"\n'
            ' header +Set-Cookie "authentik_csrf=csrf; Path=/identity/; Secure; SameSite=Lax"\n'
            " header X-Authentik-Username test-user\n"
            " header X-Authentik-Jwt issued-token\n"
            ' header X-Authentik-Groups "{http.request.header.X-Test-Groups}"\n'
            " respond 200\n }\n}\n"
        )
        backend = (
            f"http://127.0.0.1:{backend_port} {{\n header X-Seen-Token {{http.request.header.X-Authentik-Jwt}}\n"
            ' respond "setup-backend" 200\n}\n'
        )
        config = root / "Caddyfile"
        config.write_text(site + "\n" + auth + backend)
        log = open(root / "caddy.log", "w+")
        self.addCleanup(log.close)
        reservations.close()
        self.process = subprocess.Popen(
            [self.caddy, "run", "--config", str(config), "--adapter", "caddyfile"],
            stdout=log,
            stderr=log,
        )
        self.addCleanup(self.stop_caddy)
        for _ in range(100):
            if self.process.poll() is not None:
                log.seek(0)
                self.fail(log.read())
            try:
                # The proxy can start accepting requests before its upstreams listen.
                for port in ports:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        pass
                return
            except OSError:
                time.sleep(0.02)
        self.fail("Caddy did not start")

    def stop_caddy(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=5)

    def request(
        self,
        path: str,
        *,
        groups: str = "nas_users",
        method: str = "GET",
        body: bytes | str | None = None,
        **headers: str,
    ) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            connection.request(method, path, body, headers={"X-Test-Groups": groups, **headers})
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_authentik_proxy_cookie_and_csp_policy_preserves_upstream_protection(self) -> None:
        for path in ("/identity/if/flow/default-authentication-flow/", "/identity/media/upload"):
            with self.subTest(path=path):
                connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                try:
                    connection.request("GET", path)
                    response = connection.getresponse()
                    response.read()
                    self.assertEqual(response.status, 200)
                    cookies = [value for name, value in response.getheaders() if name.lower() == "set-cookie"]
                    self.assertCountEqual(
                        cookies,
                        [
                            "authentik_device=device; Path=/identity/; Secure; HttpOnly",
                            "authentik_session=session; Path=/identity/; Secure; HttpOnly; SameSite=None",
                            "authentik_csrf=csrf; Path=/identity/; Secure; SameSite=Lax",
                        ],
                    )
                    policy = response.getheader("Content-Security-Policy", "")
                    if "/media/" in path:
                        self.assertEqual(policy, "default-src 'none'")
                    else:
                        self.assertIn("script-src 'self' 'unsafe-inline'", policy)
                        self.assertIn("style-src 'self' 'unsafe-inline'", policy)
                        self.assertIn("object-src 'none'", policy)
                        self.assertIn("frame-ancestors 'self'", policy)
                        self.assertNotIn("unsafe-eval", policy)
                finally:
                    connection.close()

    def test_appliance_pages_admit_exactly_the_administrator_group(self) -> None:
        for groups, expected in (
            ("nas_admin", 200),
            ("nas_users|nas_admin", 200),
            ("nas_users", 403),
            ("NAS_ADMIN", 403),
            ("Nas_Admin", 403),
            ("nas_admin-extra", 403),
            ("x,nas_admin", 403),
        ):
            with self.subTest(groups=groups):
                self.assertEqual(self.request("/cockpit/", groups=groups), expected)

    def test_the_cockpit_gate_gets_the_token_of_the_sign_in(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        self.addCleanup(connection.close)
        connection.request("GET", "/cockpit/", headers={"X-Test-Groups": "nas_admin", "X-Authentik-Jwt": "forged"})
        self.assertEqual(connection.getresponse().getheader("X-Seen-Token"), "issued-token")

    def test_job_polling_and_reboot_reach_the_setup_api_without_a_sign_in(self) -> None:
        for path, method in (("/setup/api/first-start/job", "GET"), ("/setup/api/reboot", "POST")):
            with self.subTest(path=path):
                self.assertEqual(self.request(path, method=method, **{"X-Test-Anonymous": "yes"}), 200)

    def test_completed_setup_endpoints_are_unavailable_when_the_api_has_stopped(self) -> None:
        # systemd removes the runtime directory with the service.
        shutil.rmtree(self.setup_api_runtime)
        self.assertEqual(self.request("/setup/api/first-start/job"), 404)
        self.assertEqual(self.request("/setup/api/reboot", method="POST"), 404)

    def test_the_job_routes_refuse_a_body(self) -> None:
        self.assertEqual(self.request("/setup/api/reboot", method="POST", body=b"{}"), 413)


if __name__ == "__main__":
    unittest.main()
