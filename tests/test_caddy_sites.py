"""The locked and the first-start site, served by the real Caddy."""

from __future__ import annotations

import pathlib
import tempfile
import time

from tests.caddy_site import (
    ADMINISTRATOR_SITE,
    CADDY_SELECT_NIX,
    CaddyTestCase,
    appliance_site,
    free_ports,
    nix_string,
)


class LockedSiteTests(CaddyTestCase):
    def setUp(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("nas-unlock/index.html", "nas-locked/index.html", "nas-locked/member.html"):
            path = root / "share" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        self.root = root

    def serve(self, *, auth_port: int | None = None) -> None:
        stub = self.start_stub()
        (port,) = free_ports(1)
        site = nix_string(CADDY_SELECT_NIX.read_text(), 'writeText "locked-caddyfile"')
        site = appliance_site(site, port=port, auth_port=auth_port or stub, backend_port=stub, root=self.root)
        self.start_caddy(site, [port])

    def test_authentik_answers_only_what_a_sign_in_needs(self) -> None:
        self.serve()
        for path in (
            "/identity/if/flow/default-authentication-flow/?next=%2F",
            "/identity/static/dist/flow/FlowInterface.js",
            "/identity/files/media/public/logo.svg",
            "/identity/api/v3/flows/executor/default-authentication-flow/?query=next%3D%2F",
            "/identity/api/v3/root/config/",
            "/identity/api/v3/core/brands/current/",
            "/identity/api/v3/stages/authenticator/duo/3f1c/enrollment_status/?flow=x",
            "/identity/ws/client/",
            "/identity/flows/-/default/authentication/?next=/",
            "/identity/flows/-/default/invalidation/",
            "/identity/application/o/authorize/?client_id=x",
            "/identity/application/o/nas-portal/end-session/",
            "/identity/source/saml/office/acs/",
            "/outpost.goauthentik.io/callback?code=x",
        ):
            with self.subTest(path=path):
                response, _body = self.fetch(path)
                self.assertEqual(response.status, 200)
                self.assertEqual(self.stub_requests[-1][0], path)
        response, _body = self.fetch("/flows/-/default/authentication/?next=/")
        self.assertEqual(self.stub_requests[-1][0], "/identity/flows/-/default/authentication/?next=/")

        self.stub_requests.clear()
        for path in (
            "/",
            "/shares/",
            "/cockpit/",
            "/setup/",
            "/identity/",
            "/identity/if/user/",
            "/identity/if/admin/",
            "/identity/api/v3/core/users/",
            "/identity/api/v3/core/users/me/",
            "/identity/api/v3/core/tokens/",
            "/identity/api/v3/core/brands/",
            "/identity/api/v3/flows/instances/",
            "/identity/api/v3/flows/inspector/default-authentication-flow/",
            "/identity/api/v3/schema/",
            "/identity/application/o/token/",
            "/identity/application/o/userinfo/",
            "/identity/ws/outpost/x/",
            "/identity/-/metrics/",
            "/identity/-/health/live/",
            "/identity/if/flow/../../api/v3/core/users/",
            "/identity/if/flow/%2e%2e/%2e%2e/api/v3/core/users/",
            "/identity/if/flow/..%2f..%2fapi/v3/core/users/",
            "/identity/api/v3/core/users/%2e%2e/%2e%2e/%2e%2e/%2e%2e/if/flow/x/",
            "/identity/api/v3/core/users/../../../../static/x",
            "/identity//api/v3/core/users/../../../../static/x",
            "/identity/application/o/x/y/end-session/",
            "/flows/x/",
        ):
            with self.subTest(path=path):
                response, _body = self.fetch(path)
                self.assertEqual((response.status, response.getheader("Location")), (303, "/unlock/"))
                self.assertEqual(self.stub_requests, [])

    def test_only_administrators_reach_the_unlock_page_and_its_api(self) -> None:
        self.serve()
        forged = [("Remote-Groups", "nas_admin"), ("X-Authentik-Groups", "nas_admin"), ("Remote_Groups", "nas_admin")]
        for groups in ("nas_users", "nas_admin-extra", "x,nas_admin", "NAS_ADMIN"):
            with self.subTest(groups=groups):
                response, body = self.fetch("/unlock/", headers=[("X-Test-Groups", groups), *forged])
                self.assertEqual((response.status, body), (403, b"nas-locked/member.html"))
                response, _body = self.fetch(
                    "/unlock/api/activate", method="POST", headers=[("X-Test-Groups", groups), *forged], body=b"x"
                )
                self.assertEqual(response.status, 403)
        self.assertFalse([path for path, _headers in self.stub_requests if path.startswith("/unlock/")])

        response, body = self.fetch("/unlock/")
        self.assertEqual((response.status, body), (200, b"nas-unlock/index.html"))
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        policy = response.getheader("Content-Security-Policy") or ""
        for directive in ("default-src 'none'", "script-src 'self'", "form-action 'none'", "frame-ancestors 'none'"):
            self.assertIn(directive, policy)
        self.assertNotIn("unsafe", policy)
        response, _body = self.fetch("/unlock/api/activate", method="POST", body=b"x")
        self.assertEqual(response.status, 200)
        self.assertEqual(self.stub_requests[-1][0], "/unlock/api/activate")
        headers = {name.lower(): value for name, value in self.stub_requests[-1][1]}
        self.assertEqual(headers.get("remote-user"), "test-user")
        self.assertNotIn("x-authentik-jwt", headers)
        self.assertNotIn("x-authentik-entitlements", headers)

    def test_locked_routes_strip_identity_headers_and_keep_authentik_csrf(self) -> None:
        self.serve()
        response, _body = self.fetch(
            "/identity/api/v3/root/config/",
            headers=[
                ("Remote-User", "spoofed"),
                ("X-Authentik-Jwt", "spoofed"),
                ("X-Authentik-Csrf", "csrf-value"),
            ],
        )
        self.assertEqual(response.status, 200)
        headers = {name.lower(): value for name, value in self.stub_requests[-1][1]}
        self.assertEqual(headers.get("x-authentik-csrf"), "csrf-value")
        self.assertNotIn("remote-user", headers)
        self.assertNotIn("x-authentik-jwt", headers)

    def test_the_static_notice_replaces_an_unavailable_sign_in(self) -> None:
        self.serve(auth_port=free_ports(1)[0])
        for path in ("/unlock/", "/identity/if/flow/x/"):
            with self.subTest(path=path):
                response, body = self.fetch(path)
                self.assertEqual((response.status, body), (503, b"nas-locked/index.html"))
                self.assertIn("form-action 'none'", response.getheader("Content-Security-Policy") or "")


class CockpitClosureTests(CaddyTestCase):
    def test_cockpit_obeys_the_closure_of_the_lan(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        stub = self.start_stub()
        (port,) = free_ports(1)
        site = appliance_site(ADMINISTRATOR_SITE, port=port, auth_port=stub, backend_port=stub, root=root)
        self.start_caddy(site, [port])
        response, _body = self.fetch("/cockpit/")
        self.assertEqual(response.status, 200)
        headers = {name.lower(): value for name, value in self.stub_requests[-1][1]}
        self.assertEqual(headers.get("x-authentik-jwt"), "test-token")
        self.assertNotIn("x-authentik-entitlements", headers)
        (root / "closed").touch()
        self.stub_requests.clear()
        for path in ("/cockpit", "/cockpit/", "/cockpit/socket", "/%63ockpit/"):
            with self.subTest(path=path):
                response, _body = self.fetch(path)
                self.assertEqual(response.status, 403)
        self.assertEqual(self.stub_requests, [])


def setup_site() -> str:
    site = nix_string(CADDY_SELECT_NIX.read_text(), 'writeShellScript "setup-caddyfile-gen"')
    return site.split("cat <<'EOCF'\n", 1)[1].rsplit("\nEOCF", 1)[0]


class FirstStartSiteTests(CaddyTestCase):
    CODE = ("Authorization", "Basic right-code")

    def setUp(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        page = root / "share/nas-portal-wizard/index.html"
        page.parent.mkdir(parents=True)
        page.write_text("setup wizard")
        stub, (port, api) = self.start_stub(), free_ports(2)
        site = appliance_site(setup_site(), port=port, auth_port=stub, backend_port=api, root=root)
        # The login of nas-setup-api in front of the stub that stands for its other routes.
        site += f"""
http://127.0.0.1:{api} {{
  @refused {{
    path /setup/api/login
    not header Authorization "Basic right-code"
  }}
  handle @refused {{
    header WWW-Authenticate "Basic realm=test"
    respond "refused" 401
  }}
  handle {{
    reverse_proxy 127.0.0.1:{stub}
  }}
}}
"""
        self.start_caddy(site, [port, api])

    def paths(self) -> list[str]:
        return [path for path, _headers in self.stub_requests if path != "/setup/api/login"]

    def test_nothing_of_setup_answers_without_the_code(self) -> None:
        forged = [("Remote-Groups", "nas_admin"), ("X-Authentik-Groups", "nas_admin")]
        for headers in ([], forged, [("Authorization", "Basic wrong-code")]):
            for path, method in (
                ("/setup/", "GET"),
                ("/setup/index.html", "GET"),
                ("/setup/api/first-start", "GET"),
                ("/setup/api/first-start/job", "GET"),
                ("/setup/api/first-start/run", "POST"),
                ("/setup/api/reboot", "POST"),
            ):
                with self.subTest(path=path, headers=headers):
                    response, body = self.fetch(path, method=method, headers=headers, body=b"x" * (method == "POST"))
                    self.assertEqual((response.status, body), (401, b"refused"))
                    self.assertEqual(response.getheader("WWW-Authenticate"), "Basic realm=test")
        self.assertEqual(self.paths(), [])

    def test_the_code_opens_the_wizard_and_reaches_the_api(self) -> None:
        response, body = self.fetch("/setup/", headers=[self.CODE])
        self.assertEqual((response.status, body), (200, b"setup wizard"))
        self.assertIsNotNone(response.getheader("Content-Security-Policy"))
        response, _body = self.fetch("/setup/api/first-start/run?x=1", method="POST", headers=[self.CODE], body=b"plan")
        self.assertEqual(response.status, 200)
        self.assertEqual(self.paths(), ["/setup/api/first-start/run?x=1"])
        # The API checks the code of each request itself.
        self.assertIn(self.CODE, self.stub_requests[-1][1])

    def test_a_body_is_limited(self) -> None:
        for size, status in ((128 * 1024, 200), (128 * 1024 + 1, 413)):
            response, _body = self.fetch(
                "/setup/api/first-start/run", method="POST", headers=[self.CODE], body=b"x" * size
            )
            self.assertEqual(response.status, status)

    def test_every_other_address_leads_to_the_wizard(self) -> None:
        for path in ("/", "/cockpit/", "/identity/if/user/", "/unlock/", "/outpost.goauthentik.io/callback"):
            with self.subTest(path=path):
                response, _body = self.fetch(path)
                self.assertEqual((response.status, response.getheader("Location")), (303, "/setup/"))
        self.assertEqual(self.stub_requests, [])


class LogTests(CaddyTestCase):
    def test_a_failed_request_leaves_no_credential_in_the_log(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        port, closed = free_ports(2)
        self.start_caddy(
            appliance_site(setup_site(), port=port, auth_port=closed, backend_port=closed, root=root), [port]
        )
        response, _body = self.fetch(
            "/setup/api/first-start/run?auth=synthetic-query",
            method="POST",
            headers=[
                ("Cookie", "authentik_proxy_1a2b3c4d=synthetic-session"),
                ("Authorization", "Basic synthetic-login"),
            ],
            body=b"synthetic-password",
        )
        self.assertEqual(response.status, 502)
        # Caddy writes the entry after the response.
        for _ in range(100):
            log = (root / "access.log").read_text()
            if "/setup/api/first-start/run" in log:
                break
            time.sleep(0.02)
        self.assertIn("/setup/api/first-start/run", log)
        self.assertNotIn("synthetic", log)
