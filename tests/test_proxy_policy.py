"""The shared Caddy rules and the generated routes, served by the real Caddy."""

from __future__ import annotations

import json

from tests.caddy_site import CaddyTestCase, free_ports, proxy_policy
from tests.v2_caddy_fixture import caddy_state
from tests.v2_cli import nas_v2_caddy

SESSION = "authentik_proxy_1a2b3c4d=signed.value"


class ProxyPolicyTests(CaddyTestCase):
    def serve(self, auth_mode: str) -> None:
        stub = self.start_stub()
        (port,) = free_ports(1)
        state = caddy_state(
            path="/demo",
            auth_mode=auth_mode,
            target={"type": "http", "host": "127.0.0.1", "port": stub},
            proxy={"requestHeaders": {"X-Real-IP": "{http.request.remote.host}"}},
        )
        self.start_caddy(
            "{\n admin off\n auto_https off\n}\n"
            + proxy_policy()
            + nas_v2_caddy.generate_caddyfile(state, authentik_upstream=f"127.0.0.1:{stub}")
            + f"http://127.0.0.1:{port} {{\n import nas_v2_managed_paths\n import nas_site_policy\n"
            + " handle /identity {\n redir * /identity/\n }\n"
            + f" handle /page/* {{\n reverse_proxy 127.0.0.1:{stub}\n }}\n}}\n",
            [port],
        )

    def seen(self, headers: list[tuple[str, str]], path: str = "/demo/x") -> list[tuple[str, str]]:
        """What the backend receives for a request with headers."""
        response, body = self.fetch(path, headers=headers)
        self.assertEqual(response.status, 200)
        return [(name.lower(), value) for name, value in json.loads(body)["headers"]]

    def test_probes_stop_at_the_edge_on_every_route(self) -> None:
        self.serve("public")
        cors = [("Origin", "https://example.test"), ("Access-Control-Request-Method", "POST")]
        for path in ("/demo", "/demo/x", "/page/x", "/identity", "/elsewhere"):
            for method, headers in (("TRACE", []), ("TRACK", []), ("OPTIONS", [("Max-Forwards", "0")])):
                with self.subTest(path=path, method=method):
                    response, body = self.fetch(path, method=method, headers=headers)
                    self.assertEqual((response.status, body), (405, b""))
        self.assertEqual(self.stub_requests, [])
        for path, method, headers, status in (
            ("/demo/x", "OPTIONS", cors, 200),
            ("/page/x", "OPTIONS", cors, 200),
            ("/identity", "OPTIONS", cors, 302),
            ("/demo/x", "GET", [], 200),
        ):
            with self.subTest(path=path, method=method):
                self.assertEqual(self.fetch(path, method=method, headers=headers)[0].status, status)

    def test_a_client_cannot_describe_the_original_request(self) -> None:
        self.serve("public")
        names = ("X-Original-URL", "X-Original-Method", "X-Forwarded-Prefix", "X-Forwarded-Port", "Forwarded")
        names += ("X-Rewrite-URL", "X_Rewrite_Url", "X_Forwarded_For", "x_real_ip", "Remote_User", "X_Authentik_Groups")
        forged = [(name, "forged") for name in names]
        for name in ("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "x-real-ip"):
            forged.append((name, "forged"))
        for path in ("/demo/x", "/page/x"):
            with self.subTest(path=path):
                seen = self.seen(forged, path)
                self.assertNotIn("forged", str(seen))
                self.assertIn(("x-forwarded-for", "127.0.0.1"), seen)
                self.assertIn(("x-forwarded-proto", "http"), seen)
        self.assertEqual([value for name, value in self.seen(forged) if name == "x-real-ip"], ["127.0.0.1"])

    def test_the_sign_in_session_stays_at_the_proxy(self) -> None:
        for mode in ("identity", "public", "upstream"):
            with self.subTest(mode=mode):
                self.serve(mode)
                for sent, kept in (
                    ([f"a=1; {SESSION}; b=2"], ["a=1; b=2"]),
                    ([f"{SESSION}; authentik_session=x; a=1"], ["a=1"]),
                    ([f"a=1; {SESSION}"], ["a=1"]),
                    ([f"a=1;{SESSION};b=2"], ["a=1;b=2"]),
                    ([SESSION], [""]),
                    ([SESSION, f"a=1; {SESSION}"], ["", "a=1"]),
                    (
                        ["my_authentik_x=1; a=authentik_b; authentik=2"],
                        ["my_authentik_x=1; a=authentik_b; authentik=2"],
                    ),
                ):
                    seen = self.seen([("Cookie", value) for value in sent])
                    self.assertEqual([value for name, value in seen if name == "cookie"], kept, sent)
                    if mode == "identity":
                        path, headers = self.stub_requests[-2]
                        self.assertTrue(path.startswith("/outpost.goauthentik.io/auth/"))
                        self.assertEqual([value for name, value in headers if name == "Cookie"], sent)
                self.doCleanups()
