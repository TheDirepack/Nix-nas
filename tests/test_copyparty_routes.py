"""The seeded routes of CopyParty, served by the real Caddy in front of a stub."""

from __future__ import annotations

import http.client
import itertools
import json
import os
import urllib.parse
from unittest import mock

from tests import v2_compile
from tests.caddy_site import POLICY_DIR, CaddyTestCase, free_ports, proxy_policy
from tests.go_binaries import binary
from tests.v2_cli import nas_v2_caddy

SOCKET = "/run/copyparty/http.sock"
CAPABILITIES = ("files", "webdav", "admin")
MEMBER = "application.copyparty.files|application.copyparty.webdav"


def volume_path(request_path: str) -> str:
    """The path below the root volume, read as CopyParty 1.20 reads it with rp-loc /shares."""
    nodes: list[str] = []
    for node in urllib.parse.unquote(request_path.partition("?")[0]).split("/"):
        if node == "..":
            nodes = nodes[:-1]
        elif node not in {"", "."}:
            nodes.append(node)
    path = "/".join(nodes)
    # It compares no separator, so /sharesXadmin is /shares/admin.
    return path[len("shares") + 1 :] if path.startswith("shares") else path


def spellings(*nodes: str) -> list[str]:
    forms = (
        lambda node: node,
        str.upper,
        lambda node: f"%{ord(node[0]):02x}{node[1:]}",
        lambda node: f"%25{ord(node[0]):02x}{node[1:]}",
    )
    separators = ("/", "//", "/./", "/x/../", "%2f", "%252f", "%5c")
    return [separator + separator.join(map(form, nodes)) for separator, form in itertools.product(separators, forms)]


class CopypartyRouteTests(CaddyTestCase):
    def setUp(self) -> None:
        stub = self.start_stub()
        routes = json.loads((POLICY_DIR / "copyparty-routes.json").read_text())
        for route in routes.values():
            route["target"] = {"type": "unix-http", "socket": SOCKET}
        effective = v2_compile.compile_document(
            {
                "schemaVersion": 3,
                "services": {
                    "copyparty": {
                        "name": "CopyParty",
                        "workload": {"kind": "daemon"},
                        "runtime": {"type": "systemd", "unit": "copyparty.service"},
                        "authorization": {"capabilities": [{"id": name, "title": name} for name in CAPABILITIES]},
                        "routes": routes,
                    }
                },
            }
        )
        with mock.patch.dict(os.environ, {"NAS_V2_GO_BIN": str(binary("nas-v2"))}):
            generated = nas_v2_caddy.generate_caddyfile(effective, authentik_upstream=f"127.0.0.1:{stub}")
        (port,) = free_ports(1)
        self.start_caddy(
            "{\n admin off\n}\n"
            + proxy_policy()
            + generated.replace(f"unix/{SOCKET}", f"127.0.0.1:{stub}")
            + f"http://127.0.0.1:{port} {{\n import nas_site_policy\n import nas_v2_managed_paths\n"
            + " handle {\n  respond 404\n }\n}\n",
            [port],
        )

    def request(
        self, path: str, *headers: tuple[str, str], method: str = "GET", groups: str = MEMBER
    ) -> tuple[http.client.HTTPResponse, bool, tuple[str, dict[str, str]] | None]:
        """Return the response, whether Authentik was asked, and what reached CopyParty."""
        self.stub_requests.clear()
        response, _body = self.fetch(path, method=method, headers=[("X-Test-Groups", groups), *headers])
        backend = [request for request in self.stub_requests if not request[0].startswith("/outpost.")]
        self.assertLessEqual(len(backend), 1)
        asked = len(self.stub_requests) > len(backend)
        return response, asked, (backend[0][0], dict(backend[0][1])) if backend else None

    def test_each_address_needs_its_capability_and_reaches_its_volume(self) -> None:
        for path, capability, volume in (
            ("/shares", "files", "/shares"),
            ("/shares/?ls", "files", "/shares/?ls"),
            ("/shares/users/a%20b/x%3Fy?raw=%26", "files", "/shares/users/a%20b/x%3Fy?raw=%26"),
            ("/shares/admin/copyparty-config/", "admin", "/shares/admin/copyparty-config/"),
            ("/shares/dav", "webdav", "/shares/"),
            ("/shares/dav/users/a%20b/x%3Fy?raw=%26", "webdav", "/shares/users/a%20b/x%3Fy?raw=%26"),
            ("/shares/dav/admin/", "admin", "/shares/admin/"),
        ):
            for name in CAPABILITIES:
                with self.subTest(path=path, capability=name):
                    response, asked, reached = self.request(path, groups=f"application.copyparty.{name}")
                    self.assertTrue(asked)
                    self.assertEqual(response.status, 200 if name == capability else 403)
                    self.assertEqual(reached and reached[0], volume if name == capability else None)
                    if reached:
                        self.assertEqual(reached[1]["Remote-User"], "test-user")

    def test_only_a_browser_gets_the_missing_slash(self) -> None:
        page = ("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
        response, asked, reached = self.request("/shares/dav", page, groups="application.copyparty.webdav")
        self.assertEqual((response.status, response.getheader("Location")), (308, "/shares/dav/"))
        self.assertFalse(asked or reached)
        for path, headers, method in (
            ("/shares/dav", (), "GET"),
            ("/shares/dav", (("Accept", "*/*"),), "GET"),
            ("/shares/dav", (page,), "PROPFIND"),
            ("/shares/dav?ls", (page,), "GET"),
            ("/shares/dav/", (page,), "GET"),
        ):
            with self.subTest(path=path, headers=headers, method=method):
                response, _asked, reached = self.request(
                    path, *headers, method=method, groups="application.copyparty.webdav"
                )
                self.assertNotEqual(response.status, 308)
                self.assertTrue(reached or method == "PROPFIND")

    def test_no_spelling_reaches_a_volume_without_its_check(self) -> None:
        inside = [
            *spellings("shares", "admin", "x"),
            *spellings("shares", "dav", "admin", "x"),
            *spellings("shares", "dav", "shares", "admin", "x"),
            *spellings("shares", "dav", "sharesXadmin", "x"),
            *spellings("shares", "dav", "dav", "..", "admin", "x"),
            *spellings("shares", "users", "..", "admin", "x"),
            *spellings("shares", "s", "..", "admin", "x"),
            *spellings("shares", "s", "key", "..", "..", "tftp", "x"),
            *spellings("shares", ".cpr", "..", "users", "alice", "x"),
            *spellings("sharesXadmin", "x"),
        ]
        reached_any = False
        for path in inside:
            with self.subTest(path=path):
                _response, asked, reached = self.request(path)
                if reached is None:
                    continue
                reached_any = True
                volume = volume_path(reached[0])
                self.assertNotEqual(volume.partition("/")[0], "admin")
                if not asked:
                    # CopyParty finds no volume under a spelling with capital letters.
                    self.assertRegex(volume, r"^(SHARES/)?(s|S|\.cpr|\.CPR)(/|$)")
        self.assertTrue(reached_any)

    def test_a_share_link_needs_no_sign_in_and_believes_no_identity(self) -> None:
        forged = [
            ("Remote-User", "nasadmin"),
            ("remote-groups", "nas_admin"),
            ("Remote_User", "nasadmin"),
            ("X-Authentik-Username", "nasadmin"),
            ("X-Forwarded-For", "192.0.2.1"),
            ("Cookie", "authentik_proxy_1a=session; cppwd=share-password"),
        ]
        for path in ("/shares/s/key/file.txt", "/shares/.cpr/w/browser.css"):
            with self.subTest(path=path):
                response, asked, reached = self.request(path, *forged)
                self.assertEqual((response.status, asked), (200, False))
                assert reached is not None
                self.assertEqual(reached[0], path)
                names = {name.lower().replace("_", "-") for name in reached[1]}
                self.assertFalse([name for name in names if name.startswith(("remote-", "x-authentik-"))])
                self.assertEqual(reached[1]["X-Forwarded-For"], "127.0.0.1")
                self.assertEqual(reached[1]["Cookie"], "cppwd=share-password")

    def test_a_webdav_move_names_a_target_that_copyparty_knows(self) -> None:
        for sent, received in (
            ("https://nas.local/shares/dav/users/a/x%20y", "https://nas.local/shares/users/a/x%20y"),
            ("/shares/dav/users/a", "/shares/users/a"),
            ("https://nas.local/shares/users/a", "https://nas.local/shares/users/a"),
            ("https://nas.local/shares/davx/shares/dav/a", "https://nas.local/shares/davx/shares/dav/a"),
        ):
            with self.subTest(sent=sent):
                _response, _asked, reached = self.request("/shares/dav/users/a/x", ("Destination", sent))
                assert reached is not None
                self.assertEqual(reached[1]["Destination"], received)
