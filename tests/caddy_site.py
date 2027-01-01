"""Run a Caddyfile of the appliance on loopback, with a stub in place of every upstream."""

from __future__ import annotations

import contextlib
import http.client
import http.server
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import textwrap
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CADDY_SELECT_NIX = ROOT / "modules/nas/config/caddy-select.nix"
HELPERS_NIX = ROOT / "modules/nas/internal/caddy-helpers.nix"
BASE_NIX = ROOT / "modules/nas/internal/base.nix"
SETUP_API_NIX = ROOT / "modules/nas/internal/setup-api-routes.nix"
POLICY_DIR = ROOT / "services/nas_policy"
IDENTITY_PATH = "/identity/"


def caddy_binary() -> str | None:
    configured = os.environ.get("CADDY_BIN")
    if configured and pathlib.Path(configured).is_file():
        return configured
    return shutil.which("caddy")


def proxy_policy() -> str:
    return (POLICY_DIR / "proxy-policy.caddy").read_text()


def nix_string(source: str, start_marker: str) -> str:
    """Return the dedented body of the Nix indented string opened after start_marker."""
    start = source.index("''\n", source.index(start_marker)) + 3
    match = re.compile(r"\n *'';").search(source, start)
    assert match is not None
    return textwrap.dedent(source[start : match.start()])


def appliance_site(body: str, *, port: int, auth_port: int, backend_port: int, root: pathlib.Path) -> str:
    """Fill the Nix values of a site of caddy-select.nix in with loopback stubs."""
    helpers = HELPERS_NIX.read_text()
    source = CADDY_SELECT_NIX.read_text()
    identity_headers = json.loads((POLICY_DIR / "identity-headers.json").read_text())
    forward_auth = nix_string(helpers, "caddyForwardAuth =")
    jwt_option = '${args.lib.optionalString cockpitJwt " X-Authentik-Jwt"}'
    csp = helpers.split('authentikCsp = "', 1)[1].split('";\n', 1)[0]
    csp = csp.replace('${args.lib.concatStringsSep " " cfg.identity.samlFormActionOrigins}', "").strip()
    routes = nix_string(helpers, "authentikRoutes =").replace(
        "${authentikProxy csrf}",
        nix_string(helpers, "authentikProxy =").replace("${csrf}", "header_up X-Authentik-Csrf {vars.authentik_csrf}"),
    )
    page = nix_string(helpers, "adminPage =").replace("${name}", "cockpit").replace("${directives}", "")
    refuse_closed = nix_string(helpers, "refuseClosed =").replace("${name}", "cockpit")
    page = page.replace("${refuseClosed name}", refuse_closed.replace("${args.lanManagementRuntime}", str(root)))
    page = page.replace("${upstream}", f"127.0.0.1:{backend_port}").replace("${proxy}", "")
    sign_in = nix_string(source, "signInMatcher =").replace("${path}", IDENTITY_PATH)
    log_format = nix_string(helpers, "caddyLogFormat =")
    log = nix_string(helpers, "caddyLog =").replace("${caddyLogFormat}", log_format)
    log = log.replace("${args.config.services.caddy.logDir}", str(root))
    options = nix_string(source, "caddyGlobalOptions =").replace("${caddyLog}", log)
    options = options.replace("admin ${caddyAdminAddress}", "admin off\n auto_https off")
    setup_api = SETUP_API_NIX.read_text()
    job_routes = nix_string(setup_api, "jobRoutes =").replace("${jobProxy}", nix_string(setup_api, "jobProxy ="))
    full_site_directives = re.compile(
        r"^ *\$\{args\.lib\.optionalString full ''\n.*?^ *''\}\n", re.MULTILINE | re.DOTALL
    )
    shared_sites = {
        name: full_site_directives.sub("", nix_string(helpers, f"{name} ="))
        for name in ("caddySiteHeaders", "authentikOutpostRoute")
    }
    policy_file = "${builtins.readFile ../../../services/nas_policy/proxy-policy.caddy}"
    substitutions = {
        "${setupApi.jobRoutes}": job_routes,
        "${setupApi.login}": nix_string(setup_api, "login ="),
        "${setupApi.submissionProxy}": nix_string(setup_api, "submissionProxy ="),
        '${(lib.findFirst (page: page.name == "cockpit") null appliancePages).handler}': page,
        "${caddyGlobalOptions}": options.replace(policy_file, proxy_policy()),
        "https://${siteHost}": f"http://127.0.0.1:{port}",
        "${caddySiteHeaders { }}": shared_sites["caddySiteHeaders"].replace("tls internal\n", ""),
        "${authentikOutpostRoute { }}": shared_sites["authentikOutpostRoute"],
        "${caddyForwardAuth { }}": forward_auth.replace(jwt_option, ""),
        "${caddyForwardAuth { inherit cockpitJwt; }}": forward_auth.replace(jwt_option, " X-Authentik-Jwt"),
        '${authentikRoutes { csrf = "header_up X-Authentik-Csrf {vars.authentik_csrf}"; }}': routes.replace(
            "${matcher}", f"path {IDENTITY_PATH}*"
        ),
        '${authentikRoutes { matcher = signInMatcher; csrf = "header_up X-Authentik-Csrf {vars.authentik_csrf}"; }}': (
            routes.replace("${matcher}", sign_in)
        ),
        "${authentikCookieHeaders}": nix_string(helpers, "authentikCookieHeaders ="),
        "${builtins.toJSON authentikCsp}": json.dumps(csp),
        "${cfg.identity.authentikPath}": IDENTITY_PATH,
        '${args.lib.removeSuffix "/" cfg.identity.authentikPath}': IDENTITY_PATH.rstrip("/"),
        '${args.lib.concatMapStringsSep "\\n" (header: "request_header -${header}") identityHeaders}': "\n".join(
            f"request_header -{header}" for header in identity_headers
        ),
        "${caddyLoopbackAddress}": "127.0.0.2",
        "${toString authentikPort}": str(auth_port),
        "${toString authentikOutpostPort}": str(auth_port),
        "${authentikOutpostPath}": "/outpost.goauthentik.io/auth/caddy",
        "${adminGroupPattern}": helpers.split('adminGroupPattern = "', 1)[1].split('";\n', 1)[0],
        "${identityAdminGroup}": BASE_NIX.read_text().split('identityAdminGroup = "', 1)[1].split('";', 1)[0],
        "${firstStartWizardStatic}": str(root),
        "${unlockPage}": str(root),
        "${lockedNotice}": str(root),
        "${builtins.toJSON wizardCsp}": "\"default-src 'none'\"",
        "root /run\n": f"root {root}\n",
        "unix//run/nas-setup-api/setup.sock": f"127.0.0.1:{backend_port}",
        "unix//run/nas-unlock/unlock.sock": f"127.0.0.1:{backend_port}",
    }
    for key, value in substitutions.items():
        body = body.replace(key, value)
    if "${" in body:
        raise AssertionError(f"unsubstituted Nix interpolation: {body[body.index('${') :][:80]}")
    return body


# The parts of the full site that an administrator uses, without its applications.
ADMINISTRATOR_SITE = """${caddyGlobalOptions}
https://${siteHost} {
  ${caddySiteHeaders { }}
  vars authentik_csrf {http.request.header.X-Authentik-Csrf}
  request_header -Remote-*
  request_header -X-Authentik-*
  ${authentikRoutes { csrf = "header_up X-Authentik-Csrf {vars.authentik_csrf}"; }}
  ${authentikOutpostRoute { }}
  ${(lib.findFirst (page: page.name == "cockpit") null appliancePages).handler}
  ${setupApi.jobRoutes}
}
"""


def free_ports(count: int) -> list[int]:
    with contextlib.ExitStack() as reservations:
        listeners = [reservations.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


class _Stub(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        signed_in = self.path.startswith("/outpost.goauthentik.io/auth/")
        self.server.requests.append((self.path, self.headers.items()))  # type: ignore[attr-defined]
        body = json.dumps({"path": self.path, "headers": self.headers.items()}).encode()
        self.send_response(200)
        if signed_in:
            self.send_header("X-Authentik-Jwt", "test-token")
            self.send_header("X-Authentik-Entitlements", "test-entitlement")
            self.send_header("X-Authentik-Username", "test-user")
            self.send_header("X-Authentik-Groups", self.headers.get("X-Test-Groups", "nas_admin"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_OPTIONS = do_TRACE = _answer

    def log_message(self, format: str, *args: object) -> None:
        pass


class _StubServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        """Caddy drops idle connections when it stops."""


class CaddyTestCase(unittest.TestCase):
    """Starts Caddy and an echo stub that stands for Authentik and every backend."""

    def start_stub(self) -> int:
        server = _StubServer(("127.0.0.1", 0), _Stub)
        self.stub_requests: list[tuple[str, list[tuple[str, str]]]] = []
        server.requests = self.stub_requests  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def start_caddy(self, config: str, ports: list[int]) -> pathlib.Path:
        """Run Caddy with config and return the file that holds its own log."""
        binary = caddy_binary()
        if binary is None:
            self.skipTest("caddy binary not available")
        self.port = ports[0]
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "Caddyfile").write_text(config)
        log_path = root / "caddy.log"
        log = self.enterContext(open(log_path, "w"))
        process = subprocess.Popen(
            [binary, "run", "--config", str(root / "Caddyfile"), "--adapter", "caddyfile"],
            env={**os.environ, "XDG_DATA_HOME": str(root), "XDG_CONFIG_HOME": str(root)},
            stdout=log,
            stderr=log,
        )

        def stop() -> None:
            process.terminate()
            process.wait(timeout=10)

        self.addCleanup(stop)
        for _ in range(250):
            if process.poll() is not None:
                self.fail(log_path.read_text())
            try:
                for port in ports:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        pass
                return log_path
            except OSError:
                time.sleep(0.02)
        self.fail("Caddy did not start")

    def fetch(
        self, path: str, *, method: str = "GET", headers: list[tuple[str, str]] | None = None, body: bytes = b""
    ) -> tuple[http.client.HTTPResponse, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest(method, path)
            for name, value in headers or []:
                connection.putheader(name, value)
            if body:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body or None)
            response = connection.getresponse()
            return response, response.read()
        finally:
            connection.close()
