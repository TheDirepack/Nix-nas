from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_v2_activation as activation  # noqa: E402
import nas_v2_caddy as caddy  # noqa: E402
import nas_v2_spec as v2  # noqa: E402


class ManagedServicesV2CaddyTests(unittest.TestCase):
    def test_nix_and_python_share_the_identity_header_registry(self):
        import json

        registry = ROOT / "services/nas_policy/identity-headers.json"
        self.assertTrue(registry.is_file())
        self.assertEqual(tuple(json.loads(registry.read_text())), caddy.IDENTITY_HEADERS)
        helper = (ROOT / "modules/nas/internal/caddy-helpers.nix").read_text()
        self.assertIn("builtins.readFile ../../../services/nas_policy/identity-headers.json", helper)
        self.assertIn("request_header -${header}", helper)

    def test_activation_identifiers_are_collision_free_and_bindable(self):
        import socket
        import tempfile

        pairs = [("a", "b-c"), ("a-b", "c"), ("a" * 64, "b" * 64)]
        self.assertEqual(len({activation.socket_unit(*pair) for pair in pairs}), len(pairs))
        self.assertEqual(len({activation.socket_path(*pair) for pair in pairs}), len(pairs))
        # CI's TMPDIR can exceed sockaddr_un even when the production path fits.
        with tempfile.TemporaryDirectory(dir="/tmp") as raw:
            for pair in pairs:
                name = activation.socket_path(*pair).name
                self.assertLessEqual(len(str(activation.socket_path(*pair)).encode()), 107)
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.bind(str(pathlib.Path(raw) / name))

    def test_static_identity_header_rejection_is_case_insensitive(self):
        for header in caddy.IDENTITY_HEADERS:
            for name in (header.lower(), header.upper(), header.swapcase()):
                service = self.base_service()
                service["routes"] = {
                    "web": {
                        "target": {"type": "http", "port": 8080},
                        "exposure": {"type": "path", "paths": ["/demo/"]},
                        "auth": {"mode": "public"},
                        "proxy": {"requestHeaders": {name: "forged"}},
                    }
                }
                with self.subTest(name=name), self.assertRaises(caddy.CaddyProjectionError):
                    caddy.generate_caddyfile(self.compile(service))

    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = v2.load_schema(SCHEMA)

    def compile(self, service: dict) -> dict:
        return v2.compile_document({"schemaVersion": 3, "services": {"demo": service}}, self.schema)

    def base_service(self) -> dict:
        return {
            "name": "Demo",
            "workload": {"kind": "daemon", "activation": "persistent"},
            "runtime": {"type": "systemd", "unit": "demo.service"},
        }

    def test_identity_route_authorizes_in_caddy_before_proxy(self):
        service = self.base_service()
        service["authorization"] = {"capabilities": [{"id": "admin", "title": "Administration"}]}
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "identity", "capability": "admin"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        self.assertIn("request_header -X-Authentik-Username", rendered)
        self.assertIn("forward_auth 127.0.0.1:1022", rendered)
        self.assertIn('uri "/outpost.goauthentik.io/auth/caddy"', rendered)
        self.assertIn("X-Original-URL {http.request.scheme}://{http.request.hostport}{http.request.orig_uri}", rendered)
        self.assertIn("header_up X-Forwarded-Host {http.request.hostport}", rendered)
        self.assertNotIn("X-Original-URL {http.request.scheme}://{http.request.host}{http.request.uri}", rendered)
        self.assertIn("header_up X-Forwarded-Uri {uri}", rendered)
        self.assertIn("not header_regexp X-Authentik-Groups", rendered)
        self.assertIn("application[.]demo[.]admin", rendered)
        self.assertNotIn(r"application\\.demo", rendered)
        self.assertIn("respond @v2_demo_web_missing_capability 403", rendered)
        self.assertLess(rendered.index("forward_auth 127.0.0.1:1022"), rendered.index("reverse_proxy 127.0.0.1:8080"))
        self.assertLess(rendered.index("missing_capability"), rendered.index("reverse_proxy 127.0.0.1:8080"))
        self.assertNotIn("nas-feature-control", rendered)
        self.assertNotIn("/authorize?", rendered)

    def test_authentik_listener_configuration_uses_scalar_addresses(self):
        config = (ROOT / "modules/nas/config/application-services.nix").read_text(encoding="utf-8")
        self.assertIn('http = "127.0.0.1:${toString authentikPort}";', config)
        self.assertIn('https = "";', config)
        self.assertNotIn('http = [ "127.0.0.1:${toString authentikPort}" ];', config)

    def test_standalone_authentik_outpost_uses_explicit_proxy_package(self):
        config = (ROOT / "modules/nas/config/application-services.nix").read_text(encoding="utf-8")
        self.assertIn("systemd.services.nas-authentik-proxy-outpost", config)
        self.assertIn("${pkgs.authentik-outposts.proxy}/bin/proxy", config)
        self.assertIn(
            'AUTHENTIK_HOST = "http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}";',
            config,
        )
        self.assertIn(
            'AUTHENTIK_HOST_BROWSER = "https://${cfg.identity.publicHost}${cfg.identity.authentikPath}";', config
        )
        self.assertIn('AUTHENTIK_LISTEN__HTTP = "127.0.0.1:${toString authentikOutpostPort}";', config)
        # The token is read from a root-prepared file by the unprivileged
        # proxy; it must never appear in an argument vector.
        self.assertNotIn('AUTHENTIK_TOKEN="$outpost_token"', config)
        self.assertNotIn("runuser --user authentik", config)
        self.assertNotIn('-H "Authorization: Bearer', config)
        self.assertIn('ExecStartPre = "+${authentikOutpostPrepare}";', config)
        self.assertIn('EnvironmentFile = "-${authentikOutpostCredentialDir}/environment";', config)
        self.assertIn('ExecStart = "${pkgs.authentik-outposts.proxy}/bin/proxy";', config)
        self.assertIn(
            "${pkgs.coreutils}/bin/install -d -m 0700 -o root -g root ${authentikOutpostCredentialDir}", config
        )
        self.assertIn('after = [ "authentik.service" "nas-identity-bootstrap.service" ];', config)

    def test_bootstrap_waits_for_authentik_default_flows_before_reconciling(self):
        services = (ROOT / "modules/nas/config/systemd-services.nix").read_text(encoding="utf-8")
        applications = (ROOT / "modules/nas/config/application-services.nix").read_text(encoding="utf-8")
        self.assertIn('ExecStartPost = pkgs.writeShellScript "authentik-ready"', applications)
        self.assertIn('after = [ "authentik.service" ];', services)

    def test_bootstrap_authentik_services_are_directly_enabled(self):
        services = (ROOT / "modules/nas/config/systemd-services.nix").read_text(encoding="utf-8")
        for unit in ("authentik-migrate", "authentik-worker", "authentik"):
            with self.subTest(unit=unit):
                stanza = services.split(f"    {unit} = {{", 1)[1].split("\n    };", 1)[0]
                self.assertIn('wantedBy = lib.mkOverride 90 [ "multi-user.target" ];', stanza)

    def test_runtime_selector_starts_identity_stack_after_creating_runtime_files(self):
        applications = (ROOT / "modules/nas/config/application-services.nix").read_text(encoding="utf-8")
        selector = applications.split("config.systemd.services.nas-bootstrap-runtime-select = {", 1)[1].split(
            "config.systemd.services.nas-bootstrap-authentik-secrets = {", 1
        )[0]
        for unit in ("authentik-migrate.service", "authentik-worker.service", "authentik.service"):
            self.assertIn(f'"{unit}"', selector)
        self.assertIn("/var/lib/nas-setup/local-administrator.json", selector)
        self.assertIn('-o "$secret_owner" -g users "$target/nas-secrets"', selector)

    def test_v2_blueprint_root_preserves_native_nested_blueprints(self):
        blueprint = (ROOT / "modules/nas/config/managed-services-authentik-blueprint.nix").read_text(encoding="utf-8")
        self.assertIn("cp -a --no-preserve=ownership,mode", blueprint)
        self.assertIn("nas-authentik-blueprints.service", blueprint)
        self.assertIn(
            'before = [ "authentik-migrate.service" "authentik-worker.service" "authentik.service" ];',
            blueprint,
        )

    def test_blueprint_population_can_create_the_selected_runtime_directory(self):
        blueprint = (ROOT / "modules/nas/config/managed-services-authentik-blueprint.nix").read_text(encoding="utf-8")
        population_unit = blueprint.split("systemd.services.nas-authentik-blueprints = {", 1)[1].split(
            "systemd.services.authentik-migrate = {", 1
        )[0]
        self.assertIn("install -d -m 0750 -o authentik -g authentik", blueprint)
        self.assertIn("ExecStart = populateNativeBlueprints;", population_unit)
        self.assertNotIn("ReadWritePaths", population_unit)

    def test_authentik_login_flow_routes_rewrite_to_the_prefixed_ui(self):
        for relative_path in (
            "modules/nas/config/caddy-bootstrap.nix",
            "modules/nas/config/reverse-proxy.nix",
        ):
            with self.subTest(path=relative_path):
                config = (ROOT / relative_path).read_text(encoding="utf-8")
                self.assertIn("@authentikFlows path /flows/*", config)
                flow_start = config.index("handle @authentikFlows {")
                flow_end = (
                    config.index("\n      }", flow_start)
                    if "reverse-proxy" in relative_path
                    else config.index("\n  }", flow_start)
                )
                flow_handler = config[flow_start:flow_end]
                self.assertIn("uri replace /flows ${cfg.identity.authentikPath}flows", flow_handler)
                self.assertIn("reverse_proxy 127.0.0.1:${toString authentikPort}", flow_handler)
                self.assertNotIn("${caddyForwardAuth}", flow_handler)

    def test_managed_routes_forward_authenticate_through_the_proxy_outpost(self):
        config = (ROOT / "modules/nas/config/managed-services.nix").read_text(encoding="utf-8")
        self.assertIn(
            'NAS_V2_AUTHENTIK_UPSTREAM = "127.0.0.1:${toString authentikOutpostPort}";',
            config,
        )
        self.assertNotIn(
            'NAS_V2_AUTHENTIK_UPSTREAM = "127.0.0.1:${toString nasInternal.authentikPort}";',
            config,
        )
        self.assertNotIn("NAS_V2_AUTHENTIK_PUBLIC_HOST", config)

    def test_forward_auth_sends_forwarded_trio_and_does_not_rewrite_locations(self):
        helpers = (ROOT / "modules/nas/internal/caddy-helpers.nix").read_text(encoding="utf-8")
        self.assertIn("header_up X-Forwarded-Proto {scheme}", helpers)
        self.assertIn("header_up X-Forwarded-Host {http.request.hostport}", helpers)
        self.assertIn("header_up X-Forwarded-Uri {uri}", helpers)
        self.assertIn("X-Original-URL", helpers)
        self.assertNotIn("header_down Location", helpers)

        service = self.base_service()
        service["authorization"] = {"capabilities": [{"id": "admin", "title": "Administration"}]}
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "identity", "capability": "admin"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        self.assertIn("forward_auth 127.0.0.1:1022", rendered)
        self.assertIn("header_up X-Forwarded-Uri {uri}", rendered)
        self.assertNotIn("header_down Location", rendered)

    def test_bootstrap_reconciles_the_portal_before_starting_the_outpost(self):
        options = (ROOT / "modules/nas/options/core.nix").read_text(encoding="utf-8")
        services = (ROOT / "modules/nas/config/systemd-services.nix").read_text(encoding="utf-8")
        applications = (ROOT / "modules/nas/config/application-services.nix").read_text(encoding="utf-8")
        account_tools = (ROOT / "modules/nas/internal/account-tools.nix").read_text(encoding="utf-8")
        vm = (ROOT / "tests/nixos/qemu-installed.nix").read_text(encoding="utf-8")

        self.assertIn("publicHost = lib.mkOption", options)
        self.assertIn('default = "${config.networking.hostName}.local";', options)
        self.assertIn('nas.identity.publicHost = lib.mkForce "nas-test.local:8443";', vm)
        self.assertIn("nas-identity-bootstrap = {", services)
        self.assertIn('requires = [ "authentik.service" ];', services)
        self.assertIn('wantedBy = [ "authentik.service" ];', services)
        self.assertNotIn(
            'wantedBy = [ "multi-user.target" ];', services[services.index("nas-identity-bootstrap = {") :]
        )
        self.assertIn("NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE = authentikRuntimeApiTokenFile;", services)
        self.assertIn("NAS_PUBLIC_HOST = cfg.identity.publicHost;", services)
        self.assertIn("--action identity-bootstrap --class identity --class runtime", services)
        self.assertIn('[[ "$rc" -eq 0 || "$rc" -eq 75 ]] && exit 0', services)
        self.assertNotIn("while [[ ! -e /var/lib/nas-setup/state.json ]]", services)
        self.assertIn('Restart = "on-failure";', services)
        self.assertEqual(
            3,
            account_tools.count("export NAS_PUBLIC_HOST=${lib.escapeShellArg cfg.identity.publicHost}"),
        )
        self.assertIn(
            'ExecStartPost = "${pkgs.systemd}/bin/systemctl start --no-block nas-authentik-proxy-outpost.service";',
            services,
        )
        self.assertIn("\"''${NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE:-", account_tools)
        self.assertIn('"authentik.service" "nas-identity-bootstrap.service"', applications)
        self.assertIn('after = [ "authentik.service" "nas-identity-bootstrap.service" ];', applications)

    def test_public_and_upstream_routes_do_not_call_authentik(self):
        for mode in ("public", "upstream"):
            with self.subTest(mode=mode):
                service = self.base_service()
                service["routes"] = {
                    "web": {
                        "target": {"type": "http", "port": 8080},
                        "exposure": {"type": "path", "paths": ["/demo/"]},
                        "auth": {"mode": mode},
                    }
                }
                rendered = caddy.generate_caddyfile(self.compile(service))
                self.assertNotIn("forward_auth 127.0.0.1:1022", rendered)
                self.assertNotIn("copy_headers", rendered)
                self.assertIn("reverse_proxy 127.0.0.1:8080", rendered)

    def test_public_routes_strip_all_identity_headers(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "public"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        for header in caddy.IDENTITY_HEADERS:
            with self.subTest(header=header):
                self.assertIn(f"request_header -{header}", rendered)
        self.assertLess(rendered.index("request_header -Remote-User"), rendered.index("reverse_proxy"))
        self.assertNotIn("Remote-User {http.request.header", rendered)

    def test_upstream_routes_strip_all_identity_headers(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "upstream"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        for header in caddy.IDENTITY_HEADERS:
            with self.subTest(header=header):
                self.assertIn(f"request_header -{header}", rendered)
        self.assertNotIn("forward_auth", rendered)

    def test_identity_route_strips_full_corpus(self):
        service = self.base_service()
        service["authorization"] = {"capabilities": [{"id": "admin", "title": "Administration"}]}
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "identity", "capability": "admin"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        expected_headers = (
            "Remote-User",
            "Remote-Groups",
            "Remote-Name",
            "Remote-Email",
            "Remote-UID",
            "Remote-Role",
            "X-Authentik-Username",
            "X-Authentik-Groups",
            "X-Authentik-Name",
            "X-Authentik-Email",
            "X-Authentik-Uid",
            "X-Authentik-Jwt",
            "X-Authentik-Entitlements",
            "X-Authentik-Meta-Outpost",
            "X-Authentik-Meta-App",
            "X-Authentik-Meta-Provider",
            "X-Authentik-Meta-User",
            "X-Authentik-Meta-Is-Superuser",
            "X-Authentik-Role",
        )
        for header in expected_headers:
            with self.subTest(header=header):
                self.assertIn(f"request_header -{header}", rendered)
        self.assertEqual(
            set(caddy.IDENTITY_HEADERS), set(expected_headers) | {"X-Authentik-Meta-Jwks", "X-Authentik-Meta-Version"}
        )
        self.assertEqual(
            caddy.TRUSTED_IDENTITY_HEADERS,
            frozenset(expected_headers) | {"X-Authentik-Meta-Jwks", "X-Authentik-Meta-Version"},
        )
        self.assertLess(rendered.index("request_header -Remote-User"), rendered.index("forward_auth"))

    def test_activation_socket_path_is_derived_from_validated_ids(self):
        self.assertEqual(str(activation.socket_path("demo", "web")), "/run/nas-control/activate/demo-web.sock")
        for service_id, route_id in (("../demo", "web"), ("demo", "web\nroute"), ("demo", "web/route")):
            with self.subTest(service_id=service_id, route_id=route_id):
                with self.assertRaises(activation.ActivationProjectionError):
                    activation.socket_path(service_id, route_id)

    def test_on_demand_route_authorizes_before_native_socket_activation(self):
        service = self.base_service()
        service["workload"] = {"kind": "daemon", "activation": "on-demand", "idleSeconds": 60}
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "identity"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        capability_position = rendered.index("missing_capability")
        proxy = "reverse_proxy unix//run/nas-control/activate/demo-web.sock"
        proxy_position = rendered.index(proxy)
        self.assertLess(capability_position, proxy_position)
        self.assertNotIn("/wake?", rendered)
        self.assertNotIn("reverse_proxy 127.0.0.1:8080", rendered)
        self.assertNotIn("Remote-User {http.request.header.Remote-User}", rendered)

    def test_on_demand_upstream_auth_fails_closed(self):
        service = self.base_service()
        service["workload"] = {"kind": "daemon", "activation": "on-demand", "idleSeconds": 60}
        service["routes"] = {
            "api": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/api/"]},
                "auth": {"mode": "upstream"},
            }
        }
        with self.assertRaisesRegex(caddy.CaddyProjectionError, "native socket activation"):
            caddy.generate_caddyfile(self.compile(service))

    def test_disabled_service_has_no_route(self):
        service = self.base_service()
        service["enabled"] = False
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "public"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        self.assertNotIn("/demo/", rendered)
        self.assertNotIn("reverse_proxy", rendered)

    def test_hostname_route_cannot_duplicate_appliance_site(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "hostname", "hostnames": ["nas.local"]},
                "auth": {"mode": "public"},
            }
        }
        with self.assertRaisesRegex(caddy.CaddyProjectionError, "collides"):
            caddy.generate_caddyfile(self.compile(service), lan_host="nas.local")

    def test_compiled_hostname_routes_share_one_site_block_per_hostname(self):
        def route(route_id: str, path: str, port: int, hostname: str) -> dict:
            return {
                "service": "demo",
                "route": route_id,
                "authMode": "public",
                "requiredCapability": None,
                "onDemandWake": False,
                "exposure": {"type": "hostname", "hostnames": [hostname], "path": path},
                "target": {"type": "http", "host": "127.0.0.1", "port": port},
                "proxy": {
                    "requestHeaders": {},
                    "removeRequestHeaders": [],
                    "responseHeaders": {},
                    "trustedIdentityHeaders": [],
                    "requireHeaders": {},
                    "stripPrefix": None,
                },
            }

        # The compiler currently rejects duplicate hostnames (case-insensitively),
        # but the renderer is also fed persisted/hand-built effective state; it
        # must not emit an address twice, which Caddy rejects as a duplicate site
        # definition. Caddy matches hostnames case-insensitively.
        effective = {
            "schemaVersion": 3,
            "services": {"demo": {"enabled": True}},
            "derived": {
                "routes": [
                    route("root", "/", 8080, "app.example.com"),
                    route("admin", "/admin/", 8081, "App.example.com"),
                ]
            },
        }
        rendered = caddy.generate_caddyfile(effective)
        self.assertEqual(rendered.count("https://App.example.com {"), 1)
        self.assertEqual(rendered.count("https://app.example.com {"), 0)
        self.assertEqual(rendered.count("tls internal"), 1)
        site = rendered.split("https://App.example.com {", 1)[1]
        self.assertIn("reverse_proxy 127.0.0.1:8080", site)
        self.assertIn("reverse_proxy 127.0.0.1:8081", site)
        self.assertLess(site.index("reverse_proxy 127.0.0.1:8081"), site.index("reverse_proxy 127.0.0.1:8080"))

    def test_one_route_with_two_hostnames_emits_two_site_blocks(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {
                    "type": "hostname",
                    "hostnames": ["one.example.com", "two.example.com"],
                    "path": "/",
                },
                "auth": {"mode": "public"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        self.assertEqual(rendered.count("https://one.example.com {"), 1)
        self.assertEqual(rendered.count("https://two.example.com {"), 1)

    def test_identity_hostname_site_serves_the_authentik_outpost_before_routes(self):
        service = self.base_service()
        service["authorization"] = {"capabilities": [{"id": "admin", "title": "Administration"}]}
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "hostname", "hostnames": ["app.example.com"], "path": "/"},
                "auth": {"mode": "identity", "capability": "admin"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service), authentik_upstream="127.0.0.1:1022")
        site = rendered.split("https://app.example.com {", 1)[1]
        self.assertIn('@authentik_outpost path "/outpost.goauthentik.io/*"', site)
        self.assertIn("reverse_proxy 127.0.0.1:1022 {", site)
        self.assertLess(site.index("@authentik_outpost"), site.index("forward_auth"))
        self.assertLess(site.index("reverse_proxy 127.0.0.1:1022"), site.index("reverse_proxy 127.0.0.1:8080"))

    def test_public_hostname_site_does_not_expose_the_authentik_outpost(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "hostname", "hostnames": ["app.example.com"], "path": "/"},
                "auth": {"mode": "public"},
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        self.assertNotIn("/outpost.goauthentik.io", rendered)

    def test_unix_target_and_proxy_headers(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "unix-http", "socket": "/run/demo/http.sock"},
                "exposure": {"type": "path", "paths": ["/demo"]},
                "auth": {"mode": "public"},
                "proxy": {
                    "stripPrefix": "/demo",
                    "requestHeaders": {"X-Forwarded-Prefix": "/demo"},
                    "removeRequestHeaders": ["X-Untrusted"],
                    "responseHeaders": {"X-Frame-Options": "SAMEORIGIN"},
                    "requireHeaders": {"Origin": "https://nas.local"},
                },
            }
        }
        rendered = caddy.generate_caddyfile(self.compile(service))
        self.assertIn('not header Origin "https://nas.local"', rendered)
        self.assertIn("request_header -X-Untrusted", rendered)
        self.assertIn('request_header X-Forwarded-Prefix "/demo"', rendered)
        self.assertIn('uri strip_prefix "/demo"', rendered)
        self.assertIn("reverse_proxy unix//run/demo/http.sock", rendered)
        self.assertIn('header_down X-Frame-Options "SAMEORIGIN"', rendered)

    def test_syncthing_route_uses_the_loopback_upstream_host(self):
        seed = (ROOT / "modules/nas/config/managed-services-seed-v2.nix").read_text(encoding="utf-8")
        syncthing = seed.split('routes.web = (pathRoute [ "/syncthing" ]', 1)[1].split("};", 1)[0]
        self.assertIn('requestHeaders.Host = "127.0.0.1:${toString syncthingGuiPort}";', syncthing)

    def test_static_request_headers_cannot_forge_trusted_identity(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "identity"},
                "proxy": {"requestHeaders": {"Remote-User": "admin"}},
            }
        }
        with self.assertRaisesRegex(caddy.CaddyProjectionError, "trusted identity"):
            caddy.generate_caddyfile(self.compile(service))

    def test_trusted_identity_header_projection_requires_identity_auth(self):
        service = self.base_service()
        service["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/demo/"]},
                "auth": {"mode": "public"},
                "proxy": {"trustedIdentityHeaders": ["Remote-User"]},
            }
        }
        with self.assertRaisesRegex(caddy.CaddyProjectionError, "requires identity"):
            caddy.generate_caddyfile(self.compile(service))

    def test_reserved_authentik_outpost_path_cannot_be_shadowed_by_a_service_route(self):
        effective = self.compile(self.base_service())
        # Bypass desired-state validation to prove the renderer is a second,
        # independent boundary against shadowing the Authentik outpost route.
        effective["derived"]["routes"] = [
            {
                "service": "demo",
                "route": "web",
                "authMode": "public",
                "requiredCapability": None,
                "onDemandWake": False,
                "target": {"type": "http", "host": "127.0.0.1", "port": 8080},
                "exposure": {"type": "path", "paths": ["/outpost.goauthentik.io/"]},
                "proxy": {
                    "requestHeaders": {},
                    "removeRequestHeaders": [],
                    "responseHeaders": {},
                    "trustedIdentityHeaders": [],
                    "requireHeaders": {},
                },
                "portal": {"visible": False, "order": 0},
            }
        ]
        with self.assertRaisesRegex(caddy.CaddyProjectionError, "reserved Authentik outpost prefix"):
            caddy.generate_caddyfile(effective)
        for path in ("/outpost.goauthentik.io", "/outpost.goauthentik.io/auth/caddy"):
            with self.subTest(path=path):
                with self.assertRaisesRegex(caddy.CaddyProjectionError, "reserved Authentik outpost prefix"):
                    caddy._path_patterns(path)

    def test_trailing_slash_route_also_matches_its_bare_path(self):
        parent = self.base_service()
        parent["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/app/"]},
                "auth": {"mode": "public"},
            }
        }
        child = self.base_service()
        child["routes"] = {
            "admin": {
                "target": {"type": "http", "port": 8081},
                "exposure": {"type": "path", "paths": ["/app/admin/"]},
                "auth": {"mode": "identity", "capability": "admin"},
            }
        }
        child["authorization"] = {"capabilities": [{"id": "admin", "title": "Admin"}]}
        rendered = caddy.generate_caddyfile(
            v2.compile_document({"schemaVersion": 3, "services": {"a": parent, "b": child}}, self.schema)
        )
        # Without the bare path, /app/admin would match the public parent's
        # /app/* and bypass the protected child matcher.
        self.assertIn('path "/app/admin/" "/app/admin" "/app/admin/*"', rendered)
        self.assertLess(rendered.index('"/app/admin"'), rendered.index('"/app/*"'))

    def test_parent_child_routes_render_longest_first(self):
        def svc(sid: str, path: str) -> dict:
            return {
                "name": sid,
                "workload": {"kind": "daemon"},
                "runtime": {"type": "systemd", "unit": f"{sid}.service"},
                "routes": {
                    "web": {
                        "target": {"type": "http", "port": 8080},
                        "exposure": {"type": "path", "paths": [path]},
                        "auth": {"mode": "public"},
                    }
                },
            }

        doc = v2.compile_document(
            {
                "schemaVersion": 3,
                "services": {
                    "a": svc("a", "/shares"),
                    "b": svc("b", "/shares/admin"),
                    "c": svc("c", "/vault"),
                    "d": svc("d", "/vault/admin"),
                    "e": svc("e", "/metrics/"),
                    "f": svc("f", "/metrics/api"),
                    "g": svc("g", "/metrics/admin"),
                },
            },
            self.schema,
        )
        rendered = caddy.generate_caddyfile(doc)
        self.assertLess(rendered.index("/shares/admin"), rendered.index('"/shares"'))
        self.assertLess(rendered.index("/vault/admin"), rendered.index('"/vault"'))
        pos_admin = rendered.index("/metrics/admin")
        pos_api = rendered.index("/metrics/api")
        pos_root = rendered.index('path "/metrics/"')
        if pos_root == -1:
            pos_root = rendered.index('"/metrics/*"')
        self.assertLess(pos_admin, pos_root)
        self.assertLess(pos_api, pos_root)

    def test_real_seed_overlapping_routes_compile_and_render(self):
        copyparty_files = {
            "name": "CopyParty",
            "workload": {"kind": "daemon"},
            "runtime": {"type": "systemd", "unit": "copyparty.service"},
            "authorization": {"capabilities": [{"id": "files", "title": "Files"}, {"id": "admin", "title": "Admin"}]},
            "routes": {
                "files": {
                    "target": {"type": "http", "port": 8000},
                    "exposure": {"type": "path", "paths": ["/shares"]},
                    "auth": {"mode": "identity", "capability": "files"},
                },
                "admin": {
                    "target": {"type": "http", "port": 8000},
                    "exposure": {"type": "path", "paths": ["/shares/admin"]},
                    "auth": {"mode": "identity", "capability": "admin"},
                },
            },
        }
        vault = {
            "name": "Vaultwarden",
            "workload": {"kind": "daemon"},
            "runtime": {"type": "systemd", "unit": "vaultwarden.service"},
            "authorization": {"capabilities": [{"id": "admin", "title": "Admin"}]},
            "routes": {
                "web": {
                    "target": {"type": "http", "port": 8001},
                    "exposure": {"type": "path", "paths": ["/vault"]},
                    "auth": {"mode": "public"},
                },
                "admin": {
                    "target": {"type": "http", "port": 8001},
                    "exposure": {"type": "path", "paths": ["/vault/admin"]},
                    "auth": {"mode": "identity", "capability": "admin"},
                },
            },
        }
        metrics = {
            "name": "Metrics",
            "workload": {"kind": "daemon"},
            "runtime": {"type": "systemd", "unit": "metrics.service"},
            "routes": {
                "admin": {
                    "target": {"type": "http", "port": 8002},
                    "exposure": {"type": "path", "paths": ["/metrics/admin"]},
                    "auth": {"mode": "public"},
                },
                "api": {
                    "target": {"type": "http", "port": 8002},
                    "exposure": {"type": "path", "paths": ["/metrics/api"]},
                    "auth": {"mode": "public"},
                },
            },
        }
        dashboards = {
            "name": "Dashboards",
            "workload": {"kind": "daemon"},
            "runtime": {"type": "systemd", "unit": "dashboards.service"},
            "routes": {
                "main": {
                    "target": {"type": "http", "port": 8003},
                    "exposure": {"type": "path", "paths": ["/metrics/"]},
                    "auth": {"mode": "public"},
                }
            },
        }
        effective = v2.compile_document(
            {
                "schemaVersion": 3,
                "services": {
                    "copyparty": copyparty_files,
                    "vaultwarden": vault,
                    "metrics": metrics,
                    "dashboards": dashboards,
                },
            },
            self.schema,
        )
        rendered = caddy.generate_caddyfile(effective)
        for p in ("/shares", "/shares/admin", "/vault", "/vault/admin", "/metrics", "/metrics/api", "/metrics/admin"):
            self.assertIn(p, rendered)

    def test_exact_duplicate_path_still_fails_closed(self):
        one = self.base_service()
        one["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/shared/"]},
                "auth": {"mode": "public"},
            }
        }
        two = self.base_service()
        two["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8081},
                "exposure": {"type": "path", "paths": ["/shared/"]},
                "auth": {"mode": "public"},
            }
        }
        with self.assertRaisesRegex(v2.ManagedServicesV2Error, "Duplicate"):
            v2.compile_document({"schemaVersion": 3, "services": {"one": one, "two": two}}, self.schema)
        one["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8080},
                "exposure": {"type": "path", "paths": ["/api"]},
                "auth": {"mode": "public"},
            }
        }
        two["routes"] = {
            "web": {
                "target": {"type": "http", "port": 8081},
                "exposure": {"type": "path", "paths": ["/api/"]},
                "auth": {"mode": "public"},
            }
        }
        with self.assertRaisesRegex(v2.ManagedServicesV2Error, "Duplicate"):
            v2.compile_document({"schemaVersion": 3, "services": {"one": one, "two": two}}, self.schema)


if __name__ == "__main__":
    unittest.main()
