from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


class Alpha20CockpitContracts(unittest.TestCase):
    def test_public_proxy_enforces_https_without_upstream_technology_headers(self) -> None:
        proxy = text("modules/nas/config/reverse-proxy.nix")
        self.assertIn("-X-Powered-By", proxy)
        self.assertIn('Strict-Transport-Security "max-age=31536000"', proxy)
        self.assertNotIn("unsafe-inline", proxy)
        self.assertNotIn("header_down Content-Security-Policy", proxy)
        for path in ("modules/nas/config/reverse-proxy.nix", "modules/nas/config/caddy-bootstrap.nix"):
            public_proxy = text(path)
            self.assertIn('Cross-Origin-Embedder-Policy "require-corp"', public_proxy)
            self.assertIn('Cross-Origin-Opener-Policy "same-origin"', public_proxy)
            self.assertIn('Cross-Origin-Resource-Policy "same-origin"', public_proxy)
        browser = text("cockpit/e2e/final-vm.spec.mjs")
        self.assertIn('response.headers()["strict-transport-security"]', browser)
        self.assertIn('response.headers()["x-powered-by"]', browser)

    def test_cockpit_sits_behind_caddy_authentik_gate(self) -> None:
        application = text("modules/nas/config/application-services.nix")
        bootstrap = text("modules/nas/config/caddy-bootstrap.nix")
        system = text("modules/nas/config/system.nix")
        seed = text("modules/nas/config/managed-services-seed-v2.nix")
        self.assertIn("nas-cockpit-sso", application)
        self.assertIn("--local-session", application)
        self.assertIn("cockpit-bridge", application)
        path = re.search(
            r"\n      path = \[ ([^\]]+) \];", application.split("systemd.services.nas-cockpit-sso = {", 1)[1]
        )
        assert path is not None
        bridge_path = {re.sub(r"[A-Z]", lambda m: "-" + m.group(0).lower(), name) for name in path.group(1).split()}
        frontend = text("cockpit/src/api.js")
        spawned = set(re.findall(r'requireSpawn\(spawn\)\(\s*\[\s*"([a-z0-9-]+)"', frontend))
        self.assertTrue({"nas-cockpit-api", "nas-managed-services-control"} <= spawned)
        self.assertLessEqual(spawned, bridge_path)
        self.assertIn("--no-tls", application)
        self.assertIn('partOf = [ "nas-first-start.service" ];', application)
        self.assertNotIn("settings.bearer", application)
        self.assertNotIn("nas-cockpit-oauth", application)
        # Caddy owns authorization: forward auth via the outpost plus the
        # cockpit admin capability (or legacy nas_admin) check before any
        # request reaches Cockpit, and the only upstream is the permissioned
        # Cockpit Unix socket.
        console = bootstrap.split("handle @cockpit {", 1)[1].split("\n  }", 1)[0]
        self.assertIn("${caddyForwardAuth}", console)
        self.assertIn("missingCockpitAdmin", console)
        self.assertIn("respond @missingCockpitAdmin 403", console)
        self.assertIn("application[.]cockpit[.]admin|nas_admin", console)
        self.assertIn("reverse_proxy unix//run/nas-cockpit-sso/ws.sock", console)
        # cockpit-ws must inherit the systemd socket. Any TCP address or port
        # option, in long or short form with an attached or separate value,
        # would restore the retired root-session loopback listener.
        web_service = application.split("cockpitWebService = ", 1)[1].split("cockpitWebServiceArgs = [", 1)[0]
        self.assertIn("${cockpitPatched}/libexec/cockpit-ws", web_service)
        invocation = application.split("cockpitWebServiceArgs = [", 1)[1].split("];", 1)[0]
        self.assertIn("--no-tls", invocation)
        self.assertIn("--local-session", invocation)
        self.assertNotRegex(invocation, r"(?:^|\s)(?:-a|-p|--address|--port)(?:=|\s|$)")
        # The socket unit owns the complete Caddy-only contract; asserting on
        # the whole file would let another socket unit satisfy these checks.
        socket = application.split("systemd.sockets.nas-cockpit-sso = {", 1)[1].split("\n    };", 1)[0]
        self.assertIn('ListenStream = "/run/nas-cockpit-sso/ws.sock";', socket)
        self.assertIn('SocketUser = "root";', socket)
        self.assertIn("SocketGroup = config.services.caddy.group;", socket)
        self.assertIn('SocketMode = "0660";', socket)
        self.assertIn('DirectoryMode = "0755";', socket)
        self.assertIn('Service = "nas-cockpit-sso.service";', socket)
        self.assertIn("RemoveOnStop = true;", socket)
        service = application.split("systemd.services.nas-cockpit-sso = {", 1)[1].split("\n    };", 1)[0]
        self.assertIn('ExecStart = lib.concatStringsSep " " ([ cockpitWebService ] ++ cockpitWebServiceArgs);', service)
        self.assertIn('Sockets = [ "nas-cockpit-sso.socket" ];', service)
        self.assertIn('after = [ "nas-first-start.service" "nas-cockpit-sso.socket" ];', service)
        self.assertIn('SocketBindDeny = "any";', service)
        self.assertIn("systemd.sockets.cockpit.enable = false;", system)
        self.assertNotIn("ConditionPathExists = lib.mkOverride", system)
        cockpit = seed.split("cockpit = {", 1)[1].split("    };\n  };", 1)[0]
        self.assertIn('unit = "nas-cockpit-sso.service";', cockpit)
        self.assertIn('mode = "identity";', cockpit)
        self.assertIn('capability = "admin";', cockpit)

    def test_one_hostname_serves_every_interface_and_cockpit_only_at_its_path(self) -> None:
        base = text("modules/nas/internal/base.nix")
        application = text("modules/nas/config/application-services.nix")
        bootstrap = text("modules/nas/config/caddy-bootstrap.nix")
        proxy = text("modules/nas/config/reverse-proxy.nix")
        managed = text("modules/nas/config/managed-services.nix")
        seed = text("modules/nas/config/managed-services-seed-v2.nix")

        self.assertIn('siteHost = builtins.head (lib.splitString ":" cfg.identity.publicHost);', base)
        self.assertIn('siteOrigin = "https://${cfg.identity.publicHost}";', base)
        for source in (base, application, bootstrap, proxy, managed):
            self.assertNotIn("lanHost", source)
            self.assertNotIn("hostName}.local", source)
        self.assertEqual(bootstrap.count("https://${siteHost} {"), 2)
        self.assertIn("virtualHosts.${siteHost}.extraConfig", proxy)
        self.assertIn("services.caddy.virtualHosts.${nasInternal.siteHost}", managed)

        cockpit = application.split("services.cockpit = {", 1)[1].split("\n    };", 1)[0]
        self.assertIn("allowed-origins = [ siteOrigin ];", cockpit)
        self.assertIn('UrlRoot = "/cockpit";', cockpit)
        self.assertIn('paths = [ "/cockpit" ];', seed)
        self.assertIn('"X-Forwarded-Prefix" = "/cockpit";', seed)
        self.assertIn("@cockpit path /cockpit /cockpit/*\n  handle @cockpit {", bootstrap)
        self.assertNotIn("/console", bootstrap + seed + application)
        self.assertIn('dav = (pathRoute [ "/shares/dav" ]', seed)
        self.assertIn('proxy.stripPrefix = "/shares/dav";', seed)

    def test_password_transport_and_destructive_confirmation_remain_explicit(
        self,
    ) -> None:
        api = text("cockpit/src/api.js")
        operations = text("cockpit/src/pages/operations-page.jsx")
        setup_page = text("cockpit/src/pages/setup-page.jsx")
        self.assertIn("process.input", api)
        self.assertNotIn("nas-secrets", api, "Cockpit never collects the KeePass password")
        self.assertIn("Confirm maintenance action", operations)
        self.assertIn('href="/setup/"', setup_page)
        self.assertNotIn("startFirstRun", setup_page)
        self.assertNotIn('type="password"', setup_page)
        self.assertIn("first-start-reconcile", setup_page)
        wizard = text("setup/first-run-wizard/src/steps/ConfirmStep.jsx")
        self.assertIn("password", wizard)
        self.assertIn("if (plan.requiresDestructiveConfirmation && !allowDestructive) {", wizard)
        self.assertIn("const blocked = planProblem(plan);", wizard)
        plan_state = text("setup/first-run-wizard/src/setup-state.js")
        self.assertIn("if (!/^[0-9a-f]{64}$/.test(plan.planDigest || '')) return", plan_state)
        self.assertIn("planDigest: plan.planDigest,", wizard)
        self.assertIn("allowDestructiveStorage: allowDestructive,", wizard)

    def test_cockpit_python_bridge_patch_targets_installed_module(self) -> None:
        application = text("modules/nas/config/application-services.nix")
        start = application.index("cockpitPatched = pkgs.cockpit.overrideAttrs")
        end = application.index("  cockpitWebService =", start)
        block = application[start:end]
        self.assertIn("postFixup", block)
        self.assertIn("site-packages/cockpit/channels/dbus.py", block)
        self.assertIn("errno.EINVAL", block)
        self.assertNotIn("postPatch", block)


if __name__ == "__main__":
    unittest.main()
