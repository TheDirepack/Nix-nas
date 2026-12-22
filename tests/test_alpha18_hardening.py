from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))

from tests.repo_test_utils import cockpit_sources  # noqa: E402


def text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


class Alpha18HardeningContracts(unittest.TestCase):
    def test_cockpit_mutations_dispatch_through_compiled_v2_owner_units(self) -> None:
        source = cockpit_sources()
        self.assertIn('service.WorkloadKind != "job"', source)
        self.assertIn('unit.Role == "owner"', source)
        self.assertNotIn("nas-zfs-manual-snapshot.service", source)

    def test_firewall_baseline_is_exact_and_cockpit_fails_closed(self) -> None:
        firewall = text("modules/nas/config/network-firewall.nix")
        system = text("modules/nas/config/system.nix")
        caddy = text("modules/nas/config/caddy-bootstrap.nix")
        self.assertIn("nas-firewall-baseline", firewall)
        self.assertIn("nas-management-network-guard", firewall)
        self.assertIn("nas-owned-zone.xml", firewall)
        self.assertIn("--query-service", firewall)
        self.assertIn("--query-port", firewall)
        self.assertIn("systemd.sockets.cockpit.enable = false;", system)
        self.assertIn("nas-management-network-guard.service", caddy)

    def test_local_processes_cannot_hijack_or_drive_trusted_loopback_listeners(self) -> None:
        base = text("modules/nas/internal/base.nix")
        caddy = text("modules/nas/config/caddy-bootstrap.nix")
        system = text("modules/nas/config/system.nix")
        options = text("modules/nas/options/core.nix")
        validation = text("modules/nas/config/validation.nix")
        services = text("modules/nas/config/application-services.nix")

        # Caddy's admin API can rewrite every route, so it must not be on TCP.
        self.assertIn('caddyAdminAddress = "unix//run/caddy/admin.sock";', base)
        reverse_proxy = text("modules/nas/config/reverse-proxy.nix")
        self.assertIn("  admin ${caddyAdminAddress}\n", caddy)
        self.assertIn('globalConfig = "admin ${caddyAdminAddress}";', reverse_proxy)
        self.assertIn('systemd.services.caddy.serviceConfig.RuntimeDirectory = "caddy";', caddy)
        self.assertIn('systemd.services.caddy.serviceConfig.RuntimeDirectoryMode = "0700";', caddy)

        # Forward-auth trusts whatever answers these ports: keep them privileged.
        port = re.search(r"authentikPort = (\d+);", base)
        outpost = re.search(r"authentikOutpostPort = lib.mkOption \{.*?default = (\d+);", options, re.S)
        assert port and outpost
        self.assertLess(int(port.group(1)), 1024)
        self.assertLess(int(outpost.group(1)), 1024)
        self.assertIn("cfg.identity.authentikOutpostPort < 1024", validation)
        self.assertEqual(services.count('AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];'), 2)
        shared = services[
            services.index("  authentikServiceConfig = {") : services.index(
                "  };", services.index("  authentikServiceConfig = {")
            )
        ]
        self.assertNotIn("CAP_NET_BIND_SERVICE", shared, "only the server and outpost may bind privileged ports")

        # Credential-less loopback admin APIs accept only named local users.
        self.assertIn(
            "networking.nftables.tables.nas-loopback-guard = lib.mkIf (loopbackClientGuards != [ ]) {", system
        )
        self.assertIn("          ${lib.concatMapStrings loopbackGuardRule loopbackClientGuards}\n", system)
        self.assertIn("meta skuid != { 0,", system)
        self.assertIn("reject with tcp reset", system)
        for port in ("port = syncthingGuiPort;", "port = cfg.observability.grafana.port;"):
            self.assertIn(port, system)

        # Root-consumed boot credentials live outside the authentik-owned tree.
        self.assertIn('bootstrapAuthentikCredentialDir = "${bootstrapRuntimeRoot}/authentik-credentials";', base)
        self.assertIn('"d ${bootstrapAuthentikCredentialDir} 0700 root root -"', services)
        self.assertNotIn('"$target/authentik/api-token"', services)

    def test_mkforce_and_version_contracts_remain_machine_checked(self) -> None:
        for script in ("check-mkforce.py", "check-version.py"):
            result = subprocess.run(
                ["python3", str(ROOT / "scripts" / script)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
