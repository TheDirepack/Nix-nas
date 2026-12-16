from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NIX = ROOT / "modules/nas/config/network-firewall.nix"
RULE = ROOT / "go/internal/firewallrule/firewallrule.go"

# Port and protocol of each firewalld built-in service the appliance zone names.
FIREWALLD_SERVICES = {
    "ssh": {("22", "tcp")},
    "http": {("80", "tcp")},
    "https": {("443", "tcp")},
    "mdns": {("5353", "udp")},
}


def nix_management() -> set[tuple[str, str]]:
    text = NIX.read_text(encoding="utf-8")
    services = re.search(r"ownedServices = \[([^\]]*)\];", text)
    ports = re.search(r"ownedPorts = \[(.*?)\n  \];", text, re.S)
    assert services and ports, "network-firewall.nix no longer declares ownedServices/ownedPorts"
    owned: set[tuple[str, str]] = set()
    for name in re.findall(r'"([a-z0-9-]+)"', services.group(1)):
        owned |= FIREWALLD_SERVICES[name]
    owned |= set(re.findall(r'port = "(\d+)"; protocol = "(tcp|udp)";', ports.group(1)))
    return owned


def go_management() -> list[tuple[str, str]]:
    text = RULE.read_text(encoding="utf-8")
    body = re.search(r"func ManagementPorts\(\) \(res \[\]Port\) \{\n\treturn \[\]Port\{(.*)\}\n\}", text)
    assert body, "firewallrule.ManagementPorts is no longer a single literal"
    entries = re.findall(r'\{(\d+), (\d+), "(tcp|udp)"\}', body.group(1))
    assert all(first == last for first, last, _ in entries)
    return [(first, protocol) for first, _, protocol in entries]


class FirewallManagementContractTests(unittest.TestCase):
    def test_verified_management_set_is_the_zone_owned_set(self) -> None:
        go = go_management()
        self.assertEqual(len(go), len(set(go)))
        self.assertEqual(set(go), nix_management())

    def test_zone_forwards_nothing(self) -> None:
        self.assertIn("ownedForwardPorts = [ ];", NIX.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
