from __future__ import annotations

import json
import pathlib
import shlex
import subprocess
import sys
import tempfile
import unittest

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_reference import nas_v2_network as network  # noqa: E402


def effective() -> dict:
    return {
        "schemaVersion": 3,
        "networkProfiles": {},
        "services": {
            "demo": {
                "managed": True,
                "enabled": True,
                "workload": {"kind": "daemon"},
                "runtime": {"type": "oci"},
                "network": {"mode": "isolated", "vlanId": 42},
            }
        },
    }


class V2NmstateTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.input = self.root / "effective.json"
        self.input.write_text(json.dumps(effective()), encoding="utf-8")
        self.payload = self.root / "payload"
        self.show = self.root / "show"
        self.show.write_text('{"interfaces": []}', encoding="utf-8")
        self.trace = self.root / "trace"
        self.nmstatectl = self.root / "nmstatectl"
        self.nmstatectl.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> {shlex.quote(str(self.trace))}\n'
            f'if [ "$*" = "show --json" ]; then cat {shlex.quote(str(self.show))}; exit 0; fi\n'
            f'if [ "$*" = "apply -" ]; then cat > {shlex.quote(str(self.payload))}; exit 0; fi\n'
            "exit 1\n",
            encoding="utf-8",
        )
        self.nmstatectl.chmod(0o755)

    def run_reconcile(self, parent: str | None = "enp1s0"):
        args: list[str | pathlib.Path] = [
            binary("nas-v2"),
            "nmstate-reconcile",
            "--effective",
            self.input,
            "--nmstatectl",
            self.nmstatectl,
        ]
        if parent is not None:
            args.extend(["--vlan-parent", parent])
        return subprocess.run(args, capture_output=True, text=True, check=False, timeout=10)

    def test_nmstate_uses_the_names_from_the_podman_projection(self) -> None:
        result = self.run_reconcile()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["ok"])
        vlan, vrf = json.loads(self.payload.read_bytes())["interfaces"]
        binding = network.vlan_binding({"vlanParent": "enp1s0", "vlanId": 42})
        assert binding is not None
        self.assertEqual((vlan["name"], vrf["name"]), (binding["vlanInterface"], binding["vrfInterface"]))
        self.assertEqual(vlan["vlan"], {"base-iface": "enp1s0", "id": 42})
        self.assertEqual(vrf["vrf"], {"port": [vlan["name"]], "route-table-id": binding["table"]})
        self.assertFalse(vlan["ipv4"]["auto-dns"])
        self.assertFalse(vlan["ipv6"]["auto-dns"])
        self.assertEqual(self.trace.read_text().splitlines(), ["show --json", "apply -"])

    def test_missing_or_unsafe_vlan_parent_fails_before_native_command(self) -> None:
        for parent, message in ((None, "applicationVlanParent"), ("--unsafe-interface", "safe interface")):
            with self.subTest(parent=parent):
                result = self.run_reconcile(parent)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.trace.exists())

    def test_removes_only_owned_objects_with_vrf_first(self) -> None:
        self.show.write_text(
            json.dumps(
                {
                    "interfaces": [
                        {"name": "nv2vl87654321", "type": "vlan"},
                        {"name": "nv2vrf7654321", "type": "vrf"},
                        {"name": "eth0", "type": "ethernet"},
                        {"name": "nv2-not-owned", "type": "ethernet"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        result = self.run_reconcile()
        self.assertEqual(result.returncode, 0, result.stderr)
        interfaces = json.loads(self.payload.read_bytes())["interfaces"]
        self.assertEqual(
            [iface for iface in interfaces if iface["state"] == "absent"],
            [{"name": "nv2vrf7654321", "state": "absent"}, {"name": "nv2vl87654321", "state": "absent"}],
        )

    def test_invalid_native_state_never_reaches_apply(self) -> None:
        self.show.write_text("{}", encoding="utf-8")
        result = self.run_reconcile()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.trace.read_text().splitlines(), ["show --json"])
        self.assertFalse(self.payload.exists())


if __name__ == "__main__":
    unittest.main()
