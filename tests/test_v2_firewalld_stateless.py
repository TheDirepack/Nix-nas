from __future__ import annotations

import json
import os
import pathlib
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

ZONE = {"kind": "zone", "name": "nv2z0123456789ab", "interface": "nv20123456789a"}
POLICY = {
    "kind": "policy",
    "name": "nv2h0123456789ab",
    "target": "DROP",
    "priority": -50,
    "ingress": ZONE["name"],
    "egress": "HOST",
    "ports": [["443", "tcp"]],
    "forwardPorts": [],
    "richRules": [{"family": "ipv4", "destination": "10.0.0.0/8", "port": "53", "protocol": "udp"}],
}
ADMIN = {
    "kind": "policy",
    "name": "nv2m71d0c4a9cc93",
    "target": "CONTINUE",
    "priority": -300,
    "ingress": "nas-lan",
    "egress": "HOST",
    "ports": [["22", "tcp"], ["80", "tcp"], ["443", "tcp"], ["443", "udp"], ["5353", "udp"]],
    "forwardPorts": [],
    "richRules": [],
}


class V2NativeFirewalldTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.trace = self.root / "trace"
        self.state = self.root / "state"
        self.state.write_text(
            json.dumps({"zones": ["nas-lan", "nv2zffffffffffff"], "policies": ["operator", "nv2hffffffffffff"]}),
            encoding="utf-8",
        )
        self.cli = self.root / "firewall-cmd"
        self.cli.write_text(
            f"#!{sys.executable}\n"
            + """\
import json, os, pathlib, sys
root = pathlib.Path(sys.argv[0]).parent
with (root / 'trace').open('a') as log:
    log.write(json.dumps(sys.argv[1:]) + '\\n')
state_file = root / 'state'
state = json.loads(state_file.read_text())
for argument in sys.argv[1:]:
    if argument.startswith('--get-'):
        kind = argument.removeprefix('--get-')
        omit = os.environ.get('OMIT_RUNTIME') and '--permanent' not in sys.argv
        print(' '.join([] if omit else state[kind]))
    if argument == os.environ.get('FAIL_FIREWALL_STEP'):
        sys.exit('injected failure')
    for kind, suffix in (('zone', 'zones'), ('policy', 'policies')):
        if argument.startswith(f'--new-{kind}='):
            state[suffix].append(argument.split('=', 1)[1])
        if argument.startswith(f'--delete-{kind}='):
            state[suffix].remove(argument.split('=', 1)[1])
state_file.write_text(json.dumps(state))
""",
            encoding="utf-8",
        )
        self.cli.chmod(0o755)

    def run_reconcile(self, objects: list[dict], *, version: int = 2, admin: bool = True, **variables: str):
        manifest = self.root / "manifest.json"
        objects = [ADMIN, *objects] if admin else objects
        manifest.write_text(json.dumps({"schemaVersion": version, "objects": objects}), encoding="utf-8")
        return subprocess.run(
            [
                binary("nas-v2"),
                "firewalld-reconcile",
                "--manifest",
                manifest,
                "--firewall-cmd",
                self.cli,
                "--lan-zone",
                "nas-lan",
            ],
            capture_output=True,
            text=True,
            env={**os.environ, **variables},
            check=False,
            timeout=15,
        )

    def commands(self) -> list[list[str]]:
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_reconcile_orders_native_objects_and_verifies_runtime(self) -> None:
        result = self.run_reconcile([POLICY, ZONE])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["runtimeVerified"])
        commands = self.commands()
        self.assertLess(
            commands.index(["--permanent", "--delete-policy=nv2hffffffffffff"]),
            commands.index(["--permanent", "--delete-zone=nv2zffffffffffff"]),
        )
        self.assertLess(
            commands.index(["--permanent", "--new-zone=nv2z0123456789ab"]),
            commands.index(["--permanent", "--new-policy=nv2h0123456789ab"]),
        )
        self.assertIn(["--permanent", "--zone=nv2z0123456789ab", "--add-interface=nv20123456789a"], commands)
        self.assertIn(["--permanent", "--policy=nv2h0123456789ab", "--set-priority=-50"], commands)
        self.assertIn(["--permanent", "--policy=nv2h0123456789ab", "--add-port=443/tcp"], commands)
        self.assertIn(
            [
                "--permanent",
                "--policy=nv2h0123456789ab",
                '--add-rich-rule=rule family="ipv4" priority="-10" destination address="10.0.0.0/8" '
                'port port="53" protocol="udp" accept',
            ],
            commands,
        )
        self.assertEqual(
            commands[-5:], [["--check-config"], ["--reload"], ["--state"], ["--get-zones"], ["--get-policies"]]
        )
        self.assertIn("nas-lan", json.loads(self.state.read_text())["zones"])
        self.assertIn("operator", json.loads(self.state.read_text())["policies"])

    def test_invalid_manifest_rejected_before_any_native_call(self) -> None:
        cases = (
            ([{**ZONE, "name": "nas-lan"}], "outside the V2 ownership namespace"),
            ([POLICY], "missing zone"),
            ([ZONE, ZONE], "duplicate native firewall object"),
            ([{**POLICY, "priority": 0}], "priority"),
            ([{**POLICY, "ports": [["443", []]]}], "cannot unmarshal"),
            ([{**POLICY, "ports": [["65536", "tcp"]]}], "invalid native policy port"),
            ([{**POLICY, "ingress": "--evil"}], "unsafe projected policy zone"),
            ([{**POLICY, "richRules": [{"family": "ipv4", "destination": "invalid"}]}], "rich-rule"),
        )
        for objects, expected in cases:
            with self.subTest(objects=objects):
                result = self.run_reconcile(objects)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(expected, result.stderr)
                self.assertFalse(self.trace.exists())

        for objects, expected in (
            ([ZONE, POLICY], "exactly one management policy"),
            ([{**ADMIN, "ports": ADMIN["ports"][:2]}, ZONE, POLICY], "management"),
            ([{**ADMIN, "priority": -299}, ZONE, POLICY], "management"),
            ([ADMIN, {**ADMIN, "name": "nv2m0123456789ab"}, ZONE, POLICY], "before the management policy"),
            ([ADMIN, ZONE, {**POLICY, "ingress": "public", "egress": "HOST"}], "LAN zone"),
            ([{**ADMIN, "ingress": "public"}, ZONE, POLICY], "configured LAN zone"),
            ([{**ADMIN, "ingress": "nv2z0123456789ab"}, ZONE, POLICY], "configured LAN zone"),
            (
                [{**ADMIN, "richRules": [{"family": "ipv4", "destination": "10.0.0.0/8"}]}, ZONE, POLICY],
                "rich rules",
            ),
            ([ADMIN, ZONE, {**POLICY, "ports": [["22", "tcp"]]}], "ssh or mDNS"),
            ([ADMIN, ZONE, {**POLICY, "forwardPorts": [["8443", "tcp", "22"]]}], "ssh or mDNS"),
            ([ADMIN, ZONE, {**POLICY, "richRules": [{"family": "ipv4", "destination": "10.0.0.1"}]}], "ssh or mDNS"),
        ):
            with self.subTest(admin=objects[0]):
                result = self.run_reconcile(objects, admin=False)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(expected, result.stderr)
                self.assertFalse(self.trace.exists())

        for forward in (["443", "tcp", "8443"], ["22", "tcp", "2222"], ["5000-6000", "udp", "7000"]):
            with self.subTest(forward=forward):
                result = self.run_reconcile([ZONE, {**POLICY, "forwardPorts": [forward]}])
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("redirects an appliance management port", result.stderr)
                self.assertFalse(self.trace.exists())

        result = self.run_reconcile([ZONE], version=1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("manifest is invalid", result.stderr)
        self.assertFalse(self.trace.exists())

    def test_retry_removes_partial_owned_state(self) -> None:
        first = self.run_reconcile([ZONE, POLICY], FAIL_FIREWALL_STEP="--add-interface=nv20123456789a")
        self.assertEqual(first.returncode, 1)
        self.assertIn("injected failure", first.stderr)
        self.assertNotIn(["--reload"], self.commands())
        result = self.run_reconcile([ZONE, POLICY])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["--permanent", "--delete-zone=nv2z0123456789ab"], self.commands())

    def test_runtime_verification_rejects_missing_objects(self) -> None:
        result = self.run_reconcile([ZONE, POLICY], OMIT_RUNTIME="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("omitted projected objects", result.stderr)

    def test_projection_to_native_reconciler_contract(self) -> None:
        effective = {
            "services": {
                "worker": {
                    "enabled": True,
                    "managed": True,
                    "runtime": {"type": "oci"},
                    "network": {
                        "mode": "isolated",
                        "outboundDefault": "deny",
                        "lanAccess": False,
                        "allowedHostPorts": [8080],
                        "allowedEgress": [],
                    },
                }
            },
        }
        objects, manifest = network.compile_projection(effective, lan_zone="nas-lan")
        result = self.run_reconcile(manifest["objects"], admin=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(json.loads(result.stdout)["objects"]), {obj["name"] for obj in objects.values()})


if __name__ == "__main__":
    unittest.main()
