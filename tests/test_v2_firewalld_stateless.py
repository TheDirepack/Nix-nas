from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_cli import nas_v2_network as network  # noqa: E402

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
    "richRules": [
        {"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "53", "protocol": "udp"},
        {"action": "drop", "family": "ipv4", "destination": "10.0.0.0/8"},
    ],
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

# A firewalld that lists a file by its content and runs what its last reload read.
FAKE_FIREWALLD = """\
import json, os, pathlib, sys
root = pathlib.Path(sys.argv[0]).parent
arguments = sys.argv[1:]
with (root / 'trace').open('a') as log:
    log.write(json.dumps(arguments) + '\\n')
running, fault = root / 'running', root / 'fault'
if fault.exists() and arguments[-1] == fault.read_text():
    fault.unlink()
    sys.exit('injected failure')
def files():
    return {str(p.relative_to(root / 'firewalld')): p.read_text() for p in (root / 'firewalld').glob('*/*.xml')}
if arguments == ['--reload']:
    state = files()
    if os.environ.get('OMIT_RUNTIME'):
        state = {name: text for name, text in state.items() if '/nv2h' not in name}
    if os.environ.get('CHANGE_RUNTIME'):
        state = {name: text.replace('443', '444') for name, text in state.items()}
    running.write_text(json.dumps(state))
if arguments[-1] == '--check-config' and os.environ.get('EDIT_DURING_CHECK'):
    (root / 'firewalld/zones/operator.xml').write_text('<zone/>')
if arguments[-1].startswith('--list-all-'):
    state = files() if '--permanent' in arguments else json.loads(running.read_text())
    for name, text in state.items():
        if name.startswith(arguments[-1].removeprefix('--list-all-')):
            print(pathlib.Path(name).stem + ' (active)\\n  ' + text.replace('\\n', '') + '\\n')
"""


class V2NativeFirewalldTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.trace = self.root / "trace"
        self.config = self.root / "firewalld"
        for name, content in {
            "firewalld.conf": "DefaultZone=drop\n",
            "zones/nas-lan.xml": "<zone/>",
            "zones/nv2zffffffffffff.xml": "<zone/>",
            "zones/nv2zffffffffffff.xml.old": "<zone/>",
            "policies/operator.xml": "<policy/>",
            "policies/nv2hffffffffffff.xml": "<policy/>",
        }.items():
            path = self.config / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.cli = self.root / "firewall-cmd"
        self.cli.write_text(f"#!{sys.executable}\n" + FAKE_FIREWALLD, encoding="utf-8")
        self.cli.chmod(0o755)
        self.offline = self.root / "firewall-offline-cmd"
        self.offline.symlink_to(self.cli)
        subprocess.run([self.cli, "--reload"], check=True)
        self.trace.unlink()

    def tree(self) -> dict[str, str]:
        return {
            str(path.relative_to(self.config)): path.read_text(encoding="utf-8")
            for path in self.config.rglob("*")
            if path.is_file()
        }

    def running(self) -> dict[str, str]:
        return json.loads((self.root / "running").read_text(encoding="utf-8"))

    def run_reconcile(
        self, objects: list[dict], *, version: int = 2, admin: bool = True, environment: dict[str, str] | None = None
    ):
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
                "--firewall-offline-cmd",
                self.offline,
                "--config-root",
                self.config,
                "--lan-zone",
                "nas-lan",
            ],
            capture_output=True,
            text=True,
            env={**os.environ, **(environment or {})},
            check=False,
            timeout=15,
        )

    def commands(self) -> list[list[str]]:
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_reconcile_replaces_only_the_objects_of_v2(self) -> None:
        policy = {
            **POLICY,
            "ports": [["9000", "tcp"], ["8990-9010", "tcp"], ["443", "tcp"]],
            "forwardPorts": [["8022", "tcp", "8023"]],
        }
        result = self.run_reconcile([policy, ZONE])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["changed"])
        tree = self.tree()
        self.assertEqual(
            set(tree),
            {
                "firewalld.conf",
                "zones/nas-lan.xml",
                "zones/nv2z0123456789ab.xml",
                "policies/operator.xml",
                "policies/nv2h0123456789ab.xml",
                f"policies/{ADMIN['name']}.xml",
            },
        )
        rendered = ElementTree.fromstring(tree["policies/nv2h0123456789ab.xml"])
        self.assertEqual(rendered.attrib, {"target": "DROP", "priority": "-50"})
        self.assertEqual(
            [(child.tag, child.attrib) for child in rendered.iter() if child is not rendered],
            [
                ("port", {"port": "443", "protocol": "tcp"}),
                ("port", {"port": "8990-9010", "protocol": "tcp"}),
                ("forward-port", {"port": "8022", "protocol": "tcp", "to-port": "8023"}),
                ("rule", {"family": "ipv4", "priority": "-10"}),
                ("destination", {"address": "10.0.0.0/8"}),
                ("port", {"port": "53", "protocol": "udp"}),
                ("accept", {}),
                ("rule", {"family": "ipv4", "priority": "-5"}),
                ("destination", {"address": "10.0.0.0/8"}),
                ("drop", {}),
                ("ingress-zone", {"name": ZONE["name"]}),
                ("egress-zone", {"name": "HOST"}),
            ],
        )
        self.assertIn('<interface name="nv20123456789a">', tree["zones/nv2z0123456789ab.xml"])
        self.assertEqual(self.running(), {name: text for name, text in tree.items() if name.endswith(".xml")})
        self.assertFalse((self.root / "firewalld.next").exists())

        self.trace.unlink()
        repeated = self.run_reconcile([policy, ZONE])
        self.assertFalse(json.loads(repeated.stdout)["changed"])
        self.assertNotIn(["--reload"], self.commands())

        # An interrupted run leaves its staging directory, and firewalld may
        # still run the rules from before.
        (self.root / "firewalld.next").mkdir()
        resumed = self.run_reconcile([policy, ZONE])
        self.assertTrue(json.loads(resumed.stdout)["changed"])
        self.assertIn(["--reload"], self.commands())

    def test_invalid_manifest_rejected_before_any_native_call(self) -> None:
        cases = (
            ([{**ZONE, "name": "nas-lan"}], "outside the V2 ownership namespace"),
            ([POLICY], "missing zone"),
            ([ZONE, ZONE], "duplicate native firewall object"),
            ([{**POLICY, "priority": 0}], "priority"),
            ([{**POLICY, "ports": [["443", []]]}], "cannot unmarshal"),
            ([{**POLICY, "ports": [["65536", "tcp"]]}], "invalid native policy port"),
            ([{**ZONE, "interface": "podman0"}], "invalid projected native zone"),
            ([{**POLICY, "richRules": [{"family": "ipv4", "destination": "10.0.0.0/8"}]}], "rich-rule action"),
            ([{**POLICY, "ingress": "--evil"}], "unsafe projected policy zone"),
            (
                [{**POLICY, "richRules": [{"action": "accept", "family": "ipv4", "destination": "invalid"}]}],
                "rich-rule",
            ),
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
            ([ADMIN, ZONE, {**POLICY, "ingress": "public", "egress": "HOST"}], "zone of a network"),
            ([{**ADMIN, "ingress": "public"}, ZONE, POLICY], "configured LAN zone"),
            ([{**ADMIN, "ingress": "nv2z0123456789ab"}, ZONE, POLICY], "configured LAN zone"),
            (
                [
                    {**ADMIN, "richRules": [{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8"}]},
                    ZONE,
                    POLICY,
                ],
                "rich rules",
            ),
            ([ADMIN, ZONE, {**POLICY, "ports": [["22", "tcp"]]}], "ssh or mDNS"),
            ([ADMIN, ZONE, {**POLICY, "forwardPorts": [["8443", "tcp", "22"]]}], "ssh or mDNS"),
            (
                [
                    ADMIN,
                    ZONE,
                    {**POLICY, "richRules": [{"action": "accept", "family": "ipv4", "destination": "10.0.0.1"}]},
                ],
                "ssh or mDNS",
            ),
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

    def test_a_failure_keeps_the_previous_firewall(self) -> None:
        self.assertEqual(self.run_reconcile([]).returncode, 0)
        tree, running = self.tree(), self.running()
        for step in ("--check-config", "--reload", "--state", "--list-all-policies"):
            with self.subTest(step=step):
                (self.root / "fault").write_text(step, encoding="utf-8")
                result = self.run_reconcile([ZONE, POLICY])
                self.assertEqual(result.returncode, 1)
                self.assertIn("injected failure", result.stderr)
                self.assertEqual(self.tree(), tree)
                self.assertEqual(self.running(), running)
                self.assertFalse((self.root / "firewalld.next").exists())

    def test_runtime_verification_compares_the_objects(self) -> None:
        for fault, expected in (("OMIT_RUNTIME", "omitted projected objects"), ("CHANGE_RUNTIME", "differently")):
            with self.subTest(fault=fault):
                tree = self.tree()
                result = self.run_reconcile([ZONE, POLICY], environment={fault: "1"})
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertEqual(self.tree(), tree)

    def test_a_rule_added_during_the_apply_survives(self) -> None:
        tree = self.tree()
        result = self.run_reconcile([ZONE, POLICY], environment={"EDIT_DURING_CHECK": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("changed during the apply", result.stderr)
        self.assertEqual(self.tree(), {**tree, "zones/operator.xml": "<zone/>"})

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
