from __future__ import annotations

import json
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


# An nmstatectl that keeps the applied interfaces. A fault hits one apply only.
FAKE_NMSTATECTL = """\
import json, pathlib, sys
root = pathlib.Path(sys.argv[0]).parent
arguments = ' '.join(sys.argv[1:])
with (root / 'trace').open('a') as log:
    log.write(arguments + '\\n')
show, fault = root / 'show', root / 'fault'
if arguments == 'show --json':
    print(show.read_text())
    sys.exit()
request = json.load(sys.stdin)
with (root / 'payloads').open('a') as log:
    log.write(json.dumps(request) + '\\n')
mode = fault.read_text() if fault.exists() else ''
fault.unlink(missing_ok=True)
if mode == 'reject':
    sys.exit('injected failure')
state = {entry['name']: entry for entry in json.loads(show.read_text())['interfaces']}
for entry in request['interfaces']:
    if entry['state'] == 'absent':
        if mode != 'keep stale':
            state.pop(entry['name'], None)
    elif mode == 'wrong id' and 'vlan' in entry:
        state[entry['name']] = {**entry, 'vlan': {**entry['vlan'], 'id': 1}}
    else:
        state[entry['name']] = entry
show.write_text(json.dumps({'interfaces': list(state.values())}))
if mode == 'half':
    sys.exit('injected failure')
"""


class V2NmstateTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.input = self.root / "effective.json"
        self.input.write_text(json.dumps(effective()), encoding="utf-8")
        self.payloads = self.root / "payloads"
        self.show = self.root / "show"
        self.show.write_text('{"interfaces": []}', encoding="utf-8")
        self.trace = self.root / "trace"
        self.fault = self.root / "fault"
        self.nmstatectl = self.root / "nmstatectl"
        self.nmstatectl.write_text(f"#!{sys.executable}\n" + FAKE_NMSTATECTL, encoding="utf-8")
        self.nmstatectl.chmod(0o755)

    def run_reconcile(self, parent: str | None = "enp1s0", *extra: str):
        args: list[str | pathlib.Path] = [
            binary("nas-v2"),
            "nmstate-reconcile",
            "--effective",
            self.input,
            "--nmstatectl",
            self.nmstatectl,
            *extra,
        ]
        if parent is not None:
            args.extend(["--vlan-parent", parent])
        return subprocess.run(args, capture_output=True, text=True, check=False, timeout=10)

    def requests(self) -> list[dict]:
        return [json.loads(line) for line in self.payloads.read_text(encoding="utf-8").splitlines()]

    def interfaces(self) -> dict[str, dict]:
        return {entry["name"]: entry for entry in json.loads(self.show.read_text(encoding="utf-8"))["interfaces"]}

    def test_nmstate_uses_the_names_from_the_podman_projection(self) -> None:
        result = self.run_reconcile()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["ok"])
        vlan, vrf = self.requests()[0]["interfaces"]
        self.assertEqual((vlan["name"], vrf["name"]), ("nv2vld756d01c", "nv2vrfd756d01"))
        self.assertEqual(vlan["vlan"], {"base-iface": "enp1s0", "id": 42})
        self.assertEqual(vrf["vrf"], {"port": [vlan["name"]], "route-table-id": 1874448056})
        self.assertFalse(vlan["ipv4"]["auto-dns"])
        self.assertFalse(vlan["ipv6"]["auto-dns"])
        self.assertEqual(self.trace.read_text().splitlines(), ["show --json", "apply -", "show --json"])

    def test_missing_or_unsafe_vlan_parent_fails_before_native_command(self) -> None:
        for parent, message in ((None, "applicationVlanParent"), ("--unsafe-interface", "safe interface")):
            with self.subTest(parent=parent):
                result = self.run_reconcile(parent)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.trace.exists())

    def test_an_application_that_is_left_out_gets_no_vlan(self) -> None:
        manifest = self.show.with_name("manifest.json")
        manifest.write_text(json.dumps({"skipped": {"demo": "its GPU is missing"}}), encoding="utf-8")
        result = self.run_reconcile(None, "--manifest", str(manifest))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["desiredInterfaces"], [])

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
        interfaces = self.requests()[0]["interfaces"]
        self.assertEqual(
            [iface for iface in interfaces if iface["state"] == "absent"],
            [{"name": "nv2vrf7654321", "state": "absent"}, {"name": "nv2vl87654321", "state": "absent"}],
        )

    def test_a_failed_apply_brings_the_previous_interfaces_back(self) -> None:
        self.assertEqual(self.run_reconcile("enp2s0").returncode, 0)
        previous = self.interfaces()
        vrf = next(entry for name, entry in previous.items() if name.startswith("nv2vrf"))
        # Podman attached the bridge of a running application.
        vrf["vrf"]["port"].append("nv20123456789a")
        self.show.write_text(json.dumps({"interfaces": list(previous.values())}), encoding="utf-8")
        vrf["vrf"]["port"].remove("nv20123456789a")
        for fault, applies, message in (
            ("reject", 1, "injected failure"),
            ("half", 2, "injected failure"),
            ("wrong id", 2, "not in the requested state"),
            ("keep stale", 2, "still present"),
        ):
            with self.subTest(fault=fault):
                self.payloads.unlink()
                self.fault.write_text(fault, encoding="utf-8")
                result = self.run_reconcile()
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertNotIn("not restored", result.stderr)
                self.assertEqual(len(self.requests()), applies)
                self.assertEqual(set(self.interfaces()), set(previous))
        self.assertEqual(self.interfaces(), previous)

    def test_invalid_native_state_never_reaches_apply(self) -> None:
        self.show.write_text("{}", encoding="utf-8")
        result = self.run_reconcile()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.trace.read_text().splitlines(), ["show --json"])
        self.assertFalse(self.payloads.exists())


if __name__ == "__main__":
    unittest.main()
