from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "modules/nas/config/drop-stale-network-policies.sh"


def zone(network: str, interface: str, port: str = "") -> str:
    return f'<zone target="default">\n  <short>NixOS NAS network {network}</short>\n  <interface name="{interface}"/>\n{port}</zone>\n'


def policy(ingress: str) -> str:
    return f'<policy target="CONTINUE"><port port="22" protocol="tcp"></port><ingress-zone name="{ingress}"></ingress-zone></policy>\n'


class StaleNetworkPolicyTests(unittest.TestCase):
    def remaining(self, old: dict[str, str], new: dict[str, str]) -> set[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            for name, files in {
                "config/zones": old,
                "zones": new,
                "config/policies": {
                    "nv2m000000000002": policy("nas-net2"),
                    "nv2m000000000003": policy("nas-net3"),
                    "nv2m00000000001a": policy("nas-lan"),
                    "local": policy("nas-net3"),
                },
            }.items():
                (root / name).mkdir(parents=True)
                for file, text in files.items():
                    (root / name / f"{file}.xml").write_text(text, encoding="utf-8")
            subprocess.run(["bash", SCRIPT, root / "config", root / "zones"], check=True, capture_output=True)
            return {path.stem for path in (root / "config/policies").iterdir()}

    def test_a_policy_never_moves_to_another_network(self) -> None:
        netbird, tailscale, lab = zone("netbird", "wt0"), zone("tailscale", "tailscale0"), zone("lab", "lab0")
        every = {"nv2m000000000002", "nv2m000000000003", "nv2m00000000001a", "local"}
        moved = every - {"nv2m000000000003"}
        old = {"nas-net2": netbird, "nas-net3": tailscale}
        for name, new, expected in [
            ("nothing changed", old, every),
            (
                "only the ports changed",
                {**old, "nas-net3": zone("tailscale", "tailscale0", '  <port port="28420"/>\n')},
                every,
            ),
            ("another network took the number", {"nas-net2": netbird, "nas-net3": lab}, moved),
            ("the network is gone", {"nas-net2": netbird}, moved),
            ("the interface changed", {**old, "nas-net3": zone("tailscale", "eth1")}, moved),
            ("no network is left", {}, {"nv2m00000000001a", "local"}),
        ]:
            with self.subTest(name):
                self.assertEqual(self.remaining(old, new), expected)
        # An upgrade that failed before has replaced the zones already.
        self.assertEqual(self.remaining({"nas-net2": netbird}, {"nas-net2": netbird, "nas-net3": lab}), moved)


if __name__ == "__main__":
    unittest.main()
