from __future__ import annotations

import base64
import os
import pathlib
import socket
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_compose_native import compose_request  # noqa: E402
from tests import v2_reference_spec as v2  # noqa: E402
from tests.v2_reference import nas_v2_systemd_native as systemd  # noqa: E402


class V2ComposeSystemdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = v2.load_schema(SCHEMA)

    def fixture(
        self, root: pathlib.Path, *, on_demand: bool = False, ready_chain: bool = False
    ) -> tuple[dict, pathlib.Path]:
        app_root = root / "apps"
        service_root = app_root / "demo"
        service_root.mkdir(parents=True)
        source = service_root / "compose.yaml"
        source.write_text("services:\n  web:\n    image: example.invalid/web:1\n", encoding="utf-8")
        workload: dict[str, object] = {"kind": "daemon", "activation": "persistent"}
        service: dict[str, object] = {
            "name": "Demo Compose",
            "workload": workload,
            "runtime": {"type": "compose", "source": str(source)},
        }
        if on_demand:
            workload.update({"activation": "on-demand", "idleSeconds": 120})
            service["routes"] = {
                "web": {
                    "target": {"type": "http", "port": 8080},
                    "exposure": {"type": "path", "paths": ["/demo/"]},
                    "auth": {"mode": "public"},
                }
            }
        services = {"demo": service}
        if ready_chain:
            service["dependencies"] = [{"service": "b", "condition": "ready"}]
            for name, port in (("a", 8081), ("b", 8082)):
                services[name] = {
                    "name": name,
                    "workload": {"kind": "daemon", "activation": "persistent"},
                    "runtime": {"type": "systemd", "unit": f"dependency-{name}.service"},
                    "readiness": {"timeoutSeconds": 100, "probes": [{"type": "tcp", "port": port}]},
                }
            services["b"]["dependencies"] = [{"service": "a", "condition": "ready"}]
        with mock.patch.object(v2, "APP_ROOT", pathlib.PurePosixPath(str(app_root))):
            effective = v2.compile_document({"schemaVersion": 3, "services": services}, self.schema)
        return effective, source

    def test_compose_aggregate_keeps_ordered_dependency_start_budget(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            effective, _ = self.fixture(root, ready_chain=True)
            files, manifest = self.generate(effective, root)
            aggregate = files[root / "projection/units/nas-v2-demo.target"].decode()
            self.assertIn("nas-v2-ready-b.service", aggregate)
            self.assertGreaterEqual(manifest["activationTimeoutSeconds"], 3 * 180 + 2 * 110)

    def fake_tools(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        root.mkdir(parents=True, exist_ok=True)
        provider = root / "podman-compose"
        provider.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        provider.chmod(0o755)

        podman = root / "podman"
        podman.write_text(
            """#!/bin/sh
source_file=""
next_file=0
for arg in "$@"; do
  if [ "$next_file" = 1 ]; then
    if [ -z "$source_file" ]; then source_file="$arg"; fi
    next_file=0
  elif [ "$arg" = "--file" ]; then
    next_file=1
  fi
done
[ -n "$source_file" ] || exit 2
if [ -n "${NAS_TEST_COMPOSE_PROVIDER_MARKER:-}" ]; then touch "$NAS_TEST_COMPOSE_PROVIDER_MARKER"; fi
if [ "$source_file" = "-" ]; then cat; else cat "$source_file"; fi
""",
            encoding="utf-8",
        )
        podman.chmod(0o755)

        podlet = root / "podlet"
        podlet.write_text(
            """#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --file|-f) out="$2"; shift 2 ;;
    compose) shift; break ;;
    *) shift ;;
  esac
done
[ -n "$out" ] || exit 2
mkdir -p "$out"
printf '%s\n' '# FileName=web' '[Container]' 'Image=example.invalid/web:imported' > "$out/web.container"
if [ -n "${NAS_V2_PODLET_COUNT_FILE:-}" ]; then printf '1\n' >> "$NAS_V2_PODLET_COUNT_FILE"; fi
""",
            encoding="utf-8",
        )
        podlet.chmod(0o755)
        return podman, provider, podlet

    def generate(
        self,
        effective: dict,
        root: pathlib.Path,
        *,
        count_file: pathlib.Path | None = None,
    ) -> tuple[dict[pathlib.Path, bytes], dict]:
        podman, provider, podlet = self.fake_tools(root / "tools")
        env = {"NAS_V2_PODLET_BIN": str(podlet)}
        if count_file is not None:
            env["NAS_V2_PODLET_COUNT_FILE"] = str(count_file)
        with (
            mock.patch.object(systemd, "APP_ROOT", root / "apps"),
            mock.patch.dict(os.environ, env, clear=False),
        ):
            return systemd.generate_projection(
                effective,
                output_dir=root / "projection",
                systemctl_bin="/run/current-system/sw/bin/systemctl",
                uv_bin="/nix/store/uv/bin/uv",
                podman_bin=str(podman),
                compose_provider_bin=str(provider),
            )

    def test_compose_runtime_is_quadlet_not_podman_compose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, _source = self.fixture(root)
            files, manifest = self.generate(effective, root)
            owner = files[root / "projection/units/nas-v2-demo.target"].decode()
            quadlet = files[root / "projection/quadlet/nas-v2-demo-web.container"].decode()
        self.assertIn("Requires=nas-v2-demo-web.service", owner)
        self.assertNotIn("podman compose", owner)
        self.assertIn("PartOf=nas-v2-demo.target", quadlet)
        self.assertIn("nas-v2-demo-web.service", manifest["ownedUnits"])
        self.assertIn("nas-v2-demo.target", manifest["startUnits"])

    def test_import_uses_compiled_owner_unit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, _source = self.fixture(root)
            effective["derived"]["runtime"]["demo"]["ownerUnit"] = "compiled-compose-owner.service"
            podman, provider, podlet = self.fake_tools(root / "tools")
            bundle = compose_request(
                "compose-import",
                effective,
                "demo",
                root / "apps",
                "--podlet",
                str(podlet),
                "--podman",
                str(podman),
                "--provider",
                str(provider),
            )
        rendered = base64.b64decode(bundle["files"]["nas-v2-demo-web.container"], validate=True)
        self.assertIn(b"PartOf=compiled-compose-owner.service", rendered)

    def test_on_demand_import_uses_socket_activation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, _source = self.fixture(root, on_demand=True)
            files, manifest = self.generate(effective, root)
            owner = files[root / "projection/units/nas-v2-demo.target"].decode()
            proxy = files[root / "projection/units/nas-v2-activate-demo-web.service"].decode()
        self.assertIn("StopWhenUnneeded=yes", owner)
        self.assertIn("systemd-socket-proxyd", proxy)
        self.assertIn("--exit-idle-time=120s", proxy)
        self.assertNotIn("nas-v2-demo.target", manifest["startUnits"])

    def test_on_demand_proxy_uses_systemd_last_colon_host_port_contract(self) -> None:
        # systemd-socket-proxyd splits its argument at the last colon and hands
        # the remainder to getaddrinfo(), which rejects URI brackets. IPv6
        # literals must therefore be unbracketed ("::1:8080"); a bracketed
        # operator value is normalized to the same idempotent output.
        for host, backend in (
            ("::1", "::1:8080"),
            ("[::1]", "::1:8080"),
            ("127.0.0.1", "127.0.0.1:8080"),
            ("localhost", "localhost:8080"),
        ):
            with self.subTest(host=host), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, _ = self.fixture(root, on_demand=True)
                for route in effective["derived"]["routes"]:
                    route["target"]["host"] = host
                files, _ = self.generate(effective, root)
                proxy = files[root / "projection/units/nas-v2-activate-demo-web.service"].decode()
                self.assertIn(f' "{backend}"\n', proxy)
                self.assertNotIn("[", backend)
                node, port = backend.rsplit(":", 1)
                self.assertEqual((node, port), (host.strip("[]"), "8080"))
                if host != "localhost":
                    addresses = socket.getaddrinfo(node, port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)
                    self.assertEqual(addresses[0][4][0], node)

    def test_compose_import_exempts_escaped_dollars_and_yaml_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, source = self.fixture(root)
            source.write_text(
                "services:\n"
                "  web:\n"
                "    image: example.invalid/web:1\n"
                "    environment:\n"
                "      - LITERAL=$$HOME\n"
                "      - BRACED=$${HOME}\n"
                "    labels:\n"
                '      note: "literal $$HOME"\n'
                "    command:\n"
                '      - "sh"\n'
                '      - "-c"\n'
                '      - "printf %s \\"# uses $$HOME\\""\n'
                "# ${HOME} in a comment is not interpolation\n",
                encoding="utf-8",
            )
            files, _manifest = self.generate(effective, root)
            self.assertIn(root / "projection/quadlet/nas-v2-demo-web.container", files)

    def test_compose_import_rejects_bare_or_braced_interpolation_in_values(self) -> None:
        bodies = (
            "    environment:\n      - SECRET=$HOME\n",
            "    environment:\n      - SECRET=${HOME}\n",
            "    environment:\n      - SECRET=$$HOME$USER\n",
            "    environment:\n      - SECRET=$$$HOME\n",
            '    command:\n      - "sh"\n      - "-c"\n      - "echo $HOME"\n',
            "    labels:\n      note: |\n        # block content is interpolated $HOME\n",
        )
        for body in bodies:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, source = self.fixture(root)
                source.write_text(
                    "services:\n  web:\n    image: example.invalid/web:1\n" + body,
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(systemd.SystemdProjectionError, "uses interpolation"):
                    self.generate(effective, root)

    def test_compose_import_rejects_valueless_environment_entries(self) -> None:
        bodies = (
            "    environment:\n      - FOO\n",
            "    environment:\n      FOO:\n",
            "    environment:\n      FOO: null\n",
        )
        for body in bodies:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, source = self.fixture(root)
                source.write_text(
                    "services:\n  web:\n    image: example.invalid/web:1\n" + body,
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(systemd.SystemdProjectionError, "valueless environment entry"):
                    self.generate(effective, root)

    def test_compose_import_allows_explicitly_blank_environment_values(self) -> None:
        for body in (
            "    environment:\n      - BLANK=\n      - SECOND=\n",
            '    environment:\n      BLANK_MAP: ""\n      EMPTY_STRING: ""\n',
        ):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, source = self.fixture(root)
                source.write_text(
                    "services:\n  web:\n    image: example.invalid/web:1\n" + body,
                    encoding="utf-8",
                )
                files, _manifest = self.generate(effective, root)
                self.assertIn(root / "projection/quadlet/nas-v2-demo-web.container", files)

    def test_resolver_rejects_uri_brackets_in_numeric_ipv6_host(self) -> None:
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("[::1]", "8080", type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)

    def test_unchanged_import_reuses_podlet_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, _source = self.fixture(root)
            count = root / "podlet-count"
            self.generate(effective, root, count_file=count)
            first = len(count.read_text(encoding="utf-8").splitlines())
            self.generate(effective, root, count_file=count)
            second = len(count.read_text(encoding="utf-8").splitlines())
        self.assertEqual(first, second)

    def test_source_change_invalidates_import_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, source = self.fixture(root)
            _files1, manifest1 = self.generate(effective, root)
            source.write_text("services:\n  web:\n    image: example.invalid/web:2\n", encoding="utf-8")
            _files2, manifest2 = self.generate(effective, root)
        self.assertNotEqual(
            manifest1["fingerprints"]["nas-v2-demo.target"],
            manifest2["fingerprints"]["nas-v2-demo.target"],
        )

    def test_nix_module_pins_podlet(self) -> None:
        module = (ROOT / "modules/nas/config/managed-services-compose-import.nix").read_text(encoding="utf-8")
        self.assertIn('"${pkgs.podlet}/bin/podlet"', module)

    def test_interpolation_is_rejected_before_calling_the_provider(self) -> None:
        for value in ("${TAG}", "$TAG", "$$$TAG", "$${prefix}$TAG", "$_TAG"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, source = self.fixture(root)
                source.write_text(f'services:\n  web:\n    image: "example.invalid/web:{value}"\n', encoding="utf-8")
                marker = root / "provider-called"
                with mock.patch.dict(os.environ, {"NAS_TEST_COMPOSE_PROVIDER_MARKER": str(marker)}):
                    with self.assertRaisesRegex(systemd.SystemdProjectionError, "uses interpolation"):
                        self.generate(effective, root)
                self.assertFalse(marker.exists())

    def test_compose_include_is_rejected_before_provider_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            effective, source = self.fixture(root)
            source.write_text(
                "include:\n  - included.yaml\nservices:\n  web:\n    image: example.invalid/web:1\n",
                encoding="utf-8",
            )
            marker = root / "provider-called"
            with mock.patch.dict(os.environ, {"NAS_TEST_COMPOSE_PROVIDER_MARKER": str(marker)}):
                with self.assertRaisesRegex(systemd.SystemdProjectionError, "include files"):
                    self.generate(effective, root)
            self.assertFalse(marker.exists())

    def test_external_compose_files_are_rejected_before_provider_execution(self) -> None:
        cases = (
            ("services:\\n  web:\\n    extends:\\n      file: common.yml\\n      service: shared\\n", "extends file"),
            ("services:\\n  web:\\n    env_file: ./runtime.env\\n    image: example.invalid/web:1\\n", "env_file"),
        )
        for source_text, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, source = self.fixture(root)
                source.write_text(source_text.replace("\\n", "\n"), encoding="utf-8")
                marker = root / "provider-called"
                with mock.patch.dict(os.environ, {"NAS_TEST_COMPOSE_PROVIDER_MARKER": str(marker)}):
                    with self.assertRaisesRegex(systemd.SystemdProjectionError, reason):
                        self.generate(effective, root)
                self.assertFalse(marker.exists())

    def test_escaped_dollars_and_non_variable_dollars_reach_the_provider(self) -> None:
        for value in ("$${TAG}", "$$TAG", "$$$$TAG", "$5", "dollar$"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                effective, source = self.fixture(root)
                source.write_text(f'services:\n  web:\n    image: "example.invalid/web:{value}"\n', encoding="utf-8")
                files, _ = self.generate(effective, root)
                self.assertIn(root / "projection/quadlet/nas-v2-demo-web.container", files)


if __name__ == "__main__":
    unittest.main()
