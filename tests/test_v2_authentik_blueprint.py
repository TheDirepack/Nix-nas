from __future__ import annotations

import json
import pathlib
import re
import shlex
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary


class BlueprintConvergenceTests(unittest.TestCase):
    def test_worker_records_transient_permanent_and_superseded_imports(self) -> None:
        module = (
            pathlib.Path(__file__).resolve().parents[1] / "modules/nas/config/managed-services-authentik-blueprint.nix"
        )
        source = module.read_text()
        template = source.split("reconcileScript = pkgs.writeShellScript \"nas-v2-authentik-blueprint-apply\" ''\n", 1)[
            1
        ]
        template = template.split("\n  '';", 1)[0]
        functions = source.split("importFunctions = ''\n", 1)[1].split("\n  '';", 1)[0]
        template = template.replace("${importFunctions}", functions)
        for mode, code, statuses in (
            ("transient", 0, ["applying", "retrying", "applying", "converged"]),
            ("permanent", 1, ["applying", "retrying", "applying", "retrying", "applying", "exhausted"]),
            ("superseded", 0, ["applying", "superseded"] * 3 + ["applying", "converged"]),
            ("generate_failure", 19, ["applying", "failed"]),
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                first, second = (root / (letter * 40) for letter in "ab")
                for generation in (first, second):
                    generation.mkdir()
                    (generation / "effective.json").touch()
                current = root / "current"
                current.symlink_to(first)
                records = root / "records"
                rendered = template.replace("/run/nas-control/settled", shlex.quote(str(current)))
                rendered = rendered.replace("/run/nas-control/authentik-v2.lock", str(root / "lock"))
                rendered = rendered.replace("${v2Go}", "fixture_v2")
                rendered = rendered.replace("${pkgs.util-linux}/bin/flock", "flock")
                rendered = rendered.replace("${pkgs.systemd}/bin/systemctl", "fixture_systemctl")
                rendered = rendered.replace("${pkgs.util-linux}/bin/runuser", "fixture_runuser")
                rendered = rendered.replace("${pkgs.coreutils}/bin/sleep", "fixture_sleep")
                rendered = rendered.replace("${pkgs.coreutils}/bin/", "")
                rendered = rendered.replace(
                    '${lib.escapeShellArg "${blueprintDir}/${blueprintName}"}', "${obsoleteBlueprint}"
                )
                rendered = rendered.replace("''${", "DOLLAR_BRACE")
                rendered = re.sub(r"\$\{generateArgs [^\n]*\}", "", rendered)
                rendered = re.sub(r"\$\{[^\n]*?\}", shlex.quote(str(root / "unused")), rendered)
                rendered = rendered.replace("DOLLAR_BRACE", "${")
                # One apply runs at first. Whoever sleeps leaves the lock to it.
                setup = f"""
imports=0
fixture_systemctl() {{ if mkdir {shlex.quote(str(root / "applied"))} 2>/dev/null; then echo 7; fi; }}
fixture_sleep() {{ flock -n {shlex.quote(str(root / "lock"))} touch {shlex.quote(str(root / "slept"))} || exit 99; }}
fixture_v2() {{
  if [[ "$2" == record-convergence ]]; then printf '%s\\n' "$*" >> {shlex.quote(str(records))}; fi
  if [[ "$2" == generate && {mode} == generate_failure ]]; then return 19; fi
  if [[ "$2" == generate ]]; then touch {shlex.quote(str(root / "unused"))}; fi
}}
fixture_runuser() {{
  if [[ "$*" != *--preserve-environment* ]]; then return 0; fi
  imports=$((imports + 1))
  case {mode} in
    permanent) return 17 ;;
    transient) if ((imports == 1)); then return 17; fi ;;
    superseded)
      case $imports in
        1 | 3) ln -sfn {shlex.quote(str(second))} {shlex.quote(str(current))} ;;
        2) ln -sfn {shlex.quote(str(first))} {shlex.quote(str(current))} ;;
      esac ;;
  esac
}}
"""
                result = subprocess.run(["bash", "-c", setup + rendered], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertTrue((root / "slept").exists())
                logged = records.read_text().splitlines()
                self.assertEqual([line.split("--outcome ")[1].split()[0] for line in logged], statuses)
                if mode in ("transient", "permanent"):
                    self.assertIn("--phase import --exit-code 17", logged[1])
                if mode == "generate_failure":
                    self.assertIn("--phase generate --exit-code 19", logged[-1])
                if mode == "superseded":
                    self.assertIn(f"--generation {second.name}", logged[-1])


class BlueprintError(RuntimeError):
    pass


def invoke_blueprint(command: str, **options: str | pathlib.Path) -> None:
    argv: list[str | pathlib.Path] = [binary("nas-v2"), "authentik-blueprint", command]
    for name, value in options.items():
        argv.extend(["--" + name.replace("_", "-"), value])
    result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=15)
    if result.returncode != 0:
        raise BlueprintError(result.stderr)


def generate(
    *,
    effective_path: pathlib.Path,
    blueprint_path: pathlib.Path,
    manifest_path: pathlib.Path,
    next_manifest_path: pathlib.Path,
    public_host: str,
) -> None:
    invoke_blueprint(
        "generate",
        effective=effective_path,
        blueprint=blueprint_path,
        manifest=manifest_path,
        next_manifest=next_manifest_path,
        public_host=public_host,
        secrets=next_manifest_path.with_name("import.env"),
    )


def commit_manifest(*, next_manifest_path: pathlib.Path, manifest_path: pathlib.Path) -> None:
    invoke_blueprint("commit", manifest=manifest_path, next_manifest=next_manifest_path)


def render_blueprint(state: dict, *, public_host: str, previous: dict | None = None) -> tuple[bytes, dict]:
    with tempfile.TemporaryDirectory() as raw:
        root = pathlib.Path(raw)
        source, output, manifest, staged = (root / name for name in ("effective", "blueprint", "manifest", "next"))
        source.write_text(json.dumps(state), encoding="utf-8")
        if previous is not None:
            manifest.write_text(json.dumps(previous), encoding="utf-8")
        generate(
            effective_path=source,
            blueprint_path=output,
            manifest_path=manifest,
            next_manifest_path=staged,
            public_host=public_host,
        )
        return output.read_bytes(), json.loads(staged.read_bytes())


def effective(*, hostname: bool = False) -> dict:
    exposure = (
        {"type": "hostname", "hostnames": ["demo.example.test", "demo-alt.example.test"], "path": "/ui/"}
        if hostname
        else {"type": "path", "paths": ["/demo/"]}
    )
    return {
        "schemaVersion": 3,
        "services": {"demo": {"enabled": True, "name": "Demo"}},
        "derived": {
            "authorization": {
                "demo": {"capabilities": {"access": "application.demo.access", "admin": "application.demo.admin"}}
            },
            "routes": [
                {
                    "service": "demo",
                    "route": "web",
                    "authMode": "identity",
                    "requiredCapability": "application.demo.access",
                    "exposure": exposure,
                    "portal": {"visible": True, "title": "Demo UI"},
                }
            ],
        },
    }


class V2AuthentikBlueprintTests(unittest.TestCase):
    def test_empty_effective_state_renders_an_empty_entries_list(self) -> None:
        state = {
            "schemaVersion": 3,
            "services": {},
            "derived": {"authorization": {}, "routes": []},
        }
        rendered, manifest = render_blueprint(state, public_host="nas.example.test")
        self.assertIn("entries: []\n", rendered.decode())
        empty = {"schemaVersion": 1, "groups": [], "applications": []}
        self.assertEqual(manifest, {**empty, "recovery": empty})

    def test_blueprint_uses_providerless_application_and_group_bindings(self) -> None:
        rendered, manifest = render_blueprint(effective(), public_host="nas.example.test")
        text = rendered.decode()
        self.assertIn("model: authentik_core.group", text)
        self.assertIn('name: "application.demo.access"', text)
        self.assertIn('name: "application.demo.admin"', text)
        self.assertIn("model: authentik_core.application", text)
        self.assertIn('slug: "v2-demo-web"', text)
        self.assertIn('meta_launch_url: "https://nas.example.test/demo/"', text)
        self.assertIn("provider: null", text)
        self.assertIn("model: authentik_policies.policybinding", text)
        self.assertIn('group, [name, "application.demo.access"]', text)
        self.assertIn('group, [name, "nas_admin"]', text)
        self.assertNotIn("authentik_providers_proxy", text)
        self.assertNotIn("authentik_outposts", text)
        self.assertEqual(manifest["groups"], ["application.demo.access", "application.demo.admin"])
        self.assertEqual(manifest["applications"], ["v2-demo-web"])

    def test_hostname_route_creates_one_launcher_application_for_route(self) -> None:
        rendered, manifest = render_blueprint(effective(hostname=True), public_host="nas.example.test")
        text = rendered.decode()
        self.assertEqual(manifest["applications"], ["v2-demo-web"])
        self.assertIn('meta_launch_url: "https://demo.example.test/ui/"', text)
        self.assertNotIn("demo-alt.example.test", text)

    def test_stale_objects_are_explicitly_removed(self) -> None:
        previous = {
            "schemaVersion": 1,
            "groups": ["application.demo.access", "application.old.access"],
            "applications": ["v2-demo-web", "v2-old-web"],
        }
        rendered, _manifest = render_blueprint(effective(), public_host="nas.example.test", previous=previous)
        text = rendered.decode()
        self.assertIn('slug: "v2-old-web"', text)
        self.assertIn('name: "application.old.access"', text)
        old_app = text.index('slug: "v2-old-web"')
        old_group = text.index('name: "application.old.access"')
        self.assertIn("state: absent", text[old_app - 120 : old_app])
        self.assertIn("state: absent", text[old_group - 120 : old_group])

    def test_capability_change_updates_binding_by_target_and_order(self) -> None:
        state = effective()
        state["derived"]["routes"][0]["requiredCapability"] = "application.demo.admin"
        rendered, _manifest = render_blueprint(state, public_host="nas.example.test")
        text = rendered.decode()
        target = '!Find [authentik_core.application, [slug, "v2-demo-web"]]'
        self.assertEqual(text.count(target), 2)
        self.assertIn('group: !Find [authentik_core.group, [name, "application.demo.admin"]]', text)
        self.assertIn("order: 0", text)
        self.assertIn("order: 1", text)

    def test_manifest_advances_only_after_explicit_commit(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            effective_path = root / "effective.json"
            output = root / "blueprints" / "nas-managed-services-v2.yaml"
            manifest = root / "objects.json"
            next_manifest = root / "objects.next.json"
            effective_path.write_text(json.dumps(effective()), encoding="utf-8")

            generate(
                effective_path=effective_path,
                blueprint_path=output,
                manifest_path=manifest,
                next_manifest_path=next_manifest,
                public_host="nas.example.test",
            )
            self.assertTrue(output.is_file())
            self.assertTrue(next_manifest.is_file())
            self.assertFalse(manifest.exists())

            live = root / "live" / "nas-managed-services-v2.yaml"
            invoke_blueprint("publish", source=output, blueprint=live)
            self.assertEqual(live.read_bytes(), output.read_bytes())
            self.assertFalse(manifest.exists())

            commit_manifest(next_manifest_path=next_manifest, manifest_path=manifest)
            self.assertTrue(manifest.is_file())
            self.assertFalse(next_manifest.exists())
            self.assertEqual(json.loads(manifest.read_text())["applications"], ["v2-demo-web"])

    def test_interrupted_imports_retain_all_possible_objects_for_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            source, output, manifest, staged = (root / name for name in ("effective", "blueprint", "manifest", "next"))
            source.write_text(json.dumps(effective()), encoding="utf-8")

            def stage() -> None:
                generate(
                    effective_path=source,
                    blueprint_path=output,
                    manifest_path=manifest,
                    next_manifest_path=staged,
                    public_host="nas.example.test",
                )

            stage()
            # Crash or DB failure after a partial import, before manifest commit.
            empty = {"schemaVersion": 3, "services": {}, "derived": {"authorization": {}, "routes": []}}
            source.write_text(json.dumps(empty), encoding="utf-8")
            for _ in range(2):
                stage()
                self.assertIn('slug: "v2-demo-web"', output.read_text())
                self.assertIn('name: "application.demo.access"', output.read_text())
                self.assertIn("state: absent", output.read_text())
                self.assertFalse(manifest.exists())
            commit_manifest(next_manifest_path=staged, manifest_path=manifest)
            self.assertEqual(json.loads(manifest.read_text()), {"schemaVersion": 1, "groups": [], "applications": []})
            self.assertFalse(staged.exists())
            stage()
            self.assertIn("entries: []", output.read_text())

    def test_unsafe_previous_manifest_fails_closed(self) -> None:
        with self.assertRaisesRegex(BlueprintError, "unsafe identifiers"):
            render_blueprint(
                effective(),
                public_host="nas.example.test",
                previous={"schemaVersion": 1, "groups": ["nas_admin"], "applications": []},
            )

    def test_non_object_routes_fail_without_replacing_any_projection(self) -> None:
        for invalid in (None, "bad", [], 1):
            for mixed in (False, True):
                with self.subTest(invalid=invalid, mixed=mixed), tempfile.TemporaryDirectory() as raw:
                    root = pathlib.Path(raw)
                    state = effective()
                    state["derived"]["routes"] = [*state["derived"]["routes"], invalid] if mixed else [invalid]
                    source, output, manifest, staged = (
                        root / name for name in ("effective", "blueprint", "manifest", "next")
                    )
                    source.write_text(json.dumps(state), encoding="utf-8")
                    output.write_bytes(b"prior blueprint\n")
                    previous = b'{"schemaVersion":1,"groups":[],"applications":["v2-demo-web"]}\n'
                    manifest.write_bytes(previous)
                    staged.write_bytes(b"prior staged manifest\n")
                    with self.assertRaisesRegex(BlueprintError, "routes must contain objects"):
                        generate(
                            effective_path=source,
                            blueprint_path=output,
                            manifest_path=manifest,
                            next_manifest_path=staged,
                            public_host="nas.example.test",
                        )
                    self.assertEqual(output.read_bytes(), b"prior blueprint\n")
                    self.assertEqual(manifest.read_bytes(), previous)
                    self.assertEqual(staged.read_bytes(), b"prior staged manifest\n")

    def test_commit_rejects_invalid_object_lists_without_advancing_manifest(self) -> None:
        for invalid in (
            {"groups": ["nas_admin"], "applications": []},
            {"groups": "not-a-list", "applications": []},
            {"groups": [], "applications": ["../escape"]},
            {"groups": [], "applications": ["operator-console"]},
            {"groups": [], "applications": None},
        ):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                manifest = root / "objects.json"
                staged = root / "objects.next.json"
                previous = b'{"schemaVersion":1,"groups":[],"applications":[]}\n'
                manifest.write_bytes(previous)
                staged.write_text(json.dumps({"schemaVersion": 1, **invalid}), encoding="utf-8")
                with self.assertRaises(BlueprintError):
                    commit_manifest(next_manifest_path=staged, manifest_path=manifest)
                self.assertEqual(manifest.read_bytes(), previous)
                self.assertTrue(staged.exists())


if __name__ == "__main__":
    unittest.main()
