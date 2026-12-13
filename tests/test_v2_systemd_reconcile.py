from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_v2_systemd_reconcile as reconcile  # noqa: E402


class V2SystemdReconcileTests(unittest.TestCase):
    def test_newly_disabled_session_does_not_stop_a_nonexistent_target(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            projection = root / "projection"
            projection.mkdir()
            unit = "nas-v2-session-agent.target"
            manifest = projection / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "links": [],
                        "quadletLinks": [],
                        "ownedUnits": [unit],
                        "startUnits": [],
                        "stopUnits": [unit],
                        "fingerprints": {},
                    }
                ),
                encoding="utf-8",
            )
            runtime = root / "systemd"
            runtime.mkdir()
            systemctl, log = self.make_systemctl(root)
            kwargs = dict(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=root / "state.json",
                systemctl=systemctl,
                log=log,
            )
            self.run_reconcile(**kwargs)
            self.assertNotIn("stop " + unit, log.read_text(encoding="utf-8"))
            # A disabled target has no unit file, even if the old state had
            # marked it for start.
            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            state["startUnits"] = [unit]
            (root / "state.json").write_text(json.dumps(state), encoding="utf-8")
            log.write_text("", encoding="utf-8")
            self.run_reconcile(**kwargs)
            self.assertNotIn("stop " + unit, log.read_text(encoding="utf-8"))

            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "links": [],
                        "quadletLinks": [],
                        "ownedUnits": [],
                        "startUnits": [],
                        "stopUnits": [],
                        "fingerprints": {},
                    }
                ),
                encoding="utf-8",
            )
            log.write_text("", encoding="utf-8")
            self.run_reconcile(**kwargs)
            self.assertNotIn("stop " + unit, log.read_text(encoding="utf-8"))

    def test_enabling_previously_disabled_session_never_stops_uninstalled_target(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            unit = "nas-v2-session-agent.target"
            source = units / unit
            source.write_text("[Unit]\nDescription=Agent\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            runtime = root / "systemd"
            runtime.mkdir()
            systemctl, log = self.make_systemctl(root, fail_on={f"stop {unit}"})
            kwargs = dict(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=root / "state.json",
                systemctl=systemctl,
                log=log,
            )
            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "links": [],
                        "quadletLinks": [],
                        "ownedUnits": [unit],
                        "startUnits": [],
                        "stopUnits": [unit],
                        "fingerprints": {},
                    }
                ),
                encoding="utf-8",
            )
            self.run_reconcile(**kwargs)
            log.write_text("", encoding="utf-8")
            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "links": [{"target": unit, "source": str(source)}],
                        "quadletLinks": [],
                        "ownedUnits": [unit],
                        "startUnits": [],
                        "stopUnits": [],
                        "fingerprints": {unit: "enabled-generation"},
                    }
                ),
                encoding="utf-8",
            )
            result = self.run_reconcile(**kwargs)
            self.assertFalse(result["noop"])
            self.assertEqual((runtime / unit).resolve(), source.resolve())
            self.assertNotIn("stop " + unit, log.read_text(encoding="utf-8"))

    def test_active_unlinked_session_is_stopped_before_enabling_new_descriptor(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            unit = "nas-v2-session-agent.target"
            source = units / unit
            source.write_text("[Unit]\nDescription=Agent\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            runtime = root / "systemd"
            runtime.mkdir()
            systemctl, log = self.make_systemctl(root)
            kwargs = dict(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=root / "state.json",
                systemctl=systemctl,
                log=log,
            )
            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "links": [],
                        "quadletLinks": [],
                        "ownedUnits": [unit],
                        "startUnits": [],
                        "stopUnits": [unit],
                        "fingerprints": {},
                    }
                ),
                encoding="utf-8",
            )
            self.run_reconcile(**kwargs)
            # Simulate an orphaned active unit after the disabled generation,
            # even though the manifest contains no previous target link.
            systemctl.write_text(
                '#!/bin/sh\nprintf "%s\\\\n" "$*" >> "$NAS_V2_SYSTEMCTL_LOG"\n'
                'if [ "$1" = is-active ]; then printf "active\\\\n"; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            log.write_text("", encoding="utf-8")
            manifest.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "links": [{"target": unit, "source": str(source)}],
                        "quadletLinks": [],
                        "ownedUnits": [unit],
                        "startUnits": [],
                        "stopUnits": [],
                        "fingerprints": {unit: "new-descriptor"},
                    }
                ),
                encoding="utf-8",
            )
            result = self.run_reconcile(**kwargs)
            commands = log.read_text(encoding="utf-8").splitlines()
            self.assertIn("stop " + unit, commands)
            self.assertNotIn("try-restart " + unit, commands)
            self.assertNotIn("restart " + unit, commands)
            self.assertEqual(result["stopped"], [unit])
            self.assertEqual((runtime / unit).resolve(), source.resolve())
            self.assertEqual(
                json.loads((root / "state.json").read_text(encoding="utf-8"))["fingerprints"][unit],
                "new-descriptor",
            )

    def test_failed_reconcile_reports_transient_loss_instead_of_false_rollback(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            old = root / "generations" / ("a" * 40) / "systemd"
            new = root / "generations" / ("b" * 40) / "systemd"
            unit = "nas-v2-session-agent.target"
            for directory, image in ((old, "v1"), (new, "v2")):
                (directory / "units").mkdir(parents=True)
                (directory / "descriptors").mkdir()
                (directory / "units" / unit).write_text("[Unit]\\n", encoding="utf-8")
                (directory / "descriptors" / "agent.session.json").write_text(
                    json.dumps({"serviceId": "agent", "image": image}),
                    encoding="utf-8",
                )
            current = root / "current"
            current.symlink_to(old)
            runtime = root / "systemd"
            runtime.mkdir()
            manifest = root / "manifest.json"
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)
            active_marker = root / "active-marker"
            systemctl.write_text(
                "#!/bin/sh\n"
                'printf "%s\\n" "$*" >> "$NAS_V2_SYSTEMCTL_LOG"\n'
                'case "$1" in\n'
                "  is-active)\n"
                '    if [ -e "$NAS_V2_ACTIVE_MARKER" ]; then printf "active\\n"; else printf "inactive\\n"; exit 3; fi ;;\n'
                '  stop) rm -f -- "$NAS_V2_ACTIVE_MARKER" ;;\n'
                '  start) : > "$NAS_V2_ACTIVE_MARKER" ;;\n'
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )

            def apply(directory, digest):
                current.unlink()
                current.symlink_to(directory)
                manifest.write_text(
                    json.dumps(
                        {
                            "schemaVersion": 1,
                            "links": [{"target": unit, "source": str(directory / "units" / unit)}],
                            "quadletLinks": [],
                            "ownedUnits": [unit],
                            "startUnits": [],
                            "stopUnits": [],
                            "fingerprints": {unit: digest},
                        }
                    ),
                    encoding="utf-8",
                )
                return self.run_reconcile(
                    manifest=manifest,
                    projection=current,
                    runtime=runtime,
                    state=state,
                    systemctl=systemctl,
                    log=log,
                )

            with mock.patch.dict(os.environ, {"NAS_V2_ACTIVE_MARKER": str(active_marker)}):
                apply(old, "v1")
                log.write_text("", encoding="utf-8")
                active_marker.touch()
                before = state.read_bytes()
                with mock.patch.object(reconcile, "_atomic_json", side_effect=OSError("disk full")):
                    with self.assertRaisesRegex(reconcile.SystemdReconcileError, "manual recovery required") as error:
                        apply(new, "v2")
            self.assertIn("transient instances may have been terminated", str(error.exception))
            commands = log.read_text(encoding="utf-8").splitlines()
            self.assertIn("stop " + unit, commands)
            self.assertNotIn("start " + unit, commands)
            self.assertNotIn("restart " + unit, commands)
            self.assertNotIn("try-restart " + unit, commands)
            self.assertFalse(active_marker.exists())
            self.assertEqual(before, state.read_bytes())
            self.assertEqual((runtime / unit).resolve(), (old / "units" / unit).resolve())

    def test_exec_descriptor_generation_changes_only_restart_when_contents_change(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            projection = root / "systemd-projection"
            runtime = root / "systemd"
            runtime.mkdir()
            systemctl, log = self.make_systemctl(root)
            unit = "nas-v2-demo.service"
            for index, (command, changed) in enumerate(
                (("/bin/true", True), ("/bin/true", False), ("/bin/false", True))
            ):
                generation = root / "generations" / ("a" * 40 + f"-{index + 1}") / "systemd"
                descriptor = generation / "descriptors" / "demo.exec.json"
                descriptor.parent.mkdir(parents=True)
                descriptor.write_text(json.dumps({"command": [command]}), encoding="utf-8")
                source = generation / "units" / unit
                source.parent.mkdir()
                source.write_text(
                    "[Service]\n"
                    f"LoadCredential=nas-v2@exec-descriptor:{descriptor}\n"
                    "ExecStart=/bin/true --config %d/nas-v2@exec-descriptor\n",
                    encoding="utf-8",
                )
                projection.unlink(missing_ok=True)
                projection.symlink_to(generation)
                manifest = generation / "manifest.json"
                self.write_manifest(manifest, source)
                log.write_text("", encoding="utf-8")

                result = self.run_reconcile(
                    manifest=manifest,
                    projection=projection,
                    runtime=runtime,
                    state=root / "state.json",
                    systemctl=systemctl,
                    log=log,
                )

                commands = log.read_text(encoding="utf-8").splitlines()
                self.assertEqual(f"restart {unit}" in commands, changed)
                recovery = result["recovery"]
                assert isinstance(recovery, dict)
                self.assertEqual(recovery["queued"], [] if changed else [unit])
                self.assertEqual((runtime / unit).resolve(strict=True), source)

    def test_restart_failure_restores_both_link_types_and_cleans_new_dropin(self):
        """Failed activation must restore links whether removed or replaced, preserving local drop-ins."""
        for keep_sibling, replace_quadlet in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(case=(keep_sibling, replace_quadlet)), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                projection = root / "projection"
                projection.mkdir()
                source = projection / "nas-v2-demo.service"
                source.write_text("[Service]\nExecStart=/bin/true\n")
                quadlet = projection / "nas-v2-demo.container"
                quadlet.write_text("[Container]\nImage=demo\n")
                manifest = projection / "manifest.json"
                self.write_manifest(manifest, source, quadlet_source=quadlet)
                runtime = root / "systemd"
                runtime.mkdir()
                state = root / "state.json"
                ctl, log = self.make_systemctl(root)
                kwargs = dict(
                    manifest=manifest, projection=projection, runtime=runtime, state=state, systemctl=ctl, log=log
                )
                self.run_reconcile(**kwargs)
                before = state.read_bytes()
                dropin_dir = runtime / "copyparty.service.d"
                sibling = dropin_dir / "local.conf"
                if keep_sibling:
                    dropin_dir.mkdir()
                    sibling.write_text("[Unit]\nDescription=local\n")
                dropin_source = projection / "50-nas-v2.conf"
                dropin_source.write_text("[Unit]\nAfter=network.target\n")
                new_quadlet = None
                if replace_quadlet:
                    replacement = projection / "replacement"
                    replacement.mkdir()
                    new_quadlet = replacement / quadlet.name
                    new_quadlet.write_text("[Container]\nImage=replacement\n")
                self.write_manifest(manifest, source, fingerprint="changed", quadlet_source=new_quadlet)
                payload = json.loads(manifest.read_text())
                payload["links"].append({"target": "copyparty.service.d/50-nas-v2.conf", "source": str(dropin_source)})
                manifest.write_text(json.dumps(payload))
                self.make_systemctl(root, fail_on={"restart nas-v2-demo.service"})

                with self.assertRaisesRegex(reconcile.SystemdReconcileError, "restart"):
                    self.run_reconcile(**kwargs)

                self.assertEqual(state.read_bytes(), before)
                self.assertEqual((runtime / source.name).resolve(strict=True), source)
                self.assertEqual((root / "quadlet" / quadlet.name).resolve(strict=True), quadlet)
                self.assertFalse((dropin_dir / "50-nas-v2.conf").is_symlink())
                self.assertEqual(dropin_dir.exists(), keep_sibling)
                if keep_sibling:
                    self.assertEqual(sibling.read_text(), "[Unit]\nDescription=local\n")

    def test_on_demand_restart_failure_preserves_previous_state_and_retry(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            projection = root / "projection"
            projection.mkdir()
            source = projection / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n")
            manifest = projection / "manifest.json"
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            ctl, log = self.make_systemctl(root)
            self.write_manifest(manifest, source, start=False)
            kwargs = dict(
                manifest=manifest, projection=projection, runtime=runtime, state=state, systemctl=ctl, log=log
            )
            self.run_reconcile(**kwargs)
            before = state.read_bytes()
            self.write_manifest(manifest, source, start=False, fingerprint="changed")
            self.make_systemctl(root, fail_on={"try-restart"})
            with self.assertRaisesRegex(reconcile.SystemdReconcileError, "try-restart"):
                self.run_reconcile(**kwargs)
            self.assertEqual(state.read_bytes(), before)
            self.assertEqual((runtime / source.name).resolve(), source)
            self.make_systemctl(root)
            self.assertFalse(self.run_reconcile(**kwargs)["noop"])
            self.assertEqual(json.loads(state.read_text())["fingerprints"][source.name], "changed")

    def test_systemctl_timeout_leaves_headroom_for_the_outer_rollback_guard(self) -> None:
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(reconcile.subprocess, "run", return_value=completed) as run:
            reconcile._run_systemctl("systemctl", "restart", "nas-v2-demo.service")

        self.assertEqual(run.call_args.kwargs["timeout"], 180)

    def make_systemctl(
        self, root: pathlib.Path, *, fail_on: set[str] | None = None
    ) -> tuple[pathlib.Path, pathlib.Path]:
        fail_on = fail_on or set()
        log = root / "systemctl.log"
        script = root / "systemctl"
        body = '#!/bin/sh\nprintf "%s\\n" "$*" >> "$NAS_V2_SYSTEMCTL_LOG"\n'
        for frag in fail_on:
            body += f'if echo "$*" | grep -q "{frag}"; then exit 1; fi\n'
        # Unit states live in root/unit-states/<unit>; absent means inactive.
        states = root / "unit-states"
        states.mkdir(exist_ok=True)
        body += (
            'if [ "$1" = is-active ]; then\n'
            f'  if [ -f "{states}/$2" ]; then state=$(cat "{states}/$2"); else state=inactive; fi\n'
            '  printf "%s\\n" "$state"\n'
            '  if [ "$state" = active ]; then exit 0; fi\n'
            "  exit 3\n"
            "fi\n"
        )
        body += "exit 0\n"
        script.write_text(body, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script, log

    def write_manifest(
        self,
        path: pathlib.Path,
        source: pathlib.Path | None,
        *,
        start: bool = True,
        fingerprint: str = "runtime-v1",
        quadlet_source: pathlib.Path | None = None,
    ) -> None:
        links = [] if source is None else [{"target": "nas-v2-demo.service", "source": str(source)}]
        quadlet_links = (
            [] if quadlet_source is None else [{"target": "nas-v2-demo.container", "source": str(quadlet_source)}]
        )
        present = source is not None or quadlet_source is not None
        owned = ["nas-v2-demo.service"] if present else []
        payload = {
            "schemaVersion": 1,
            "links": links,
            "quadletLinks": quadlet_links,
            "ownedUnits": owned,
            "startUnits": owned if start else [],
            "stopUnits": [],
            "fingerprints": {} if not present else {"nas-v2-demo.service": fingerprint},
        }
        path.write_text(json.dumps(payload), encoding="utf-8")

    def run_reconcile(
        self,
        *,
        manifest: pathlib.Path,
        projection: pathlib.Path,
        runtime: pathlib.Path,
        state: pathlib.Path,
        systemctl: pathlib.Path,
        log: pathlib.Path,
        quadlet_runtime: pathlib.Path | None = None,
    ) -> dict[str, object]:
        quadlet_runtime = quadlet_runtime or runtime.parent / "quadlet"
        quadlet_runtime.mkdir(parents=True, exist_ok=True)
        with mock.patch.dict(os.environ, {"NAS_V2_SYSTEMCTL_LOG": str(log)}):
            return reconcile.reconcile(
                manifest_path=manifest,
                projection_root=projection,
                systemd_runtime_dir=runtime,
                quadlet_runtime_dir=quadlet_runtime,
                state_path=state,
                systemctl=str(systemctl),
            )

    def test_reconcile_links_reloads_and_starts_without_resident_controller(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            linked = runtime / "nas-v2-demo.service"
            self.assertTrue(linked.is_symlink())
            self.assertEqual(linked.resolve(), source.resolve())
            commands = log.read_text(encoding="utf-8")
            self.assertIn("daemon-reload", commands)
            self.assertIn("restart nas-v2-demo.service", commands)
            self.assertEqual(result["started"], ["nas-v2-demo.service"])
            self.assertFalse(result["noop"])
            self.assertTrue(state.is_file())

    def test_readiness_runs_after_runtime_and_failure_preserves_state_for_retry(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            projection = root / "projection"
            projection.mkdir()
            owner = "nas-v2-vm-demo.service"
            ready = "nas-v2-ready-vm-demo.service"
            source = projection / owner
            source.write_text("[Service]\nExecStart=/bin/true\n")
            gate = projection / ready
            gate.write_text(f"[Unit]\nRequires={owner}\nAfter={owner}\n[Service]\nType=oneshot\nExecStart=/bin/true\n")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            value = json.loads(manifest.read_text().replace("nas-v2-demo", "nas-v2-vm-demo"))
            value["links"].append({"target": ready, "source": str(gate)})
            value["ownedUnits"].append(ready)
            value["startUnits"].append(ready)
            value["readinessUnits"] = [ready]
            value["readinessOwners"] = {ready: owner}
            value["fingerprints"][ready] = "unchanged-probe"
            manifest.write_text(json.dumps(value))
            runtime = root / "systemd"
            runtime.mkdir()
            systemctl, log = self.make_systemctl(root)
            state = root / "state.json"
            kwargs = dict(
                manifest=manifest, projection=projection, runtime=runtime, state=state, systemctl=systemctl, log=log
            )
            self.run_reconcile(**kwargs)
            commands = log.read_text()
            self.assertLess(commands.index("restart " + owner), commands.index("restart " + ready))
            previous = state.read_bytes()
            log.write_text("")
            (root / "unit-states" / owner).write_text("active")
            self.assertTrue(self.run_reconcile(**kwargs)["noop"])
            # A running owner's unchanged gate is neither queried nor rerun.
            self.assertEqual(log.read_text(), f"is-active {owner}\n")
            log.write_text("")
            state.write_text(json.dumps({**json.loads(previous), "readinessOwners": {ready: None}}))
            with self.assertRaisesRegex(reconcile.SystemdReconcileError, "previous.*readinessOwners"):
                self.run_reconcile(**kwargs)
            self.assertEqual(log.read_text(), "")
            state.write_bytes(previous)
            manifest.write_text(json.dumps({**value, "readinessUnits": ["not-started.service"]}))
            with self.assertRaisesRegex(reconcile.SystemdReconcileError, "readinessUnits"):
                self.run_reconcile(**kwargs)
            self.assertEqual(log.read_text(), "")
            for invalid in (None, {}, {ready: "not-started.service"}, {ready: ready}):
                manifest.write_text(json.dumps({**value, "readinessOwners": invalid}))
                with self.assertRaisesRegex(reconcile.SystemdReconcileError, "readinessOwners"):
                    self.run_reconcile(**kwargs)
                self.assertEqual(log.read_text(), "")
            other = "nas-v2-other.service"
            other_source = projection / other
            other_source.write_text("[Service]\nExecStart=/bin/true\n")
            value["links"].append({"target": other, "source": str(other_source)})
            value["ownedUnits"].append(other)
            value["startUnits"].append(other)
            value["fingerprints"][other] = "unrelated-runtime"
            manifest.write_text(json.dumps(value))
            log.write_text("")
            manifest.write_text(json.dumps({**value, "readinessOwners": {ready: other}}))
            with self.assertRaisesRegex(reconcile.SystemdReconcileError, "readinessOwners.*declared"):
                self.run_reconcile(**kwargs)
            self.assertEqual(log.read_text(), "")
            manifest.write_text(json.dumps(value))
            ctl, _ = self.make_systemctl(root, fail_on={"restart " + ready})
            ctl.write_text(
                ctl.read_text()
                .replace(
                    "exit 0\n",
                    f'if [ "$1" = is-active ] && [ "$2" = {owner} ]; then printf "activating\\n"; exit 3; fi\nexit 0\n',
                )
                .replace('if [ "$1" = is-active ];', f'if [ "$1" = is-active ] && [ "$2" != {owner} ];')
            )
            self.run_reconcile(**kwargs)
            self.assertNotIn("stop " + owner, log.read_text())
            self.assertNotIn("restart " + ready, log.read_text())
            self.assertIn("restart " + other, log.read_text())
            previous = state.read_bytes()
            log.write_text("")
            value["fingerprints"][owner] = "unhealthy-runtime"
            manifest.write_text(json.dumps(value))
            self.make_systemctl(root, fail_on={"restart " + ready})
            with self.assertRaisesRegex(reconcile.SystemdReconcileError, ready):
                self.run_reconcile(**kwargs)
            self.assertEqual(state.read_bytes(), previous)
            commands = log.read_text()
            self.assertLess(commands.index("restart " + owner), commands.index("restart " + ready))
            self.make_systemctl(root)
            log.write_text("")
            self.run_reconcile(**kwargs)
            self.assertEqual(json.loads(state.read_text())["fingerprints"][owner], "unhealthy-runtime")
            commands = log.read_text()
            self.assertLess(commands.index("restart " + owner), commands.index("restart " + ready))
            previous = state.read_bytes()
            value["fingerprints"][ready] = "changed-probe"
            manifest.write_text(json.dumps(value))
            self.make_systemctl(root, fail_on={"restart " + ready})
            log.write_text("")
            with self.assertRaisesRegex(reconcile.SystemdReconcileError, ready):
                self.run_reconcile(**kwargs)
            self.assertEqual(state.read_bytes(), previous)
            self.assertNotIn("restart " + owner, log.read_text())
            second = "nas-v2-ready-second.service"
            second_source = projection / second
            second_source.write_text(gate.read_text())
            value["links"].append({"target": second, "source": str(second_source)})
            value["ownedUnits"].append(second)
            value["startUnits"].append(second)
            value["readinessUnits"].append(second)
            value["readinessOwners"][second] = owner
            value["fingerprints"][second] = "second-probe"
            manifest.write_text(json.dumps(value))
            self.make_systemctl(root)
            log.write_text("")
            self.run_reconcile(**kwargs)
            self.assertIn("restart " + " ".join(sorted([ready, second])), log.read_text().splitlines())

    def test_identical_second_reconcile_is_a_true_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            log.write_text("", encoding="utf-8")
            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            self.assertTrue(result["noop"])
            self.assertEqual(result["changed"], [])
            self.assertEqual(result["started"], [])
            self.assertEqual(result["stopped"], [])
            self.assertEqual(
                result["recovery"],
                {"queued": ["nas-v2-demo.service"], "diagnostics": []},
            )
            self.assertEqual(
                log.read_text(encoding="utf-8").splitlines(),
                ["is-active nas-v2-demo.service", "--no-block start nas-v2-demo.service"],
            )

    def test_runtime_fingerprint_change_restarts_without_daemon_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            log.write_text("", encoding="utf-8")
            self.write_manifest(manifest, source, fingerprint="runtime-v2")
            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            commands = log.read_text(encoding="utf-8")
            self.assertIn("restart nas-v2-demo.service", commands)
            self.assertNotIn("daemon-reload", commands)
            self.assertEqual(result["changed"], ["nas-v2-demo.service"])

    def test_missing_managed_link_is_repaired_even_when_state_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            (runtime / "nas-v2-demo.service").unlink()
            log.write_text("", encoding="utf-8")
            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            self.assertFalse(result["noop"])
            self.assertTrue((runtime / "nas-v2-demo.service").is_symlink())
            self.assertIn("daemon-reload", log.read_text(encoding="utf-8"))

    def test_unrecorded_dropin_from_interrupted_reconcile_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            projection.mkdir()
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, None)
            runtime = root / "systemd"
            dropin_dir = runtime / "copyparty.service.d"
            dropin_dir.mkdir(parents=True)
            stale_generation = root / "generations" / ("a" * 40) / "systemd" / "units"
            stale_generation.mkdir(parents=True)
            stale_source = stale_generation / "copyparty.service.d" / "50-nas-v2.conf"
            stale_source.parent.mkdir()
            stale_source.write_text("[Unit]\n", encoding="utf-8")
            stale_link = dropin_dir / "50-nas-v2.conf"
            stale_link.symlink_to(stale_source)
            state = root / "state.json"
            state.write_text("{}\n", encoding="utf-8")
            systemctl, log = self.make_systemctl(root)

            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            self.assertFalse(result["noop"])
            self.assertFalse(stale_link.exists())
            self.assertFalse(dropin_dir.exists())
            self.assertIn("daemon-reload", log.read_text(encoding="utf-8"))

    def test_unrecorded_direct_v2_unit_from_interrupted_reconcile_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            projection.mkdir()
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, None)
            runtime = root / "systemd"
            runtime.mkdir()
            stale_source = root / "generations" / ("a" * 40) / "systemd" / "units" / "nas-v2-orphan.service"
            stale_source.parent.mkdir(parents=True)
            stale_source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            stale_link = runtime / "nas-v2-orphan.service"
            stale_link.symlink_to(stale_source)
            state = root / "state.json"
            state.write_text("{}\n", encoding="utf-8")
            systemctl, log = self.make_systemctl(root)

            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            self.assertFalse(result["noop"])
            self.assertFalse(stale_link.exists())
            self.assertIn("daemon-reload", log.read_text(encoding="utf-8"))

    def test_unrecorded_broken_dropin_is_removed_after_generation_pruning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            projection.mkdir()
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, None)
            runtime = root / "systemd"
            dropin_dir = runtime / "copyparty.service.d"
            dropin_dir.mkdir(parents=True)
            stale_link = dropin_dir / "50-nas-v2.conf"
            stale_link.symlink_to(root / "generations" / ("a" * 40) / "systemd" / "missing.conf")
            state = root / "state.json"
            state.write_text("{}\n", encoding="utf-8")
            systemctl, log = self.make_systemctl(root)

            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            self.assertFalse(result["noop"])
            self.assertFalse(stale_link.is_symlink())
            self.assertFalse(dropin_dir.exists())
            self.assertIn("daemon-reload", log.read_text(encoding="utf-8"))

    def test_removed_owned_unit_is_stopped_and_unlinked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            self.write_manifest(manifest, source)
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            self.write_manifest(manifest, None)
            log.write_text("", encoding="utf-8")
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )

            self.assertFalse((runtime / "nas-v2-demo.service").exists())
            commands = log.read_text(encoding="utf-8").splitlines()
            self.assertIn("stop nas-v2-demo.service", commands)
            self.assertIn("reset-failed nas-v2-demo.service", commands)
            self.assertLess(
                commands.index("stop nas-v2-demo.service"),
                commands.index("reset-failed nas-v2-demo.service"),
            )

    def test_unloaded_retired_unit_does_not_abort_failed_state_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            self.write_manifest(manifest, source)
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            self.write_manifest(manifest, None)
            fail_ctl, fail_log = self.make_systemctl(root, fail_on={"reset-failed nas-v2-demo.service"})
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=fail_ctl,
                log=fail_log,
            )

            self.assertFalse((runtime / "nas-v2-demo.service").exists())
            self.assertIn("reset-failed nas-v2-demo.service", fail_log.read_text(encoding="utf-8"))

    def test_quadlet_source_is_linked_and_change_restarts_generated_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            quadlets = projection / "quadlet"
            quadlets.mkdir(parents=True)
            source = quadlets / "nas-v2-demo.container"
            source.write_text("[Container]\nImage=demo:v1\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, None, quadlet_source=source)
            runtime = root / "systemd"
            runtime.mkdir()
            quadlet_runtime = root / "containers" / "systemd"
            quadlet_runtime.mkdir(parents=True)
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)

            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                quadlet_runtime=quadlet_runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            linked = quadlet_runtime / "nas-v2-demo.container"
            self.assertTrue(linked.is_symlink())
            self.assertEqual(linked.resolve(), source.resolve())

            log.write_text("", encoding="utf-8")
            source.write_text("[Container]\nImage=demo:v2\n", encoding="utf-8")
            result = self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                quadlet_runtime=quadlet_runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            commands = log.read_text(encoding="utf-8")
            self.assertIn("daemon-reload", commands)
            self.assertIn("restart nas-v2-demo.service", commands)
            self.assertEqual(result["changed"], ["nas-v2-demo.service"])

            log.write_text("", encoding="utf-8")
            self.write_manifest(manifest, None)
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                quadlet_runtime=quadlet_runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            self.assertFalse(linked.exists())
            self.assertIn("stop nas-v2-demo.service", log.read_text(encoding="utf-8"))

    def test_existing_non_v2_unit_or_quadlet_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            quadlets = projection / "quadlet"
            units.mkdir(parents=True)
            quadlets.mkdir(parents=True)
            runtime = root / "systemd"
            runtime.mkdir()
            quadlet_runtime = root / "containers" / "systemd"
            quadlet_runtime.mkdir(parents=True)
            manifest = projection / "manifest.json"
            systemctl, log = self.make_systemctl(root)

            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            self.write_manifest(manifest, source)
            target = runtime / "nas-v2-demo.service"
            target.write_text("do not replace", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"NAS_V2_SYSTEMCTL_LOG": str(log)}),
                self.assertRaisesRegex(reconcile.SystemdReconcileError, "refusing to overwrite"),
            ):
                reconcile.reconcile(
                    manifest_path=manifest,
                    projection_root=projection,
                    systemd_runtime_dir=runtime,
                    quadlet_runtime_dir=quadlet_runtime,
                    state_path=root / "state.json",
                    systemctl=str(systemctl),
                )
            self.assertEqual(target.read_text(encoding="utf-8"), "do not replace")

            target.unlink()
            quadlet_source = quadlets / "nas-v2-demo.container"
            quadlet_source.write_text("[Container]\nImage=x\n", encoding="utf-8")
            self.write_manifest(manifest, None, quadlet_source=quadlet_source)
            quadlet_target = quadlet_runtime / "nas-v2-demo.container"
            quadlet_target.write_text("do not replace", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"NAS_V2_SYSTEMCTL_LOG": str(log)}),
                self.assertRaisesRegex(reconcile.SystemdReconcileError, "refusing to overwrite"),
            ):
                reconcile.reconcile(
                    manifest_path=manifest,
                    projection_root=projection,
                    systemd_runtime_dir=runtime,
                    quadlet_runtime_dir=quadlet_runtime,
                    state_path=root / "state.json",
                    systemctl=str(systemctl),
                )
            self.assertEqual(quadlet_target.read_text(encoding="utf-8"), "do not replace")

    def test_stop_of_unresolved_units_is_treated_as_already_stopped(self):
        for detail in (
            "Unit nas-v2-demo.service not loaded.",
            "Unit nas-v2-demo.service is masked.",
            "Unit nas-v2-demo.service could not be found.",
        ):
            with self.subTest(detail=detail), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                projection = root / "projection"
                units = projection / "units"
                units.mkdir(parents=True)
                source = units / "nas-v2-demo.service"
                source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
                manifest = projection / "manifest.json"
                self.write_manifest(manifest, source)
                runtime = root / "systemd"
                runtime.mkdir()
                state = root / "state.json"
                systemctl, log = self.make_systemctl(root)
                self.run_reconcile(
                    manifest=manifest,
                    projection=projection,
                    runtime=runtime,
                    state=state,
                    systemctl=systemctl,
                    log=log,
                )
                self.write_manifest(manifest, None)
                stop_status = root / "systemctl-unresolved"
                stop_status.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = is-active ]; then printf "unknown\\n"; exit 4; fi\n'
                    'if [ "$1" = "stop" ]; then\n'
                    f"  printf '%s\\n' '{detail}' >&2\n"
                    "  exit 5\n"
                    "fi\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
                stop_status.chmod(stop_status.stat().st_mode | stat.S_IXUSR)
                quadlet_runtime = runtime.parent / "quadlet"
                quadlet_runtime.mkdir(parents=True, exist_ok=True)
                result = reconcile.reconcile(
                    manifest_path=manifest,
                    projection_root=projection,
                    systemd_runtime_dir=runtime,
                    quadlet_runtime_dir=quadlet_runtime,
                    state_path=state,
                    systemctl=str(stop_status),
                )
                self.assertIn("nas-v2-demo.service", result["stopped"])
                self.assertFalse((runtime / "nas-v2-demo.service").exists())

    def test_stop_failure_is_transactional_and_restores_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            before_state = state.read_text(encoding="utf-8")
            before_target = (runtime / "nas-v2-demo.service").resolve()
            self.write_manifest(manifest, None)
            fail_ctl, fail_log = self.make_systemctl(root, fail_on={"stop nas-v2-demo.service"})
            quadlet_runtime = runtime.parent / "quadlet"
            quadlet_runtime.mkdir(parents=True, exist_ok=True)
            with mock.patch.dict(os.environ, {"NAS_V2_SYSTEMCTL_LOG": str(fail_log)}):
                with self.assertRaisesRegex(reconcile.SystemdReconcileError, "stop nas-v2-demo.service"):
                    reconcile.reconcile(
                        manifest_path=manifest,
                        projection_root=projection,
                        systemd_runtime_dir=runtime,
                        quadlet_runtime_dir=quadlet_runtime,
                        state_path=state,
                        systemctl=str(fail_ctl),
                    )
            self.assertTrue((runtime / "nas-v2-demo.service").is_symlink())
            self.assertEqual((runtime / "nas-v2-demo.service").resolve(), before_target)
            self.assertEqual(state.read_text(encoding="utf-8"), before_state)
            self.assertNotIn("reset-failed nas-v2-demo.service", fail_log.read_text(encoding="utf-8"))

    def test_rollback_failure_reports_manual_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            projection = root / "projection"
            units = projection / "units"
            units.mkdir(parents=True)
            source = units / "nas-v2-demo.service"
            source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            manifest = projection / "manifest.json"
            self.write_manifest(manifest, source)
            runtime = root / "systemd"
            runtime.mkdir()
            state = root / "state.json"
            systemctl, log = self.make_systemctl(root)
            self.run_reconcile(
                manifest=manifest,
                projection=projection,
                runtime=runtime,
                state=state,
                systemctl=systemctl,
                log=log,
            )
            source.write_text("[Service]\nExecStart=/bin/false\n", encoding="utf-8")
            fail_ctl, fail_log = self.make_systemctl(root, fail_on={"daemon-reload"})
            quadlet_runtime = runtime.parent / "quadlet"
            quadlet_runtime.mkdir(parents=True, exist_ok=True)
            with mock.patch.dict(os.environ, {"NAS_V2_SYSTEMCTL_LOG": str(fail_log)}):
                with self.assertRaisesRegex(reconcile.SystemdReconcileError, "manual recovery"):
                    reconcile.reconcile(
                        manifest_path=manifest,
                        projection_root=projection,
                        systemd_runtime_dir=runtime,
                        quadlet_runtime_dir=quadlet_runtime,
                        state_path=state,
                        systemctl=str(fail_ctl),
                    )


if __name__ == "__main__":
    unittest.main()
