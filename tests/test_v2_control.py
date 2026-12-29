from __future__ import annotations

import concurrent.futures
import fcntl
import hashlib
import json
import os
import pathlib
import shlex
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary, v2_snapshot

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/managed-services-v3.schema.json"


def control_call(desired, effective, *args, systemctl: str | pathlib.Path = "/bin/true", data=None):
    return subprocess.run(
        [binary("nas-v2"), "control", *args],
        env={
            **os.environ,
            "NAS_V2_DESIRED": str(desired),
            "NAS_V2_EFFECTIVE": str(effective),
            "NAS_V2_SCHEMA": str(SCHEMA),
            "NAS_V2_PLATFORM": str(desired.parent / "missing-platform"),
            "NAS_V2_SYSTEMD_STATE": str(desired.parent / "reconciled.json"),
            "NAS_V2_SYSTEMCTL": str(systemctl),
            "NAS_OPERATION_ROOT": str(desired.parent / "operations"),
            "NAS_STATE_ALLOW_UNPRIVILEGED": "1",
        },
        input=data,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


def systemctl_fixture(root, *, snapshot="", fail="", checks=""):
    path = root / "systemctl"
    path.write_text(
        "#!/bin/sh\n"
        + f'printf "%s\\n" "$1" >> {shlex.quote(str(root / "calls"))}\n'
        + checks
        + f'if [ "$1" = {shlex.quote(fail)} ]; then echo "systemctl fixture failed" >&2; exit 1; fi\n'
        + f'if [ "$1" = show ]; then printf "%s" {shlex.quote(snapshot)}; fi\n'
    )
    path.chmod(0o700)
    return path


class ManagedServicesV2ControlTests(unittest.TestCase):
    def test_status_fails_closed_before_the_authority_is_seeded(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired = root / "unmounted" / "services.yaml"
            effective = root / "effective.json"
            effective.write_text('{"schemaVersion": 3, "services": {}}')
            systemctl = systemctl_fixture(root)
            result = control_call(desired, effective, "status", systemctl=systemctl)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("unable to read the desired authority", result.stderr)
            self.assertIn(str(desired), result.stderr)
            self.assertFalse(desired.parent.exists())
            self.assertFalse((root / "calls").exists())

    def fixture(self, root, *, mode="persistent"):
        desired = root / "services.yaml"
        effective = root / "effective.json"
        state = {
            "schemaVersion": 3,
            "services": {
                "demo": {
                    "name": "Demo",
                    "runtime": {"type": "systemd", "unit": "demo.service"},
                    "workload": {"kind": "daemon", "activation": mode, "idleSeconds": 60},
                    "readiness": {"probes": [{"type": "tcp", "port": 8080}]},
                }
            },
        }
        desired.write_text(json.dumps(state))
        effective.write_text(json.dumps(v2_snapshot(desired.read_bytes())["effective"]))
        return desired, effective

    def test_native_status_observes_only_verified_units(self):
        for activation, load, activity, label in (
            ("persistent", "loaded", "active", "Running"),
            ("persistent", "loaded", "inactive", "Stopped"),
            ("persistent", "loaded", "failed", "Failed"),
            ("persistent", "loaded", "activating", "Starting"),
            ("persistent", "loaded", "deactivating", "Stopping"),
            ("persistent", "loaded", "reloading", "Reloading"),
            ("persistent", "not-found", "inactive", "Status unavailable"),
            ("persistent", "bad-setting", "active", "Status unavailable"),
            ("on-demand", "loaded", "inactive", "Sleeping"),
            ("on-demand", "masked", "inactive", "Status unavailable"),
            ("on-demand", "masked", "active", "Running"),
        ):
            with self.subTest(label=label, load=load), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                desired, effective = self.fixture(root, mode=activation)
                systemctl = systemctl_fixture(
                    root, snapshot=f"Id=demo.service\nLoadState={load}\nActiveState={activity}\nMemoryCurrent=4096\n"
                )
                result = control_call(desired, effective, "status", systemctl=systemctl)
                self.assertEqual(result.returncode, 0, result.stderr)
                payload = json.loads(result.stdout)
                row = payload["services"][0]
                self.assertEqual(payload["controller"], "managed-services-v2")
                self.assertEqual(row["stateLabel"], label)
                self.assertEqual(row["units"][0]["memoryBytes"], 4096)
                effective.unlink()
                (root / "calls").unlink()
                result = control_call(desired, effective, "status", systemctl=systemctl)
                self.assertFalse(json.loads(result.stdout)["services"][0]["verified"])
                self.assertFalse((root / "calls").exists())

    def test_set_publishes_before_reconcile_and_observation_errors_are_warnings(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            systemctl = systemctl_fixture(
                root,
                checks=f'if [ "$1" = start ]; then grep -q "enabled: false" {shlex.quote(str(desired))} || exit 5; fi\n',
            )
            result = control_call(desired, effective, "set", "demo", "off", systemctl=systemctl)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["effectiveMode"], "off")
            self.assertEqual((root / "calls").read_text(), "show\nstart\n")
            effective.write_text(json.dumps(v2_snapshot(desired.read_bytes())["effective"]))
            systemctl = systemctl_fixture(root, fail="show")
            result = control_call(desired, effective, "reconcile", systemctl=systemctl)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("systemctl show", json.loads(result.stdout)["statusWarning"])

    def test_a_change_waits_for_no_other_privileged_operation(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            before = desired.read_bytes()
            operations = root / "operations"
            operations.mkdir(mode=0o770)
            lock = operations / "operation.lock"
            with lock.open("w") as held:
                lock.chmod(0o660)
                fcntl.flock(held, fcntl.LOCK_EX)
                refused = control_call(desired, effective, "set", "demo", "off")
                readable = control_call(desired, effective, "document")
            self.assertEqual(refused.returncode, 1)
            self.assertIn("conflicts", refused.stderr)
            self.assertEqual(desired.read_bytes(), before)
            self.assertEqual(readable.returncode, 0, readable.stderr)

    def test_parallel_changes_of_one_revision_have_one_winner(self):
        with tempfile.TemporaryDirectory() as raw, concurrent.futures.ThreadPoolExecutor(8) as pool:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            systemctl = systemctl_fixture(root)
            revision = json.loads(control_call(desired, effective, "document").stdout)["revision"]
            changed = desired.read_text().replace("Demo", "Renamed")
            replace = ("replace-document", "-", revision)
            calls = [((*replace,), changed + f"\n# {index}\n") for index in range(5)]
            calls += [(("document",), None)] * 5
            results = list(
                pool.map(
                    lambda call: control_call(desired, effective, *call[0], data=call[1], systemctl=systemctl), calls
                )
            )
            codes = [result.returncode for result in results[:5]]
            self.assertEqual(sorted(codes), [0, 1, 1, 1, 1], [result.stderr for result in results])
            self.assertEqual(desired.read_text(), calls[codes.index(0)][1])
            for read in results[5:]:
                self.assertEqual(read.returncode, 0, read.stderr)
                document = json.loads(read.stdout)
                self.assertEqual(hashlib.sha256(document["yaml"].encode()).hexdigest(), document["revision"])

    def test_status_3_marks_a_saved_change_that_was_not_applied(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            failing = systemctl_fixture(root, fail="start")
            result = control_call(desired, effective, "set", "demo", "off", systemctl=failing)
            self.assertEqual(result.returncode, 3)
            self.assertIn("applying the desired state failed", result.stderr)
            self.assertIn("enabled: false", desired.read_text())

    def test_a_broken_file_can_still_be_opened_and_repaired(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            desired.write_text("schemaVersion: 3\nservices: {\n")
            document = json.loads(control_call(desired, effective, "document").stdout)
            self.assertIn("error", document["files"][0])
            self.assertNotIn("document", document["files"][0])
            repaired = control_call(
                desired,
                effective,
                "replace-document",
                "-",
                document["revision"],
                data="schemaVersion: 3\nservices: {}\n",
            )
            self.assertEqual(repaired.returncode, 0, repaired.stderr)

    def test_review_names_new_access_and_saves_nothing(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            systemctl = systemctl_fixture(root)
            before = desired.read_text()
            document = json.loads(control_call(desired, effective, "document").stdout)
            changed = document["files"][0]["document"]
            changed["services"]["web"] = {
                "name": "Web",
                "workload": {"kind": "daemon"},
                "runtime": {"type": "oci", "image": "example"},
                "routes": {
                    "web": {
                        "target": {"type": "http", "port": 8080},
                        "exposure": {"type": "path", "paths": ["/web"]},
                        "auth": {"mode": "public"},
                    }
                },
            }
            command = ("review-json-document", "-", document["revision"])
            result = control_call(desired, effective, *command, data=json.dumps(changed), systemctl=systemctl)
            self.assertEqual(result.returncode, 0, result.stderr)
            # The accepted rights of the other service are no news.
            self.assertEqual(
                [(fact["service"], fact["kind"]) for fact in json.loads(result.stdout)["review"]],
                [("web", "public-route")],
            )
            stale = control_call(desired, effective, command[0], "-", "0" * 64, data=json.dumps(changed))
            self.assertIn("revision conflict", stale.stderr)
            changed["services"]["web"]["runtime"] = {"type": "unknown"}
            refused = control_call(desired, effective, *command, data=json.dumps(changed))
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(desired.read_text(), before)
            self.assertFalse((root / "calls").exists())

    def test_review_names_the_internet_only_for_an_application_that_lacked_it(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            desired, effective = self.fixture(root)
            app = {"name": "App", "workload": {"kind": "daemon"}, "runtime": {"type": "oci", "image": "example"}}
            sealed = {**app, "network": {"outboundDefault": "deny"}}
            desired.write_text(json.dumps({"schemaVersion": 3, "services": {"sealed": sealed}}))
            document = json.loads(control_call(desired, effective, "document").stdout)
            changed = json.dumps({"schemaVersion": 3, "services": {"sealed": app, "new": app}})
            result = control_call(desired, effective, "review-json-document", "-", document["revision"], data=changed)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                [(fact["service"], fact["kind"]) for fact in json.loads(result.stdout)["review"]],
                [("sealed", "internet")],
            )

    def test_document_and_replace_require_exact_revision(self):
        for command in ("replace-document", "replace-json-document"):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                desired, effective = self.fixture(root)
                systemctl = systemctl_fixture(root)
                document = json.loads(control_call(desired, effective, "document", systemctl=systemctl).stdout)
                self.assertEqual(document["yaml"], desired.read_text())
                self.assertIn("$schema", document["schema"])
                self.assertFalse((root / "calls").exists())
                changed = '{"schemaVersion":3,"services":{}}'
                stale = control_call(desired, effective, command, "-", "0" * 64, data=changed, systemctl=systemctl)
                self.assertIn("revision conflict", stale.stderr)
                invalid = control_call(desired, effective, command, "-", "stale", data=changed, systemctl=systemctl)
                self.assertEqual(invalid.returncode, 2)
                result = control_call(
                    desired, effective, command, "-", document["revision"], data=changed, systemctl=systemctl
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["services"], 0)
                self.assertEqual((root / "calls").read_text(), "show\nstart\n")
